"""End-to-end protocol test suite for eva-server.

Simulates real MagicGroup/eva (QQ2006 0x0F5F) clients over BOTH UDP and TCP.
"""

import asyncio
import os
import socket
import struct
import time
from pathlib import Path

from protocol import (
    CHANGE_STATUS_REPLY_OK,
    CMD_CHANGE_STATUS,
    CMD_GET_FRIEND_LIST,
    CMD_GET_FRIEND_ONLINE,
    CMD_GET_USER_INFO,
    CMD_KEEP_ALIVE,
    CMD_LOGIN,
    CMD_LOGIN_0F15,
    CMD_LOGOUT,
    CMD_PRE_SESSION_KEY,
    CMD_RECV_IM,
    CMD_RECV_MSG_FRIEND_CHANGE_STATUS,
    CMD_REQUEST_LOGIN_TOKEN,
    CMD_REQUEST_LOGIN_TOKEN_EX,
    CMD_SEND_IM,
    CMD_SERVER_DETECT,
    CONTACT_DIVIDER,
    CONTACT_FIELDS,
    FRIEND_LIST_END,
    FRIEND_ONLINE_LIST_END,
    IM_ENCODING_GB,
    IM_NORMAL_REPLY,
    IM_NORMAL_TEXT,
    LOGIN_MODE_NORMAL,
    LOGIN_REPLY_OK,
    LOGIN_REPLY_PWD_ERROR,
    LOGIN_TOKEN_OK,
    LOGIN_TOKEN_REQUEST,
    SEND_IM_REPLY_OK,
    SERVER_DETECT_OK,
    STATUS_LEAVE,
    TQQ_CLIENT_0F15,
    TQQ_CLIENT_115B,
    TQQ_CLIENT_KEY,
    TQQ_CLIENT_VERSION,
    TQQ_PACKET_TAG,
    TQQ_PACKET_TAIL,
    build_client_packet,
    decode_gb,
    encode_gb,
)
from qq_crypt import file_session_key, md5_bytes, password_key, qq_decrypt, qq_encrypt
from server import run_server


def parse_server_packet(data: bytes, is_tcp: bool) -> tuple[int, int, int, bytes]:
    offset = 2 if is_tcp else 0
    assert data[offset] == TQQ_PACKET_TAG and data[-1] == TQQ_PACKET_TAIL, f"Bad frame: {data.hex()}"
    version, command, sequence = struct.unpack(">HHH", data[offset + 1 : offset + 7])
    body = data[offset + 7 : -1]
    return version, command, sequence, body


class MockEvaClient:
    def __init__(self, qq: int, password: str, host: str, port: int, is_tcp: bool = False):
        self.qq = qq
        self.password = password
        self.pwd_key = password_key(password)
        self.ini_key = b"\x01" * 16
        self.host = host
        self.port = port
        self.is_tcp = is_tcp
        self.seq = 10
        self.session_key = b""
        self.fskey = b""
        self.login_token = b""
        if is_tcp:
            self.sock = socket.create_connection((host, port), timeout=3.0)
        else:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.sock.settimeout(3.0)

    def close(self) -> None:
        self.sock.close()

    def _next_seq(self) -> int:
        s = self.seq
        self.seq += 1
        return s

    def send(self, command: int, body: bytes) -> int:
        seq = self._next_seq()
        raw = build_client_packet(TQQ_CLIENT_VERSION, command, seq, self.qq, body, is_tcp=self.is_tcp)
        if self.is_tcp:
            self.sock.sendall(raw)
        else:
            self.sock.sendto(raw, (self.host, self.port))
        return seq

    def send_enc(self, command: int, plaintext: bytes) -> int:
        return self.send(command, qq_encrypt(plaintext, self.session_key))

    def recv(self) -> tuple[int, int, int, bytes]:
        if self.is_tcp:
            lb = self._recv_exact(2)
            total = struct.unpack(">H", lb)[0]
            rest = self._recv_exact(total - 2)
            return parse_server_packet(lb + rest, is_tcp=True)
        data, _ = self.sock.recvfrom(65535)
        return parse_server_packet(data, is_tcp=False)

    def _recv_exact(self, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("EOF")
            buf.extend(chunk)
        return bytes(buf)

    def recv_cmd(self, expected_cmd: int) -> tuple[int, int, int, bytes]:
        while True:
            pkt = self.recv()
            if pkt[1] == expected_cmd:
                return pkt

    def build_login_body(self, login_mode: int = LOGIN_MODE_NORMAL) -> bytes:
        login_data = bytearray(449)
        login_data[0:16] = qq_encrypt(b"", self.pwd_key)
        # reserved 19 bytes (16..34)
        # qq.exe md5 hash 16 bytes (35..50)
        login_data[51] = 1  # no_process
        login_data[52] = login_mode
        return self.ini_key + qq_encrypt(bytes(login_data), self.ini_key)


def run_crypto_unit_test() -> None:
    key = os.urandom(16)
    for msg in [b"", b"a", b"hello eva!", b"X" * 100, encode_gb("你好，Eva伺服器！")]:
        enc = qq_encrypt(msg, key)
        assert len(enc) >= 16 and len(enc) % 8 == 0
        dec = qq_decrypt(enc, key)
        assert dec == msg, f"Roundtrip failed for {msg!r}: got {dec!r}"
    assert qq_decrypt(qq_encrypt(b"secret", key), os.urandom(16)) is None
    print("[PASS] EvaCrypt 16-round TEA unit tests")


async def run_integration_tests() -> None:
    port = 18000
    db_path = str(Path(__file__).parent / "test_users.json")
    if os.path.exists(db_path):
        os.remove(db_path)

    server_task = asyncio.create_task(run_server("127.0.0.1", port, db_path, auto_register=False))
    await asyncio.sleep(0.2)

    loop = asyncio.get_running_loop()

    def sync_test_flow() -> None:
        # 1. Test UDP client (Alice = 10001) & TCP client (Bob = 10002)
        alice = MockEvaClient(10001, "password", "127.0.0.1", port, is_tcp=False)
        bob = MockEvaClient(10002, "password", "127.0.0.1", port, is_tcp=True)
        bad = MockEvaClient(10001, "wrongpwd", "127.0.0.1", port, is_tcp=False)

        try:
            # Server detect (0x0091)
            det_body = TQQ_CLIENT_KEY + qq_encrypt(b"\x00" * 15, TQQ_CLIENT_KEY)
            alice.send(CMD_SERVER_DETECT, det_body)
            _, cmd, _, body = alice.recv_cmd(CMD_SERVER_DETECT)
            assert qq_decrypt(body, TQQ_CLIENT_KEY) == struct.pack(">H", SERVER_DETECT_OK)
            print("[PASS] 0x0091 SERVER_DETECT (UDP)")

            # Login token (0x0062)
            alice.send(CMD_REQUEST_LOGIN_TOKEN, b"\x00")
            _, _, _, body = alice.recv_cmd(CMD_REQUEST_LOGIN_TOKEN)
            assert body[0] == LOGIN_TOKEN_OK and body[1] == len(body) - 2
            print("[PASS] 0x0062 REQUEST_LOGIN_TOKEN (UDP)")

            # Login token EX (0x00BA) over TCP with random rk1 (official QQ2006 behavior)
            rk1 = os.urandom(16)
            tok_req = rk1 + qq_encrypt(struct.pack(">BH4s", LOGIN_TOKEN_REQUEST, 0x0005, b"\x00" * 4), rk1)
            bob.send(CMD_REQUEST_LOGIN_TOKEN_EX, tok_req)
            _, _, _, body = bob.recv_cmd(CMD_REQUEST_LOGIN_TOKEN_EX)
            assert len(body) == 48, f"Expected 48B TEA body for 0x00BA reply, got {len(body)}"
            tok_plain = qq_decrypt(body, rk1)
            assert tok_plain is not None and len(tok_plain) == 38
            assert tok_plain[3] == LOGIN_TOKEN_OK
            assert struct.unpack_from(">H", tok_plain, 4)[0] == 32
            print("[PASS] 0x00BA REQUEST_LOGIN_TOKEN_EX (TCP, random rk1, 32B token / 38B plain / 48B TEA)")

            # Wrong password test
            bad.send(CMD_LOGIN, bad.build_login_body())
            _, _, _, body = bad.recv_cmd(CMD_LOGIN)
            err_plain = qq_decrypt(body, bad.ini_key)
            assert err_plain is not None and err_plain[0] == LOGIN_REPLY_PWD_ERROR
            print("[PASS] 0x0022 LOGIN wrong password rejected")

            # Alice login (UDP)
            alice.send(CMD_LOGIN, alice.build_login_body())
            _, _, _, body = alice.recv_cmd(CMD_LOGIN)
            plain = qq_decrypt(body, alice.pwd_key)
            assert plain is not None and plain[0] == LOGIN_REPLY_OK and len(plain) == 184
            alice.session_key = plain[1:17]
            alice.fskey = file_session_key(10001, alice.session_key)
            assert struct.unpack_from(">I", plain, 17)[0] == 10001
            print("[PASS] 0x0022 LOGIN OK (UDP, Alice 10001)")

            # Bob login (TCP) -> Alice should get 0x0081 friend online push!
            bob.send(CMD_LOGIN, bob.build_login_body())
            _, _, _, body = bob.recv_cmd(CMD_LOGIN)
            plain = qq_decrypt(body, bob.pwd_key)
            assert plain is not None and plain[0] == LOGIN_REPLY_OK and len(plain) == 184
            bob.session_key = plain[1:17]
            bob.fskey = file_session_key(10002, bob.session_key)
            print("[PASS] 0x0022 LOGIN OK (TCP, Bob 10002)")

            _, _, _, push_body = alice.recv_cmd(CMD_RECV_MSG_FRIEND_CHANGE_STATUS)
            push_plain = qq_decrypt(push_body, alice.session_key)
            assert push_plain is not None and struct.unpack_from(">I", push_plain, 0)[0] == 10002
            print("[PASS] 0x0081 FRIEND_CHANGE_STATUS push received by Alice")

            # Get user info (0x0006)
            alice.send_enc(CMD_GET_USER_INFO, b"10002")
            _, _, _, body = alice.recv_cmd(CMD_GET_USER_INFO)
            info_fields = qq_decrypt(body, alice.session_key).split(CONTACT_DIVIDER)
            assert len(info_fields) == CONTACT_FIELDS
            assert decode_gb(info_fields[1]) == "Bob"
            print("[PASS] 0x0006 GET_USER_INFO (37 GB18030 fields)")

            # Get friend list (0x0026)
            alice.send_enc(CMD_GET_FRIEND_LIST, struct.pack(">HBBB", 0, 0, 0, 0))
            _, _, _, body = alice.recv_cmd(CMD_GET_FRIEND_LIST)
            fl_plain = qq_decrypt(body, alice.session_key)
            assert struct.unpack_from(">H", fl_plain, 0)[0] == FRIEND_LIST_END
            assert struct.unpack_from(">I", fl_plain, 2)[0] == 10002
            print("[PASS] 0x0026 GET_FRIEND_LIST")

            # Get online friends (0x0027)
            alice.send_enc(CMD_GET_FRIEND_ONLINE, b"\x02\x00\x00\x00\x00")
            _, _, _, body = alice.recv_cmd(CMD_GET_FRIEND_ONLINE)
            ol_plain = qq_decrypt(body, alice.session_key)
            assert ol_plain[0] == FRIEND_ONLINE_LIST_END
            assert len(ol_plain) == 1 + 38  # Bob is online
            assert struct.unpack_from(">I", ol_plain, 1)[0] == 10002
            print("[PASS] 0x0027 GET_FRIEND_ONLINE")

            # Change status (0x000D)
            bob.send_enc(CMD_CHANGE_STATUS, struct.pack(">BI", STATUS_LEAVE, 0))
            _, _, _, body = bob.recv_cmd(CMD_CHANGE_STATUS)
            assert qq_decrypt(body, bob.session_key) == bytes([CHANGE_STATUS_REPLY_OK])
            print("[PASS] 0x000D CHANGE_STATUS")

            # Send IM from Alice (UDP) -> Bob (TCP)
            text_gb = encode_gb("你好 Bob！這是 Eva 伺服器測試訊息 ")
            im_body = (
                struct.pack(">IIHII", 10001, 10002, TQQ_CLIENT_VERSION, 10001, 10002)
                + alice.fskey
                + struct.pack(">HHIH", IM_NORMAL_TEXT, 1, int(time.time()), 3)
                + b"\x00\x00\x00\x01"
                + bytes([1, 0, 0, 1, IM_NORMAL_REPLY])
                + text_gb + b"\x00"
                + bytes([0x09, 0, 0, 0, 0]) + struct.pack(">H", IM_ENCODING_GB) + encode_gb("宋体") + b"\x0d"
            )
            alice.send_enc(CMD_SEND_IM, im_body)
            _, _, _, ack_body = alice.recv_cmd(CMD_SEND_IM)
            assert qq_decrypt(ack_body, alice.session_key) == bytes([SEND_IM_REPLY_OK])

            _, _, _, recv_body = bob.recv_cmd(CMD_RECV_IM)
            recv_plain = qq_decrypt(recv_body, bob.session_key)
            assert recv_plain is not None
            assert struct.unpack_from(">II", recv_plain, 0) == (10001, 10002)
            assert text_gb in recv_plain
            # Send IM ACK back
            bob.send_enc(CMD_RECV_IM, recv_plain[:16])
            print("[PASS] 0x0016 SEND_IM (UDP) -> 0x0017 RECV_IM (TCP) cross-transport routing")

            # Keep alive (0x0002)
            alice.send_enc(CMD_KEEP_ALIVE, b"1000")
            _, _, _, ka_body = alice.recv_cmd(CMD_KEEP_ALIVE)
            ka_plain = qq_decrypt(ka_body, alice.session_key)
            online_cnt = struct.unpack_from(">I", ka_plain, 1)[0]
            assert online_cnt == 2
            print(f"[PASS] 0x0002 KEEP_ALIVE (online_users={online_cnt})")

            # Logout (0x0001)
            alice.send_enc(CMD_LOGOUT, alice.pwd_key)
            bob.send_enc(CMD_LOGOUT, bob.pwd_key)
            print("[PASS] 0x0001 LOGOUT")

            # 2. QQ2008 (0x115B) full login handshake test (Charlie = 10003, UDP)
            charlie = MockEvaClient(10003, "password", "127.0.0.1", port, is_tcp=False)
            try:
                def send_08(cmd: int, body: bytes) -> int:
                    seq = charlie._next_seq()
                    raw = build_client_packet(TQQ_CLIENT_115B, cmd, seq, charlie.qq, body, is_tcp=False)
                    charlie.sock.sendto(raw, (charlie.host, charlie.port))
                    return seq

                # ①② Touch (0x0091) with random rk0
                rk0 = os.urandom(16)
                send_08(CMD_SERVER_DETECT, rk0 + qq_encrypt(b"\x00" * 15, rk0))
                ver, _, _, body = charlie.recv_cmd(CMD_SERVER_DETECT)
                assert ver == TQQ_CLIENT_115B and len(body) == 16
                assert qq_decrypt(body, rk0) == b"\x00\x00"
                print("[PASS] QQ2008 0x0091 Touch (random rk0, 2B plain / 16B TEA)")

                # ③④ PreLT (0x0062)
                send_08(CMD_REQUEST_LOGIN_TOKEN, b"\x00")
                _, _, _, body = charlie.recv_cmd(CMD_REQUEST_LOGIN_TOKEN)
                assert len(body) == 26 and body[:2] == b"\x00\x18"
                pt = body[1:]  # 1-byte len 0x18 + 24B = 25B
                print("[PASS] QQ2008 0x0062 PreLT (26B PT)")

                # ⑤⑥ LoginToken (0x00BA) with PT + R35 + random rk1
                rk1 = os.urandom(16)
                lt_req_plain = pt + b"\x03\x00\x05\x00\x00" + b"\x00" * 5
                send_08(CMD_REQUEST_LOGIN_TOKEN_EX, rk1 + qq_encrypt(lt_req_plain, rk1))
                _, _, _, body = charlie.recv_cmd(CMD_REQUEST_LOGIN_TOKEN_EX)
                assert len(body) == 48
                lt_plain = qq_decrypt(body, rk1)
                assert lt_plain is not None and len(lt_plain) == 38
                assert lt_plain[:5] == b"\x03\x00\x05\x00\x00" and lt_plain[5] == 0x20
                lt = lt_plain[5:38]  # 33B
                print("[PASS] QQ2008 0x00BA LoginToken (R35, 38B plain / 48B TEA)")

                # ⑦⑧ PreSK (0x00DD)
                rk2 = os.urandom(16)
                pvs_prime = qq_encrypt(md5_bytes(b"password") + os.urandom(4), charlie.pwd_key)
                assert len(pvs_prime) == 32
                pre_plain = bytearray(449)
                pre_plain[0:8] = bytes.fromhex("005f0000080401e0")
                pre_plain[8:41] = lt
                pre_plain[41:43] = struct.pack(">H", len(pvs_prime))
                pre_plain[43:75] = pvs_prime
                send_08(CMD_PRE_SESSION_KEY, rk2 + qq_encrypt(bytes(pre_plain), rk2))
                _, _, _, body = charlie.recv_cmd(CMD_PRE_SESSION_KEY)
                assert len(body) == 168
                pre_resp = qq_decrypt(body, charlie.pwd_key)
                assert pre_resp is not None and len(pre_resp) == 155
                tt = pre_resp[75:133]  # 58B
                tk = pre_resp[133:149] # 16B
                assert len(tt) == 58 and tt[:2] == b"\x00\x38" and len(tk) == 16
                print("[PASS] QQ2008 0x00DD PreSK (155B plain / 168B TEA, TT=58B, TK=16B)")

                # ⑨⑩ SessionKey (0x0022) with TT(58) header + TK(16)-encrypted 495B body
                sk_plain = bytearray(495)
                sk_plain[2:35] = lt
                sk_plain[35:51] = qq_encrypt(b"", charlie.pwd_key)  # PVS
                sk_plain[88] = LOGIN_MODE_NORMAL
                send_08(CMD_LOGIN, tt + qq_encrypt(bytes(sk_plain), tk))
                _, _, _, body = charlie.recv_cmd(CMD_LOGIN)
                assert len(body) == 296
                sk_resp = qq_decrypt(body, charlie.pwd_key)
                assert sk_resp is not None and len(sk_resp) == 284 and sk_resp[0] == LOGIN_REPLY_OK
                charlie.session_key = sk_resp[1:17]
                assert struct.unpack_from(">I", sk_resp, 17)[0] == 10003
                print("[PASS] QQ2008 0x0022 SessionKey (284B plain / 296B TEA)")

                charlie.send_enc(CMD_LOGOUT, charlie.pwd_key)
            finally:
                charlie.close()

            # 3. QQ 0x0F15 login handshake with CMD 0x0018 (472B body = 16B iniKey + 456B TEA)
            legacy = MockEvaClient(10001, "password", "127.0.0.1", port, is_tcp=False)
            try:
                seq = legacy._next_seq()
                raw_tok = build_client_packet(TQQ_CLIENT_0F15, CMD_REQUEST_LOGIN_TOKEN, seq, legacy.qq, b"\x00", is_tcp=False)
                legacy.sock.sendto(raw_tok, (legacy.host, legacy.port))
                ver, _, _, body = legacy.recv_cmd(CMD_REQUEST_LOGIN_TOKEN)
                assert ver == TQQ_CLIENT_0F15 and body[0] == LOGIN_TOKEN_OK

                login_data = bytearray(441)  # 441B plain -> 456B TEA (+ 16B iniKey = 472B body)
                login_data[0:16] = qq_encrypt(b"", legacy.pwd_key)
                login_data[52] = LOGIN_MODE_NORMAL
                login_body = legacy.ini_key + qq_encrypt(bytes(login_data), legacy.ini_key)
                assert len(login_body) == 472
                raw_login = build_client_packet(TQQ_CLIENT_0F15, CMD_LOGIN_0F15, seq, legacy.qq, login_body, is_tcp=False)
                legacy.sock.sendto(raw_login, (legacy.host, legacy.port))
                ver, cmd, rseq, body = legacy.recv_cmd(CMD_LOGIN_0F15)
                assert ver == TQQ_CLIENT_0F15 and cmd == CMD_LOGIN_0F15 and rseq == seq
                plain = qq_decrypt(body, legacy.pwd_key)
                assert plain is not None and plain[0] == LOGIN_REPLY_OK and len(plain) == 184
                legacy.session_key = plain[1:17]
                legacy.send_enc(CMD_LOGOUT, legacy.pwd_key)
                print("[PASS] 0x0F15 0x0018 LOGIN (472B body -> 184B plain / 200B TEA)")
            finally:
                legacy.close()
        finally:
            alice.close()
            bob.close()
            bad.close()

    try:
        await loop.run_in_executor(None, sync_test_flow)
    finally:
        server_task.cancel()
        try:
            await server_task
        except asyncio.CancelledError:
            pass
        if os.path.exists(db_path):
            os.remove(db_path)


async def run_qq2006_captcha_test() -> None:
    port = 18001
    db_path = str(Path(__file__).parent / "test_users_captcha.json")
    if os.path.exists(db_path):
        os.remove(db_path)

    server_task = asyncio.create_task(
        run_server("127.0.0.1", port, db_path, auto_register=False, require_captcha=True)
    )
    await asyncio.sleep(0.2)
    loop = asyncio.get_running_loop()

    def sync_captcha_flow() -> None:
        client = MockEvaClient(10001, "password", "127.0.0.1", port, is_tcp=False)
        try:
            for r25_prefix in (b"\x02\x00\x05\x00\x00", b"\x00\x00\x05\x00\x00"):
                # ① LoginToken_Request (R15): head(27) | rk1(7B plain -> 24B TEA) | tail(1)
                rk1 = os.urandom(16)
                req_plain = b"\x01\x00\x05\x00\x00\x00\x00"
                assert len(qq_encrypt(req_plain, rk1)) == 24
                client.send(CMD_REQUEST_LOGIN_TOKEN_EX, rk1 + qq_encrypt(req_plain, rk1))

                # ② ValidateCode_Request (R151): head(7) | rk1(401B plain -> 416B TEA) | tail(1)
                _, _, _, body = client.recv_cmd(CMD_REQUEST_LOGIN_TOKEN_EX)
                assert len(body) == 416, f"Expected 416B TEA for R151, got {len(body)}"
                vc_req = qq_decrypt(body, rk1)
                assert vc_req is not None and len(vc_req) == 401
                assert vc_req[:5] == b"\x01\x00\x05\x01\x00"
                assert vc_req[5] == 0x28  # VT(41) = 0x28 + 40B
                vt = vc_req[5:46]
                png_len = struct.unpack_from(">H", vc_req, 46)[0]
                assert png_len == 353 and vc_req[48:56] == b"\x89PNG\r\n\x1a\n"

                # ③ ValidateCode_Respond (R25): head(27) | rk'(55B plain -> 72B TEA) | tail(1)
                rk_prime = os.urandom(16)
                vc_field = b"\x00\x04TEST\x00"  # VC(7)
                vc_resp_plain = r25_prefix + b"\x00\x00" + vc_field + vt
                assert len(vc_resp_plain) == 55
                vc_resp_enc = qq_encrypt(vc_resp_plain, rk_prime)
                assert len(vc_resp_enc) == 72
                client.send(CMD_REQUEST_LOGIN_TOKEN_EX, rk_prime + vc_resp_enc)

                # ④ LoginToken_Respond (R25): head(7) | rk'(38B plain -> 48B TEA) | tail(1)
                _, _, _, body = client.recv_cmd(CMD_REQUEST_LOGIN_TOKEN_EX)
                assert len(body) == 48, f"Expected 48B TEA for R25 LT reply, got {len(body)}"
                lt_plain = qq_decrypt(body, rk_prime)
                assert lt_plain is not None and len(lt_plain) == 38
                assert lt_plain[:5] == b"\x02\x00\x05\x00\x00"
                assert lt_plain[5] == 0x20
                lt = lt_plain[5:38]  # 33B

                # ⑤ SessionKey_Request: PVS(16) | *(36) | TYPE(1) | *(41) | LT(33) | *(322) => 449B (464B TEA)
                rk2 = os.urandom(16)
                login_data = bytearray(449)
                login_data[0:16] = qq_encrypt(b"", client.pwd_key)
                login_data[52] = LOGIN_MODE_NORMAL
                login_data[94:127] = lt
                login_enc = qq_encrypt(bytes(login_data), rk2)
                assert len(login_enc) == 464
                client.send(CMD_LOGIN, rk2 + login_enc)

                # ⑥ SessionKey_Respond: M2P(0(1) | SK(16) | *(167)) => 184B (200B TEA)
                _, _, _, body = client.recv_cmd(CMD_LOGIN)
                assert len(body) == 200
                sk_plain = qq_decrypt(body, client.pwd_key)
                assert sk_plain is not None and len(sk_plain) == 184 and sk_plain[0] == LOGIN_REPLY_OK
                client.session_key = sk_plain[1:17]
                client.send_enc(CMD_LOGOUT, client.pwd_key)

            print("[PASS] QQ2006 (0x0F5F) 0x00BA captcha flow (R15 -> R151 -> R25[0x02/0x00] -> LT -> 0x0022)")
        finally:
            client.close()

    try:
        await loop.run_in_executor(None, sync_captcha_flow)
    finally:
        server_task.cancel()
        try:
            await server_task
        except asyncio.CancelledError:
            pass
        if os.path.exists(db_path):
            os.remove(db_path)


if __name__ == "__main__":
    run_crypto_unit_test()
    asyncio.run(run_integration_tests())
    asyncio.run(run_qq2006_captcha_test())
    print("\nALL TESTS PASSED!")
