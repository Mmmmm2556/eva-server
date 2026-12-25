"""Eva-compatible QQ2006 (0x0F5F) Server supporting both UDP and TCP.

Usage:
    python3 server.py [--host 0.0.0.0] [--port 8000] [--db users.json] [--auto-register]
"""

import argparse
import asyncio
import json
import logging
import os
import secrets
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from protocol import (
    CHANGE_STATUS_REPLY_OK,
    CMD_ADD_FRIEND,
    CMD_ADD_FRIEND_AUTH,
    CMD_ADD_FRIEND_EX,
    CMD_CHANGE_STATUS,
    CMD_DELETE_FRIEND,
    CMD_DOWNLOAD_GROUP_FRIEND,
    CMD_GET_FRIEND_LIST,
    CMD_GET_FRIEND_ONLINE,
    CMD_GET_LEVEL,
    CMD_GET_USER_INFO,
    CMD_GROUP_NAME_OP,
    CMD_KEEP_ALIVE,
    CMD_LOGIN,
    CMD_LOGIN_0F15,
    CMD_LOGOUT,
    CMD_MEMO_OP,
    CMD_MODIFY_INFO,
    CMD_PRE_SESSION_KEY,
    CMD_QUN_CMD,
    CMD_RECV_IM,
    CMD_RECV_MSG_FRIEND_CHANGE_STATUS,
    CMD_REQUEST_EXTRA_INFO,
    CMD_REQUEST_KEY,
    CMD_REQUEST_LOGIN_TOKEN,
    CMD_REQUEST_LOGIN_TOKEN_EX,
    CMD_SEARCH_USER,
    CMD_SEND_IM,
    CMD_SERVER_DETECT,
    CMD_SIGNATURE_OP,
    CMD_UPLOAD_GROUP_FRIEND,
    CMD_WEATHER,
    CONTACT_DIVIDER,
    CONTACT_FIELDS,
    EXTRA_INFO_SIGNATURE,
    FRIEND_LIST_END,
    FRIEND_ONLINE_LIST_END,
    GROUP_NAME_DOWNLOAD,
    GROUP_NAME_UPLOAD,
    ID_IS_FRIEND,
    IM_NORMAL_TEXT,
    LOGIN_MODE_INVISIBLE,
    LOGIN_REPLY_OK,
    LOGIN_REPLY_PWD_ERROR,
    LOGIN_TOKEN_NEED_VERIFY,
    LOGIN_TOKEN_OK,
    LOGIN_TOKEN_REQUEST,
    LOGIN_TOKEN_SUB_TYPE_2008,
    LOGIN_TOKEN_VERIFY,
    MODIFY_DELIMIT,
    RECV_IM_TO_BUDDY,
    SEND_IM_REPLY_OK,
    SERVER_DETECT_OK,
    SIGNATURE_DELETE,
    SIGNATURE_MODIFY,
    SIGNATURE_REQUEST,
    STATUS_INVISIBLE,
    STATUS_OFFLINE,
    STATUS_ONLINE,
    TQQ_CLIENT_KEY,
    TQQ_CLIENT_VERSION,
    ClientPacket,
    build_server_packet,
    cmd_name,
    decode_gb,
    encode_gb,
    ip_to_int,
    is_qq2008,
    parse_client_packet,
)
from qq_crypt import file_session_key, md5_bytes, password_key, qq_decrypt, qq_encrypt

log = logging.getLogger("eva-server")


@dataclass
class UserRecord:
    qq_num: int
    password: str
    nick: str = ""
    face: int = 1
    age: int = 20
    gender: str = "男"  # "男" / "女"
    country: str = "台灣"
    province: str = "台北"
    city: str = "台北市"
    intro: str = "Eva Server User"
    signature: str = "Hello from Eva Server!"
    signature_time: int = 1700000000
    level: int = 16
    online_time: int = 100
    friends: list[int] = field(default_factory=list)
    groups: list[str] = field(default_factory=lambda: ["我的好友"])
    friend_groups: dict[str, int] = field(default_factory=dict)  # str(qq) -> group_index
    last_login_ip: str = "127.0.0.1"
    last_login_time: int = 0
    offline_messages: list[bytes] = field(default_factory=list)

    @property
    def pwd_key(self) -> bytes:
        return password_key(self.password)

    def to_contact_fields(self) -> list[str]:
        fields = [""] * CONTACT_FIELDS
        fields[0] = str(self.qq_num)
        fields[1] = self.nick or f"QQ{self.qq_num}"
        fields[2] = self.country
        fields[3] = self.province
        fields[7] = str(self.age)
        fields[8] = self.gender
        fields[9] = self.nick or f"QQ{self.qq_num}"
        fields[18] = "0"  # auth_type: anyone
        fields[21] = str(self.face)
        fields[24] = self.intro
        fields[25] = self.city
        return fields


@dataclass
class Session:
    qq_num: int
    session_key: bytes
    file_session_key: bytes
    client_ip: str
    client_port: int
    version: int
    status: int
    is_tcp: bool
    send_fn: Callable[[bytes], None]
    last_active: float = field(default_factory=time.time)
    seq: int = 1

    def next_seq(self) -> int:
        s = self.seq & 0xFFFF
        self.seq = (self.seq + 1) & 0xFFFF
        return s

    def push_encrypted(self, command: int, plaintext: bytes) -> None:
        enc = qq_encrypt(plaintext, self.session_key)
        pkt = build_server_packet(self.version, command, self.next_seq(), enc, is_tcp=self.is_tcp)
        self.send_fn(pkt)


def default_users() -> dict[int, UserRecord]:
    return {
        10001: UserRecord(
            qq_num=10001,
            password="password",
            nick="Alice",
            face=3,
            age=22,
            gender="女",
            intro="Eva 測試帳號 Alice",
            signature="Hi, I am Alice!",
            friends=[10002, 10003],
            groups=["我的好友", "技術交流"],
            friend_groups={"10002": 0, "10003": 1},
        ),
        10002: UserRecord(
            qq_num=10002,
            password="password",
            nick="Bob",
            face=6,
            age=24,
            gender="男",
            intro="Eva 測試帳號 Bob",
            signature="Running Eva on KDE/Qt3!",
            friends=[10001, 10003],
            groups=["我的好友"],
            friend_groups={"10001": 0, "10003": 0},
        ),
        10003: UserRecord(
            qq_num=10003,
            password="password",
            nick="Charlie",
            face=9,
            age=26,
            gender="男",
            intro="Eva 測試帳號 Charlie",
            signature="QQ2006 0x0F5F",
            friends=[10001, 10002],
            groups=["我的好友"],
            friend_groups={"10001": 0, "10002": 0},
        ),
    }


class EvaServerCore:
    def __init__(
        self,
        db_path: str,
        host: str,
        port: int,
        auto_register: bool = False,
        require_captcha: bool = False,
    ):
        self.db_path = Path(db_path)
        self.host = host
        self.port = port
        self.auto_register = auto_register
        self.require_captcha = require_captcha
        self.users: dict[int, UserRecord] = {}
        self.sessions: dict[int, Session] = {}
        self.login_tokens: dict[int, bytes] = {}
        self.verify_tokens: dict[bytes, tuple[int, str]] = {}  # VT(40B) -> (qq_num, code)
        self.temp_sessions: dict[bytes, tuple[int, bytes]] = {}  # TT(58B) -> (qq_num, TK(16B))
        self.load_db()

    def load_db(self) -> None:
        if self.db_path.exists():
            raw = json.loads(self.db_path.read_text(encoding="utf-8"))
            self.users = {}
            for k, v in raw.items():
                qq = int(k)
                self.users[qq] = UserRecord(
                    qq_num=qq,
                    password=v["password"],
                    nick=v.get("nick", f"QQ{qq}"),
                    face=v.get("face", 1),
                    age=v.get("age", 20),
                    gender=v.get("gender", "男"),
                    country=v.get("country", "台灣"),
                    province=v.get("province", "台北"),
                    city=v.get("city", "台北市"),
                    intro=v.get("intro", ""),
                    signature=v.get("signature", ""),
                    signature_time=v.get("signature_time", int(time.time())),
                    level=v.get("level", 16),
                    online_time=v.get("online_time", 100),
                    friends=v.get("friends", []),
                    groups=v.get("groups", ["我的好友"]),
                    friend_groups=v.get("friend_groups", {}),
                    last_login_ip=v.get("last_login_ip", "127.0.0.1"),
                    last_login_time=v.get("last_login_time", 0),
                )
            log.info("Loaded %d users from %s", len(self.users), self.db_path)
        else:
            self.users = default_users()
            self.save_db()
            log.info("Created default database %s with %d demo users (10001/10002/10003, password='password')",
                     self.db_path, len(self.users))

    def save_db(self) -> None:
        data = {}
        for qq, u in self.users.items():
            data[str(qq)] = {
                "password": u.password,
                "nick": u.nick,
                "face": u.face,
                "age": u.age,
                "gender": u.gender,
                "country": u.country,
                "province": u.province,
                "city": u.city,
                "intro": u.intro,
                "signature": u.signature,
                "signature_time": u.signature_time,
                "level": u.level,
                "online_time": u.online_time,
                "friends": u.friends,
                "groups": u.groups,
                "friend_groups": u.friend_groups,
                "last_login_ip": u.last_login_ip,
                "last_login_time": u.last_login_time,
            }
        self.db_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    def _reply(self, pkt: ClientPacket, body: bytes, send_fn: Callable[[bytes], None]) -> None:
        raw = build_server_packet(pkt.version, pkt.command, pkt.sequence, body, is_tcp=pkt.is_tcp)
        send_fn(raw)

    def _reply_enc(self, pkt: ClientPacket, plaintext: bytes, key: bytes, send_fn: Callable[[bytes], None]) -> None:
        enc = qq_encrypt(plaintext, key)
        self._reply(pkt, enc, send_fn)

    def handle_packet(self, raw_data: bytes, addr: tuple[str, int], is_tcp: bool, send_fn: Callable[[bytes], None]) -> None:
        pkt = parse_client_packet(raw_data, is_tcp=is_tcp)
        if not pkt:
            log.debug("Invalid packet from %s (%d bytes, tcp=%s)", addr, len(raw_data), is_tcp)
            return

        proto = "TCP" if is_tcp else "UDP"
        log.info("[%s] %s:%d | QQ=%d | CMD=%s (0x%04X) | seq=%d | ver=0x%04X | body=%dB",
                 proto, addr[0], addr[1], pkt.qq_num, cmd_name(pkt.command), pkt.command,
                 pkt.sequence, pkt.version, len(pkt.body))

        # Pre-login commands (special encryption)
        if pkt.command == CMD_SERVER_DETECT:
            self._handle_server_detect(pkt, send_fn)
            return
        if pkt.command == CMD_REQUEST_LOGIN_TOKEN:
            self._handle_request_login_token(pkt, send_fn)
            return
        if pkt.command == CMD_REQUEST_LOGIN_TOKEN_EX:
            self._handle_request_login_token_ex(pkt, send_fn)
            return
        if pkt.command == CMD_PRE_SESSION_KEY:
            self._handle_pre_session_key(pkt, send_fn)
            return
        if pkt.command in (CMD_LOGIN, CMD_LOGIN_0F15):
            self._handle_login(pkt, addr, is_tcp, send_fn)
            return

        # Authenticated commands (encrypted with sessionKey)
        session = self.sessions.get(pkt.qq_num)
        if not session:
            log.warning("No active session for QQ=%d (cmd=%s)", pkt.qq_num, cmd_name(pkt.command))
            return

        plaintext = qq_decrypt(pkt.body, session.session_key)
        if plaintext is None:
            log.warning("Failed to decrypt cmd=%s for QQ=%d", cmd_name(pkt.command), pkt.qq_num)
            return

        session.last_active = time.time()
        session.client_ip = addr[0]
        session.client_port = addr[1]
        session.send_fn = send_fn
        session.is_tcp = is_tcp

        handler = {
            CMD_LOGOUT: self._handle_logout,
            CMD_KEEP_ALIVE: self._handle_keep_alive,
            CMD_CHANGE_STATUS: self._handle_change_status,
            CMD_GET_USER_INFO: self._handle_get_user_info,
            CMD_MODIFY_INFO: self._handle_modify_info,
            CMD_GET_FRIEND_LIST: self._handle_get_friend_list,
            CMD_GET_FRIEND_ONLINE: self._handle_get_friend_online,
            CMD_SEND_IM: self._handle_send_im,
            CMD_RECV_IM: self._handle_recv_im_ack,
            CMD_GROUP_NAME_OP: self._handle_group_name_op,
            CMD_DOWNLOAD_GROUP_FRIEND: self._handle_download_group_friend,
            CMD_UPLOAD_GROUP_FRIEND: self._handle_upload_group_friend,
            CMD_GET_LEVEL: self._handle_get_level,
            CMD_REQUEST_EXTRA_INFO: self._handle_extra_info,
            CMD_SIGNATURE_OP: self._handle_signature_op,
            CMD_REQUEST_KEY: self._handle_request_key,
            CMD_SEARCH_USER: self._handle_search_user,
            CMD_ADD_FRIEND: self._handle_simple_ok,
            CMD_ADD_FRIEND_AUTH: self._handle_simple_ok,
            CMD_ADD_FRIEND_EX: self._handle_add_friend_ex,
            CMD_DELETE_FRIEND: self._handle_delete_friend,
            CMD_QUN_CMD: self._handle_qun_stub,
            CMD_MEMO_OP: self._handle_simple_ok,
            CMD_WEATHER: self._handle_simple_ok,
        }.get(pkt.command)

        if handler:
            handler(pkt, session, plaintext, send_fn)
        else:
            log.info("Unhandled cmd=%s (0x%04X), ignoring", cmd_name(pkt.command), pkt.command)

    # ------------------------------------------------------------------
    # Pre-login handlers
    # ------------------------------------------------------------------

    def _handle_server_detect(self, pkt: ClientPacket, send_fn: Callable[[bytes], None]) -> None:
        # 0x0091: Use client-supplied rk0 (Eva uses 0x66*16; QQ2008 uses random rk0)
        reply_key = pkt.body[:16] if len(pkt.body) >= 16 else TQQ_CLIENT_KEY
        self._reply_enc(pkt, struct.pack(">H", SERVER_DETECT_OK), reply_key, send_fn)

    def _handle_request_login_token(self, pkt: ClientPacket, send_fn: Callable[[bytes], None]) -> None:
        token = secrets.token_bytes(24)
        self.login_tokens[pkt.qq_num] = token
        log.info("QQ=%d 0x0062 issued token (%dB): %s", pkt.qq_num, len(token), token.hex())
        if is_qq2008(pkt.version):
            # 0x0062 PreLT (QQ2008): 2-byte length 0x0018 + 24-byte PT (26B total)
            body = struct.pack(">H", len(token)) + token
        else:
            # 0x0062 (QQ2006/Eva): 0x00 + 1-byte length + token
            body = bytes([LOGIN_TOKEN_OK, len(token)]) + token
        self._reply(pkt, body, send_fn)

    @staticmethod
    def _build_captcha_png_field() -> bytes:
        # Valid 1x1 PNG padded with a trailing tEXt/zero area to match QQ2006 diagram Png(355) = 01 61 + 353B
        png_sig = b"\x89PNG\r\n\x1a\n"
        ihdr = (
            b"\x00\x00\x00\x0dIHDR"
            b"\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00"
            b"\x90wS\xde"
        )
        idat = b"\x00\x00\x00\x0cIDATx\x9cc\xf8\xcf\xc0\x00\x00\x03\x01\x01\x00\x18\xdd\x8d\xb0"
        iend = b"\x00\x00\x00\x00IEND\xaeB`\x82"
        png = png_sig + ihdr + idat + iend
        png_353 = png.ljust(353, b"\x00")[:353]
        return struct.pack(">H", len(png_353)) + png_353

    def _handle_request_login_token_ex(self, pkt: ClientPacket, send_fn: Callable[[bytes], None]) -> None:
        # 0x00BA: Request has rk1(16) + TEA(data, rk1)
        # Reply is encrypted with rk1 (Eva hardcodes 0x66*16; official QQ2006/2008 uses random rk1 / rk')
        req_type = LOGIN_TOKEN_SUB_TYPE_2008 if is_qq2008(pkt.version) else LOGIN_TOKEN_REQUEST
        reply_key = TQQ_CLIENT_KEY
        dec: bytes | None = None
        if len(pkt.body) >= 32:
            req_key = pkt.body[:16]
            reply_key = req_key
            dec = qq_decrypt(pkt.body[16:], req_key)
            if dec and len(dec) >= 1:
                if is_qq2008(pkt.version) and len(dec) >= 26:
                    # QQ2008: PT(25) | R35(5)=03 00 05 00 00 | 0(5)
                    req_type = dec[25]
                else:
                    req_type = dec[0]

        # QQ2006 captcha flow: ValidateCode_Respond (R25, 55B plain / 72B TEA)
        # Format: R25(5) [02 00 05 00 00 or 00 00 05 00 00] | 00(2) | VC(7) | VT(41)
        if not is_qq2008(pkt.version) and dec is not None and len(dec) >= 55 and req_type in (LOGIN_TOKEN_OK, LOGIN_TOKEN_VERIFY):
            vc_len = dec[8]
            vc_code = dec[9 : 9 + min(vc_len, 4)].decode("ascii", errors="ignore")
            vt_len = dec[14]
            vt_token = dec[15 : 15 + vt_len]
            pending = self.verify_tokens.pop(vt_token, None)
            if pending is not None and pending[0] == pkt.qq_num:
                log.info("QQ=%d 0x00BA ValidateCode_Respond verified (VC=%r, VT=%dB)", pkt.qq_num, vc_code, len(vt_token))
            else:
                log.info("QQ=%d 0x00BA ValidateCode_Respond accepted (VC=%r, VT=%dB)", pkt.qq_num, vc_code, len(vt_token))
            req_type = LOGIN_TOKEN_VERIFY

        # Optional QQ2006 captcha challenge: ValidateCode_Request (R151, 401B plain / 416B TEA)
        # Format: R151(5)=01 00 05 01 00 | VT(41)=0x28 + 40B | Png(355)=0x0161 + 353B
        elif not is_qq2008(pkt.version) and self.require_captcha and req_type == LOGIN_TOKEN_REQUEST:
            vt_token = secrets.token_bytes(40)
            self.verify_tokens[vt_token] = (pkt.qq_num, "0000")
            reply_plain = (
                struct.pack(">BHBB", LOGIN_TOKEN_REQUEST, 0x0005, LOGIN_TOKEN_NEED_VERIFY, 0x00)
                + bytes([len(vt_token)])
                + vt_token
                + self._build_captcha_png_field()
            )
            self._reply_enc(pkt, reply_plain, reply_key, send_fn)
            log.info("QQ=%d 0x00BA sent ValidateCode_Request (R151, %dB plain)", pkt.qq_num, len(reply_plain))
            return

        token = secrets.token_bytes(32)
        self.login_tokens[pkt.qq_num] = token
        # Format: type(1) | 0x0005(2) | reply_code(1)=0x00 | token_len(2)=0x0020 | token(32) => 38B (48B TEA)
        # Matches QQ2006 diagram: R15(5)=01 00 05 00 00 | LT(33)=20 + 32B (or R25(5)=02 00 05 00 00 | LT(33))
        reply_plain = struct.pack(">BHBH", req_type, 0x0005, LOGIN_TOKEN_OK, len(token)) + token
        self._reply_enc(pkt, reply_plain, reply_key, send_fn)

    def _get_or_register_user(self, qq_num: int) -> UserRecord | None:
        user = self.users.get(qq_num)
        if user is None and self.auto_register:
            user = UserRecord(qq_num=qq_num, password="password", nick=f"QQ{qq_num}")
            self.users[qq_num] = user
            self.save_db()
            log.info("Auto-registered QQ=%d", qq_num)
        return user

    def _handle_pre_session_key(self, pkt: ClientPacket, send_fn: Callable[[bytes], None]) -> None:
        # 0x00DD PreSK (QQ2008 0x115B):
        # Request: rk2(16) + TEA(449B, rk2)
        #   0..7: 00 5F 00 00 08 04 01 E0
        #   8..40: LT(33) = 0x20 + 32B
        #   41..74: PVS'(34) = 0x0020 + TEA(md5(pass) + 4 random bytes, M2P)
        if len(pkt.body) < 32:
            return
        rk2 = pkt.body[:16]
        pre_data = qq_decrypt(pkt.body[16:], rk2)
        if not pre_data or len(pre_data) < 75:
            log.warning("PreSK decrypt failed for QQ=%d", pkt.qq_num)
            return

        user = self._get_or_register_user(pkt.qq_num)
        if user is None:
            msg = encode_gb("帳號不存在")
            self._reply_enc(pkt, bytes([LOGIN_REPLY_PWD_ERROR]) + msg, rk2, send_fn)
            return

        pvs_prime_len = struct.unpack_from(">H", pre_data, 41)[0]
        pvs_prime_blob = pre_data[43 : 43 + pvs_prime_len]
        pvs_prime_plain = qq_decrypt(pvs_prime_blob, user.pwd_key)
        expected_md5 = md5_bytes(user.password.encode("utf-8"))
        if pvs_prime_plain is None or len(pvs_prime_plain) < 16 or pvs_prime_plain[:16] != expected_md5:
            log.info("PreSK wrong password for QQ=%d", pkt.qq_num)
            msg = encode_gb("密碼錯誤，請重新輸入")
            self._reply_enc(pkt, bytes([LOGIN_REPLY_PWD_ERROR]) + msg, rk2, send_fn)
            return

        tk = secrets.token_bytes(16)
        tt = struct.pack(">H", 56) + secrets.token_bytes(56)  # 58 bytes: 00 38 + 56B
        self.temp_sessions[tt] = (user.qq_num, tk)

        # Build 155-byte PreSK_Respond plaintext encrypted with M2P (168B TEA)
        #   *(7) | 00 20 + *(32) | 00 20 + *(32) | TT(58) | TK(16) | 0(6)
        reply = bytearray(155)
        reply[0] = 0x00
        struct.pack_into(">H", reply, 7, 32)
        reply[9:41] = secrets.token_bytes(32)
        struct.pack_into(">H", reply, 41, 32)
        reply[43:75] = secrets.token_bytes(32)
        reply[75:133] = tt
        reply[133:149] = tk
        # reply[149:155] are already 0x00

        self._reply_enc(pkt, bytes(reply), user.pwd_key, send_fn)
        log.info("QQ=%d PreSK (0x00DD) OK, issued TT(58B) + TK(16B)", user.qq_num)

    def _finish_login(
        self,
        pkt: ClientPacket,
        user: UserRecord,
        addr: tuple[str, int],
        is_tcp: bool,
        login_mode: int,
        send_fn: Callable[[bytes], None],
        reply_size: int = 184,
    ) -> None:
        initial_status = STATUS_INVISIBLE if login_mode == LOGIN_MODE_INVISIBLE else STATUS_ONLINE

        skey = secrets.token_bytes(16)
        fskey = file_session_key(user.qq_num, skey)
        now = int(time.time())

        last_ip_int = ip_to_int(user.last_login_ip)
        last_time = user.last_login_time or now
        user.last_login_ip = addr[0]
        user.last_login_time = now
        self.save_db()

        session = Session(
            qq_num=user.qq_num,
            session_key=skey,
            file_session_key=fskey,
            client_ip=addr[0],
            client_port=addr[1],
            version=pkt.version,
            status=initial_status,
            is_tcp=is_tcp,
            send_fn=send_fn,
        )
        self.sessions[user.qq_num] = session

        # QQ2006 (0x0F5F): 184B plaintext (200B TEA)
        # QQ2008 (0x115B): 284B plaintext (296B TEA)
        reply = bytearray(reply_size)
        reply[0] = LOGIN_REPLY_OK
        reply[1:17] = skey
        struct.pack_into(">I", reply, 17, user.qq_num)
        struct.pack_into(">I", reply, 21, ip_to_int(addr[0]))
        struct.pack_into(">H", reply, 25, addr[1] & 0xFFFF)
        struct.pack_into(">I", reply, 27, ip_to_int("127.0.0.1"))
        struct.pack_into(">H", reply, 31, self.port & 0xFFFF)
        struct.pack_into(">I", reply, 33, now)
        reply[39:63] = secrets.token_bytes(24)   # fileShareToken
        reply[83:115] = secrets.token_bytes(32)  # clientKey
        struct.pack_into(">I", reply, 115, 0x00000001)
        struct.pack_into(">I", reply, 127, last_ip_int)
        struct.pack_into(">I", reply, 131, last_time)

        self._reply_enc(pkt, bytes(reply), user.pwd_key, send_fn)
        log.info("QQ=%d (%s) logged in successfully (ver=0x%04X, status=%d, reply=%dB)",
                 user.qq_num, user.nick, pkt.version, initial_status, reply_size)

        # Notify online friends & flush offline messages
        self._broadcast_status(user.qq_num, initial_status)
        if user.offline_messages:
            for msg_body in user.offline_messages:
                session.push_encrypted(CMD_RECV_IM, msg_body)
            log.info("Delivered %d offline messages to QQ=%d", len(user.offline_messages), user.qq_num)
            user.offline_messages.clear()

    def _handle_login(self, pkt: ClientPacket, addr: tuple[str, int], is_tcp: bool, send_fn: Callable[[bytes], None]) -> None:
        if is_qq2008(pkt.version) and len(pkt.body) >= 58 + 16:
            # QQ2008 (0x115B): body = TT(58) + TEA(495B, TK)
            tt = pkt.body[:58]
            temp = self.temp_sessions.pop(tt, None)
            if not temp or temp[0] != pkt.qq_num:
                log.warning("Invalid/expired TempToken for QQ=%d", pkt.qq_num)
                return
            _, tk = temp
            login_data = qq_decrypt(pkt.body[58:], tk)
            if not login_data or len(login_data) < 89:
                log.warning("QQ2008 login decrypt failed for QQ=%d", pkt.qq_num)
                return
            user = self._get_or_register_user(pkt.qq_num)
            if user is None:
                return
            # 0(2) | *(33) | PVS(16) | *(37) | TYPE(1) | *(406)
            pvs_blob = login_data[35:51]
            if qq_decrypt(pvs_blob, user.pwd_key) is None:
                log.info("QQ2008 wrong password (PVS) for QQ=%d", pkt.qq_num)
                msg = encode_gb("密碼錯誤，請重新輸入")
                self._reply_enc(pkt, bytes([LOGIN_REPLY_PWD_ERROR]) + msg, tk, send_fn)
                return
            login_mode = login_data[88]
            self._finish_login(pkt, user, addr, is_tcp, login_mode, send_fn, reply_size=284)
            return

        # QQ2006 / Eva (0x0F5F) & 0x0F15 (0x0018): body = iniKey(16) + TEA(login_data, iniKey)
        if len(pkt.body) < 32:
            return
        ini_key = pkt.body[:16]
        login_data = qq_decrypt(pkt.body[16:], ini_key)
        if not login_data or len(login_data) < 32:
            user_for_probe = self.users.get(pkt.qq_num)
            qq_be = struct.pack(">I", pkt.qq_num)
            candidates: list[tuple[str, bytes]] = [
                ("client_key(0x66)", TQQ_CLIENT_KEY),
                ("zero_key", b"\x00" * 16),
                ("ones_key", b"\x01" * 16),
                ("qq_be_x4", qq_be * 4),
                ("qq_be_pad", qq_be.ljust(16, b"\x00")),
                ("body[4:20]", pkt.body[4:20]),
                ("body[8:24]", pkt.body[8:24]),
                ("body[16:32]", pkt.body[16:32]),
                ("body[20:36]", pkt.body[20:36]),
                ("body[-16:]", pkt.body[-16:]),
            ]
            if user_for_probe:
                candidates.insert(0, ("pwd_key(md5x2)", user_for_probe.pwd_key))
                candidates.insert(1, ("md5_pwd", md5_bytes(user_for_probe.password.encode("utf-8"))))
            tok = self.login_tokens.get(pkt.qq_num)
            if tok:
                if len(tok) >= 16:
                    candidates.append(("login_token[:16]", tok[:16]))
                    candidates.append(("login_token[-16:]", tok[-16:]))
                candidates.append(("md5(login_token)", md5_bytes(tok)))
                candidates.append(("md5(0018+token)", md5_bytes(b"\x00\x18" + tok)))

            matched = None
            for off in (0, 8, 16, 24, 32, 40, 48):
                if len(pkt.body) - off < 16 or (len(pkt.body) - off) % 8 != 0:
                    continue
                ct = pkt.body[off:]
                for kname, key in candidates:
                    dec = qq_decrypt(ct, key)
                    if dec is not None:
                        matched = (off, kname, key, dec)
                        break
                if matched:
                    break

            if matched:
                off, kname, key, dec = matched
                log.warning(
                    "Login decrypt PROBE MATCH for QQ=%d (ver=0x%04X, cmd=0x%04X, off=%d, key=%s, plain=%dB, head=%s)",
                    pkt.qq_num,
                    pkt.version,
                    pkt.command,
                    off,
                    kname,
                    len(dec),
                    dec[:64].hex(),
                )
            else:
                log.warning(
                    "Login decrypt failed for QQ=%d (ver=0x%04X, cmd=0x%04X, body=%dB, token=%s, body_hex=%s)",
                    pkt.qq_num,
                    pkt.version,
                    pkt.command,
                    len(pkt.body),
                    tok.hex() if tok else "",
                    pkt.body.hex(),
                )
            return

        auth_blob = login_data[:16]  # TEA("", passwordKey)
        user = self._get_or_register_user(pkt.qq_num)
        if user is None:
            msg = encode_gb("帳號不存在")
            self._reply_enc(pkt, bytes([LOGIN_REPLY_PWD_ERROR]) + msg, ini_key, send_fn)
            return

        if qq_decrypt(auth_blob, user.pwd_key) is None:
            log.info(
                "Wrong password for QQ=%d (ver=0x%04X, cmd=0x%04X, plain=%dB, head=%s)",
                pkt.qq_num,
                pkt.version,
                pkt.command,
                len(login_data),
                login_data[:32].hex(),
            )
            msg = encode_gb("密碼錯誤，請重新輸入")
            self._reply_enc(pkt, bytes([LOGIN_REPLY_PWD_ERROR]) + msg, ini_key, send_fn)
            return

        # Extract login mode (offset: PVS(16) + *(36) = 52; TYPE(1) = 0x0A normal or 0x28 invisible)
        # QQ2006 diagram: PVS(16) | *(36) | TYPE(1) | *(41) | LT(33) [offset 94..126] | *(322) => 449B (464B TEA)
        if len(login_data) >= 127 and login_data[94] == 0x20:
            lt_matches = login_data[95:127] == self.login_tokens.get(pkt.qq_num)
            log.debug("QQ=%d 0x0022 LT(33) present (matches_issued=%s)", pkt.qq_num, lt_matches)
        login_mode = login_data[52] if len(login_data) > 52 else 0x0A
        self._finish_login(pkt, user, addr, is_tcp, login_mode, send_fn, reply_size=184)

    # ------------------------------------------------------------------
    # Authenticated handlers
    # ------------------------------------------------------------------

    def _broadcast_status(self, qq_num: int, status: int) -> None:
        user = self.users.get(qq_num)
        sess = self.sessions.get(qq_num)
        if not user:
            return
        ip_int = ip_to_int(sess.client_ip) if sess else 0
        port = sess.client_port if sess else 0

        for fqq in user.friends:
            fsess = self.sessions.get(fqq)
            if not fsess:
                continue
            # FriendStatus (31 bytes) + 4 unknown bytes + receiver_qq (4 bytes)
            body = bytearray(39)
            struct.pack_into(">IBIHBBH", body, 0, qq_num, 0, ip_int, port & 0xFFFF, 0, status, 0)
            # bytes 15..30 = unknownKey (16 bytes zeros)
            struct.pack_into(">I", body, 35, fqq)
            fsess.push_encrypted(CMD_RECV_MSG_FRIEND_CHANGE_STATUS, bytes(body))

    def _handle_logout(self, pkt: ClientPacket, session: Session, _plain: bytes, _send_fn: Callable[[bytes], None]) -> None:
        qq = session.qq_num
        self.sessions.pop(qq, None)
        self._broadcast_status(qq, STATUS_OFFLINE)
        log.info("QQ=%d logged out", qq)

    def _handle_keep_alive(self, pkt: ClientPacket, session: Session, _plain: bytes, send_fn: Callable[[bytes], None]) -> None:
        body = struct.pack(
            ">BIIHHII",
            0x00,
            len(self.sessions),
            ip_to_int(session.client_ip),
            session.client_port & 0xFFFF,
            0x0000,
            int(time.time()),
            0x00000000,
        )
        self._reply_enc(pkt, body, session.session_key, send_fn)

    def _handle_change_status(self, pkt: ClientPacket, session: Session, plain: bytes, send_fn: Callable[[bytes], None]) -> None:
        if len(plain) >= 1:
            session.status = plain[0]
            self._broadcast_status(session.qq_num, session.status)
        self._reply_enc(pkt, bytes([CHANGE_STATUS_REPLY_OK]), session.session_key, send_fn)

    def _handle_get_user_info(self, pkt: ClientPacket, session: Session, plain: bytes, send_fn: Callable[[bytes], None]) -> None:
        try:
            target_qq = int(plain.decode("ascii", errors="ignore").strip("\x00 "))
        except ValueError:
            target_qq = session.qq_num
        user = self.users.get(target_qq) or UserRecord(qq_num=target_qq, password="", nick=f"QQ{target_qq}")
        payload = CONTACT_DIVIDER.join(encode_gb(f) for f in user.to_contact_fields())
        self._reply_enc(pkt, payload, session.session_key, send_fn)

    def _handle_modify_info(self, pkt: ClientPacket, session: Session, plain: bytes, send_fn: Callable[[bytes], None]) -> None:
        user = self.users.get(session.qq_num)
        if user:
            parts = plain.split(MODIFY_DELIMIT)
            # First two slots are old/new password; fields[1..] follow at index 2
            if len(parts) > 2:
                # Eva puts info.at(1) -> nick at parts[2]
                nick = decode_gb(parts[2]).strip("\x00")
                if nick:
                    user.nick = nick
            if len(parts) > 3:
                user.country = decode_gb(parts[3])
            if len(parts) > 4:
                user.province = decode_gb(parts[4])
            if len(parts) > 8:
                try:
                    user.age = int(decode_gb(parts[8]))
                except ValueError:
                    pass
            if len(parts) > 9:
                user.gender = decode_gb(parts[9])
            if len(parts) > 22:
                try:
                    user.face = int(decode_gb(parts[22]))
                except ValueError:
                    pass
            if len(parts) > 25:
                user.intro = decode_gb(parts[25])
            if len(parts) > 26:
                user.city = decode_gb(parts[26])
            self.save_db()
        self._reply_enc(pkt, str(session.qq_num).encode("ascii"), session.session_key, send_fn)

    def _handle_get_friend_list(self, pkt: ClientPacket, session: Session, _plain: bytes, send_fn: Callable[[bytes], None]) -> None:
        user = self.users.get(session.qq_num)
        buf = bytearray(struct.pack(">H", FRIEND_LIST_END))
        if user:
            for fqq in user.friends:
                fu = self.users.get(fqq)
                nick_bytes = encode_gb(fu.nick if fu else f"QQ{fqq}")[:250]
                face = fu.face if fu else 1
                age = fu.age if fu else 20
                gender = 1 if (fu and fu.gender == "女") else 0
                buf.extend(struct.pack(">IHBBB", fqq, face, age, gender, len(nick_bytes)))
                buf.extend(nick_bytes)
                buf.extend(b"\x00\x00\x00\x00")  # 2 unknown + extFlag + commonFlag
        self._reply_enc(pkt, bytes(buf), session.session_key, send_fn)

    def _handle_get_friend_online(self, pkt: ClientPacket, session: Session, _plain: bytes, send_fn: Callable[[bytes], None]) -> None:
        user = self.users.get(session.qq_num)
        buf = bytearray([FRIEND_ONLINE_LIST_END])
        if user:
            for fqq in user.friends:
                fsess = self.sessions.get(fqq)
                if not fsess or fsess.status == STATUS_INVISIBLE:
                    continue
                entry = bytearray(38)
                struct.pack_into(
                    ">IBIHBBH",
                    entry,
                    0,
                    fqq,
                    0,
                    ip_to_int(fsess.client_ip),
                    fsess.client_port & 0xFFFF,
                    0,
                    fsess.status,
                    0,
                )
                buf.extend(entry)
        self._reply_enc(pkt, bytes(buf), session.session_key, send_fn)

    def _handle_send_im(self, pkt: ClientPacket, session: Session, plain: bytes, send_fn: Callable[[bytes], None]) -> None:
        # ACK sender immediately with 0x00
        self._reply_enc(pkt, bytes([SEND_IM_REPLY_OK]), session.session_key, send_fn)

        if len(plain) < 50:
            return
        sender, receiver = struct.unpack_from(">II", plain, 0)
        # Layout of SendIM body (evaimsend.cpp):
        #   0..3 sender, 4..7 receiver, 8..9 version, 10..13 sender, 14..17 receiver,
        #   18..33 fileSessionKey, 34..35 contentType, 36..37 msgSeq, 38..41 sendTime,
        #   42..43 face, 44..46 zeros, 47 hasFont, 48.. rest
        version, _, _, _ = struct.unpack_from(">HIIH", plain, 8)
        content_type = struct.unpack_from(">H", plain, 34)[0]
        if content_type != IM_NORMAL_TEXT:
            return

        # Build ReceiveIMPacket body (evaimreceive.cpp):
        # Header (20 bytes):
        #   0..3 sender, 4..7 receiver, 8..11 intSequence, 12..15 senderIP, 16..17 senderPort, 18..19 type
        # Followed by NormalIMBase header + contents (plain[8:] matches Eva's NormalIMBase!)
        # Wait: replyKey is the first 16 bytes of ReceiveIMPacket body.
        im_header = struct.pack(
            ">IIIIHH",
            sender,
            receiver,
            pkt.sequence,
            ip_to_int(session.client_ip),
            session.client_port & 0xFFFF,
            RECV_IM_TO_BUDDY,
        )
        recv_body = im_header + plain[8:]

        target_sess = self.sessions.get(receiver)
        if target_sess:
            target_sess.push_encrypted(CMD_RECV_IM, recv_body)
            log.info("Routed IM from QQ=%d -> QQ=%d (%d bytes)", sender, receiver, len(recv_body))
        elif receiver in self.users:
            self.users[receiver].offline_messages.append(recv_body)
            log.info("Queued offline IM from QQ=%d -> QQ=%d", sender, receiver)

    def _handle_recv_im_ack(self, _pkt: ClientPacket, _session: Session, _plain: bytes, _send_fn: Callable[[bytes], None]) -> None:
        # Client acknowledges received IM with 16-byte replyKey; no reply needed.
        pass

    def _handle_group_name_op(self, pkt: ClientPacket, session: Session, plain: bytes, send_fn: Callable[[bytes], None]) -> None:
        user = self.users.get(session.qq_num)
        if not plain:
            return
        op = plain[0]
        if op == GROUP_NAME_DOWNLOAD:
            buf = bytearray([GROUP_NAME_DOWNLOAD, 0x01, 0x00, 0x00, 0x00, 0x00])
            if user:
                for idx, gname in enumerate(user.groups[1:], start=1):
                    raw = encode_gb(gname)[:16]
                    buf.append(idx)
                    buf.extend(raw.ljust(16, b"\x00"))
            self._reply_enc(pkt, bytes(buf), session.session_key, send_fn)
        elif op == GROUP_NAME_UPLOAD and user:
            groups = ["我的好友"]
            offset = 1
            while offset + 17 <= len(plain):
                raw_name = plain[offset + 1 : offset + 17].split(b"\x00", 1)[0]
                groups.append(decode_gb(raw_name))
                offset += 17
            user.groups = groups
            self.save_db()
            self._reply_enc(pkt, bytes([GROUP_NAME_UPLOAD, 0x00]), session.session_key, send_fn)

    def _handle_download_group_friend(self, pkt: ClientPacket, session: Session, _plain: bytes, send_fn: Callable[[bytes], None]) -> None:
        user = self.users.get(session.qq_num)
        buf = bytearray(b"\x01\x02\x00\x00\x00\x00" + struct.pack(">I", 0))
        if user:
            for fqq in user.friends:
                gid = user.friend_groups.get(str(fqq), 0)
                buf.extend(struct.pack(">IBB", fqq, ID_IS_FRIEND, (gid & 0x3F) << 2))
        self._reply_enc(pkt, bytes(buf), session.session_key, send_fn)

    def _handle_upload_group_friend(self, pkt: ClientPacket, session: Session, plain: bytes, send_fn: Callable[[bytes], None]) -> None:
        user = self.users.get(session.qq_num)
        if user:
            for i in range(0, len(plain) - 4, 5):
                fqq = struct.unpack_from(">I", plain, i)[0]
                gid = plain[i + 4]
                user.friend_groups[str(fqq)] = gid
            self.save_db()
        self._reply_enc(pkt, bytes([0x00]), session.session_key, send_fn)

    def _handle_get_level(self, pkt: ClientPacket, session: Session, plain: bytes, send_fn: Callable[[bytes], None]) -> None:
        buf = bytearray([0x00])
        for i in range(1, len(plain) - 3, 4):
            qq = struct.unpack_from(">I", plain, i)[0]
            u = self.users.get(qq)
            online_time = u.online_time if u else 10
            level = u.level if u else 1
            buf.extend(struct.pack(">IIHH", qq, online_time, level, 5))
        self._reply_enc(pkt, bytes(buf), session.session_key, send_fn)

    def _handle_extra_info(self, pkt: ClientPacket, session: Session, _plain: bytes, send_fn: Callable[[bytes], None]) -> None:
        user = self.users.get(session.qq_num)
        # replyCode(1)=0x01, offset(2)=0xFFFF, bitWidth(1)=0x04
        buf = bytearray(struct.pack(">BHB", 0x01, 0xFFFF, 0x04))
        ids = list(user.friends) + [session.qq_num] if user else [session.qq_num]
        for qq in ids:
            u = self.users.get(qq)
            flags = EXTRA_INFO_SIGNATURE if (u and u.signature) else 0
            buf.extend(struct.pack(">II", qq, flags))
        self._reply_enc(pkt, bytes(buf), session.session_key, send_fn)

    def _handle_signature_op(self, pkt: ClientPacket, session: Session, plain: bytes, send_fn: Callable[[bytes], None]) -> None:
        if not plain:
            return
        sub = plain[0]
        user = self.users.get(session.qq_num)
        if sub == SIGNATURE_MODIFY and user and len(plain) >= 3:
            sig_len = plain[2]
            user.signature = decode_gb(plain[3 : 3 + sig_len])
            user.signature_time = int(time.time())
            self.save_db()
            self._reply_enc(pkt, bytes([sub, 0x00]), session.session_key, send_fn)
        elif sub == SIGNATURE_DELETE and user:
            user.signature = ""
            user.signature_time = int(time.time())
            self.save_db()
            self._reply_enc(pkt, bytes([sub, 0x00]), session.session_key, send_fn)
        elif sub == SIGNATURE_REQUEST and len(plain) >= 3:
            buf = bytearray([sub, 0x00, 0x00, 0x00, 0x00, 0x00])
            count = struct.unpack_from(">H", plain, 1)[0]
            pos = 3
            for _ in range(count):
                if pos + 8 > len(plain):
                    break
                qq = struct.unpack_from(">I", plain, pos)[0]
                pos += 8
                u = self.users.get(qq)
                if u and u.signature:
                    sig_b = encode_gb(u.signature)[:255]
                    buf.extend(struct.pack(">IIB", qq, u.signature_time, len(sig_b)))
                    buf.extend(sig_b)
            self._reply_enc(pkt, bytes(buf), session.session_key, send_fn)

    def _handle_request_key(self, pkt: ClientPacket, session: Session, plain: bytes, send_fn: Callable[[bytes], None]) -> None:
        key_type = plain[0] if plain else 0x04
        key = secrets.token_bytes(16)
        token = secrets.token_bytes(24)
        body = bytes([key_type, 0x00]) + key + (b"\x00" * 12) + bytes([len(token)]) + token
        self._reply_enc(pkt, body, session.session_key, send_fn)

    def _handle_search_user(self, pkt: ClientPacket, session: Session, _plain: bytes, send_fn: Callable[[bytes], None]) -> None:
        self._reply_enc(pkt, encode_gb("-1"), session.session_key, send_fn)

    def _handle_add_friend_ex(self, pkt: ClientPacket, session: Session, plain: bytes, send_fn: Callable[[bytes], None]) -> None:
        target_qq = struct.unpack_from(">I", plain, 0)[0] if len(plain) >= 4 else 0
        user = self.users.get(session.qq_num)
        if user and target_qq in self.users and target_qq not in user.friends:
            user.friends.append(target_qq)
            self.save_db()
        # target_qq(4) | reply_code(1)=0x00 (possible) | auth_type(1)=0x00 (no auth)
        self._reply_enc(pkt, struct.pack(">IBB", target_qq, 0x00, 0x00), session.session_key, send_fn)

    def _handle_delete_friend(self, pkt: ClientPacket, session: Session, plain: bytes, send_fn: Callable[[bytes], None]) -> None:
        user = self.users.get(session.qq_num)
        if user:
            try:
                target_qq = int(plain.decode("ascii", errors="ignore").strip("\x00 "))
                if target_qq in user.friends:
                    user.friends.remove(target_qq)
                    self.save_db()
            except ValueError:
                pass
        self._reply_enc(pkt, bytes([0x00]), session.session_key, send_fn)

    def _handle_qun_stub(self, pkt: ClientPacket, session: Session, plain: bytes, send_fn: Callable[[bytes], None]) -> None:
        sub = plain[0] if plain else 0x00
        self._reply_enc(pkt, bytes([sub, 0x02]), session.session_key, send_fn)

    def _handle_simple_ok(self, pkt: ClientPacket, session: Session, _plain: bytes, send_fn: Callable[[bytes], None]) -> None:
        self._reply_enc(pkt, bytes([0x00]), session.session_key, send_fn)


class EvaUDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, core: EvaServerCore):
        self.core = core
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]
        log.info("UDP server listening on %s:%d", self.core.host, self.core.port)

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        def send_fn(payload: bytes) -> None:
            if self.transport:
                self.transport.sendto(payload, addr)

        self.core.handle_packet(data, addr, is_tcp=False, send_fn=send_fn)


async def handle_tcp_client(core: EvaServerCore, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    addr = writer.get_extra_info("peername") or ("127.0.0.1", 0)
    log.info("TCP connection from %s:%d", addr[0], addr[1])

    def send_fn(payload: bytes) -> None:
        if not writer.is_closing():
            writer.write(payload)

    try:
        while True:
            len_bytes = await reader.readexactly(2)
            pkt_len = struct.unpack(">H", len_bytes)[0]
            if pkt_len < 12:
                break
            rest = await reader.readexactly(pkt_len - 2)
            core.handle_packet(len_bytes + rest, (addr[0], addr[1]), is_tcp=True, send_fn=send_fn)
            await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionResetError):
        pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        log.info("TCP connection closed: %s:%d", addr[0], addr[1])


async def run_server(
    host: str,
    port: int,
    db_path: str,
    auto_register: bool,
    require_captcha: bool = False,
) -> None:
    core = EvaServerCore(
        db_path=db_path,
        host=host,
        port=port,
        auto_register=auto_register,
        require_captcha=require_captcha,
    )
    loop = asyncio.get_running_loop()

    udp_transport, _ = await loop.create_datagram_endpoint(
        lambda: EvaUDPProtocol(core),
        local_addr=(host, port),
    )
    tcp_server = await asyncio.start_server(
        lambda r, w: handle_tcp_client(core, r, w),
        host=host,
        port=port,
    )
    log.info("TCP server listening on %s:%d", host, port)

    try:
        async with tcp_server:
            await tcp_server.serve_forever()
    finally:
        udp_transport.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Eva (QQ2006 0x0F5F) compatible server")
    parser.add_argument("--host", default="0.0.0.0", help="Bind host (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8000, help="Bind port for UDP & TCP (default: 8000)")
    parser.add_argument("--db", default=str(Path(__file__).parent / "users.json"), help="User database JSON path")
    parser.add_argument("--auto-register", action="store_true", help="Auto-create unknown QQ accounts with password 'password'")
    parser.add_argument("--require-captcha", action="store_true", help="Enable QQ2006 0x00BA captcha challenge flow (R151/R25)")
    parser.add_argument("--debug", action="store_true", help="Enable debug logging")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )
    asyncio.run(run_server(args.host, args.port, args.db, args.auto_register, args.require_captcha))


if __name__ == "__main__":
    main()
