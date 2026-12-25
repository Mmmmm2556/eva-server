"""Protocol constants and packet framing/parsing for MagicGroup/eva (QQ2006 0x0F5F)."""

import struct
from dataclasses import dataclass

TQQ_PACKET_TAG = 0x02
TQQ_PACKET_TAIL = 0x03

TQQ_CLIENT_0F15 = 0x0F15
TQQ_CLIENT_0F4B = 0x0F4B
TQQ_CLIENT_0F5F = 0x0F5F
TQQ_CLIENT_115B = 0x115B
TQQ_CLIENT_VERSION = TQQ_CLIENT_0F5F


def is_qq2008(version: int) -> bool:
    return version >= TQQ_CLIENT_115B

# Eva's fixed client key used in 0x0091 and 0x00BA (16 bytes of 0x66)
TQQ_CLIENT_KEY = b"\x66" * 16

# Commands (from src/libeva/evadefines.h)
CMD_LOGOUT = 0x0001
CMD_KEEP_ALIVE = 0x0002
CMD_MODIFY_INFO = 0x0004
CMD_SEARCH_USER = 0x0005
CMD_GET_USER_INFO = 0x0006
CMD_ADD_FRIEND = 0x0009
CMD_DELETE_FRIEND = 0x000A
CMD_ADD_FRIEND_AUTH = 0x000B
CMD_CHANGE_STATUS = 0x000D
CMD_ACK_SYS_MSG = 0x0012
CMD_SEND_IM = 0x0016
CMD_RECV_IM = 0x0017
CMD_DELETE_ME = 0x001C
CMD_LOGIN_0F15 = 0x0018
CMD_REQUEST_KEY = 0x001D
CMD_LOGIN = 0x0022
CMD_GET_FRIEND_LIST = 0x0026
CMD_GET_FRIEND_ONLINE = 0x0027
CMD_QUN_CMD = 0x0030
CMD_GROUP_NAME_OP = 0x003C
CMD_UPLOAD_GROUP_FRIEND = 0x003D
CMD_MEMO_OP = 0x003E
CMD_DOWNLOAD_GROUP_FRIEND = 0x0058
CMD_GET_LEVEL = 0x005C
CMD_ADVANCED_SEARCH = 0x0061
CMD_REQUEST_LOGIN_TOKEN = 0x0062
CMD_REQUEST_EXTRA_INFO = 0x0065
CMD_TEMP_SESSION_OP = 0x0066
CMD_SIGNATURE_OP = 0x0067
CMD_RECV_MSG_SYS = 0x0080
CMD_RECV_MSG_FRIEND_CHANGE_STATUS = 0x0081
CMD_SERVER_DETECT = 0x0091
CMD_WEATHER = 0x00A6
CMD_ADD_FRIEND_EX = 0x00A7
CMD_ADD_FRIEND_AUTH_EX = 0x00A8
CMD_ADD_FRIEND_AUTH_INFO = 0x00AE
CMD_VERIFY_ADDING_MSG = 0x00B5
CMD_ADD_FRIEND_AUTH_QUESTION = 0x00B7
CMD_REQUEST_LOGIN_TOKEN_EX = 0x00BA
CMD_LOGIN_LOCATION_CHECK = 0x00DA
CMD_PRE_SESSION_KEY = 0x00DD

CMD_NAMES = {
    v: k.removeprefix("CMD_")
    for k, v in list(globals().items())
    if k.startswith("CMD_") and isinstance(v, int)
}

# Reply codes
LOGIN_REPLY_OK = 0x00
LOGIN_REPLY_REDIRECT = 0x01
LOGIN_REPLY_PWD_ERROR = 0x05
LOGIN_REPLY_NEED_REACTIVATE = 0x06
LOGIN_REPLY_PWD_ERROR_EX = 0x09
LOGIN_REPLY_REDIRECT_EX = 0x0A

LOGIN_TOKEN_OK = 0x00
LOGIN_TOKEN_REQUEST = 0x01
LOGIN_TOKEN_VERIFY = 0x02
LOGIN_TOKEN_NEED_VERIFY = 0x01
LOGIN_TOKEN_SUB_TYPE_2008 = 0x03

CHANGE_STATUS_REPLY_OK = 0x30
SEND_IM_REPLY_OK = 0x00
SERVER_DETECT_OK = 0x0000

# Status codes (decimal in evadefines.h)
STATUS_ONLINE = 10
STATUS_OFFLINE = 20
STATUS_LEAVE = 30
STATUS_INVISIBLE = 40

# Login mode
LOGIN_MODE_NORMAL = 0x0A
LOGIN_MODE_INVISIBLE = 0x28

# Group / friend constants
GROUP_NAME_DOWNLOAD = 0x01
GROUP_NAME_UPLOAD = 0x02
FRIEND_LIST_END = 0xFFFF
FRIEND_ONLINE_LIST_END = 0xFF
ID_IS_FRIEND = 0x01
ID_IS_QUN = 0x04

# IM constants
RECV_IM_TO_BUDDY = 0x0009
RECV_IM_FROM_BUDDY_2006 = 0x0084
RECV_IM_SYS_MESSAGE = 0x0030
IM_NORMAL_TEXT = 0x000B
IM_NORMAL_REPLY = 0x01
IM_ENCODING_GB = 0x8602

# Extra info flags
EXTRA_INFO_SIGNATURE = 0x0040
SIGNATURE_MODIFY = 0x01
SIGNATURE_DELETE = 0x02
SIGNATURE_REQUEST = 0x03

# Field separators
CONTACT_DIVIDER = b"\x1e"  # GetUserInfo reply
MODIFY_DELIMIT = b"\x1f"   # ModifyInfo request
CONTACT_FIELDS = 37


def cmd_name(cmd: int) -> str:
    return CMD_NAMES.get(cmd, f"0x{cmd:04X}")


def encode_gb(text: str) -> bytes:
    return text.encode("gb18030", errors="replace")


def decode_gb(data: bytes) -> str:
    return data.decode("gb18030", errors="replace")


def ip_to_int(ip_str: str) -> int:
    try:
        parts = [int(p) for p in ip_str.split(".")]
        if len(parts) == 4:
            return (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]
    except Exception:
        pass
    return 0x7F000001  # 127.0.0.1


@dataclass
class ClientPacket:
    version: int
    command: int
    sequence: int
    qq_num: int
    body: bytes
    is_tcp: bool


def parse_client_packet(data: bytes, is_tcp: bool = False) -> ClientPacket | None:
    """Parse a client-to-server Eva packet.

    Layout (UDP):
      tag(1)=0x02 | version(2) | command(2) | sequence(2) | qq(4) | body | tail(1)=0x03
    Layout (TCP):
      length(2) | tag(1)=0x02 | version(2) | command(2) | sequence(2) | qq(4) | body | tail(1)=0x03
    """
    offset = 2 if is_tcp else 0
    if len(data) < offset + 12:
        return None
    if data[offset] != TQQ_PACKET_TAG or data[-1] != TQQ_PACKET_TAIL:
        return None
    version, command, sequence, qq_num = struct.unpack(">HHHI", data[offset + 1 : offset + 11])
    body = data[offset + 11 : -1]
    return ClientPacket(
        version=version,
        command=command,
        sequence=sequence,
        qq_num=qq_num,
        body=body,
        is_tcp=is_tcp,
    )


def build_server_packet(version: int, command: int, sequence: int, body: bytes, is_tcp: bool = False) -> bytes:
    """Build a server-to-client Eva packet.

    Note: server->client header intentionally omits qq_num (matches Eva's Packet ctor).
    Layout (UDP):
      tag(1)=0x02 | version(2) | command(2) | sequence(2) | body | tail(1)=0x03
    Layout (TCP):
      length(2) | tag(1)=0x02 | version(2) | command(2) | sequence(2) | body | tail(1)=0x03
    """
    core = struct.pack(">BHHH", TQQ_PACKET_TAG, version, command, sequence) + body + bytes([TQQ_PACKET_TAIL])
    if is_tcp:
        return struct.pack(">H", len(core) + 2) + core
    return core


def build_client_packet(version: int, command: int, sequence: int, qq_num: int, body: bytes, is_tcp: bool = False) -> bytes:
    """Build a client-to-server Eva packet (used by test_client.py)."""
    core = struct.pack(">BHHHI", TQQ_PACKET_TAG, version, command, sequence, qq_num) + body + bytes([TQQ_PACKET_TAIL])
    if is_tcp:
        return struct.pack(">H", len(core) + 2) + core
    return core
