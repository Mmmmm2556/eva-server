"""QQ2006 / Eva (EvaCrypt) 16-round TEA encryption and decryption.

Reverse-engineered directly from MagicGroup/eva:
  - src/libeva/evacrypt.cpp
  - src/libeva/evautil.cpp
  - src/api/evauser.cpp
"""

import hashlib
import os
import struct

DELTA = 0x9E3779B9
ROUNDS = 16
DECRYPT_SUM = (DELTA * ROUNDS) & 0xFFFFFFFF  # 0xE3779B90


def md5_bytes(data: bytes) -> bytes:
    return hashlib.md5(data).digest()


def password_key(password: str | bytes) -> bytes:
    """Eva computes passwordKey as double-MD5: MD5(MD5(password))."""
    if isinstance(password, str):
        password = password.encode("utf-8")
    return md5_bytes(md5_bytes(password))


def file_session_key(qq_num: int, session_key: bytes) -> bytes:
    """MD5(big_endian_u32(qq_num) + session_key)."""
    return md5_bytes(struct.pack(">I", qq_num) + session_key)


def tea_encipher(block: bytes, key: bytes) -> bytes:
    y, z = struct.unpack(">2I", block)
    a, b, c, d = struct.unpack(">4I", key)
    total = 0
    for _ in range(ROUNDS):
        total = (total + DELTA) & 0xFFFFFFFF
        y = (y + ((((z << 4) + a) ^ (z + total) ^ ((z >> 5) + b)) & 0xFFFFFFFF)) & 0xFFFFFFFF
        z = (z + ((((y << 4) + c) ^ (y + total) ^ ((y >> 5) + d)) & 0xFFFFFFFF)) & 0xFFFFFFFF
    return struct.pack(">2I", y, z)


def tea_decipher(block: bytes, key: bytes) -> bytes:
    y, z = struct.unpack(">2I", block)
    a, b, c, d = struct.unpack(">4I", key)
    total = DECRYPT_SUM
    for _ in range(ROUNDS):
        z = (z - ((((y << 4) + c) ^ (y + total) ^ ((y >> 5) + d)) & 0xFFFFFFFF)) & 0xFFFFFFFF
        y = (y - ((((z << 4) + a) ^ (z + total) ^ ((z >> 5) + b)) & 0xFFFFFFFF)) & 0xFFFFFFFF
        total = (total - DELTA) & 0xFFFFFFFF
    return struct.pack(">2I", y, z)


def _xor8(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def qq_encrypt(plaintext: bytes, key: bytes, deterministic: bool = False) -> bytes:
    """Encrypt plaintext using QQ's 16-round OICQ-TEA chaining mode."""
    if len(key) != 16:
        raise ValueError(f"TEA key must be 16 bytes, got {len(key)}")

    pad_len = (8 - ((len(plaintext) + 10) % 8)) % 8
    rand_byte = (lambda: 0xAD) if deterministic else (lambda: os.urandom(1)[0])

    header = bytes([(rand_byte() & 0xF8) | pad_len]) + bytes(rand_byte() for _ in range(pad_len + 2))
    raw = header + plaintext + (b"\x00" * 7)

    out = bytearray()
    prev_plain = b"\x00" * 8
    prev_crypt = b"\x00" * 8

    for i in range(0, len(raw), 8):
        block = raw[i : i + 8]
        xored_plain = _xor8(block, prev_crypt)
        crypt = _xor8(tea_encipher(xored_plain, key), prev_plain)
        out.extend(crypt)
        prev_plain = xored_plain
        prev_crypt = crypt

    return bytes(out)


def qq_decrypt(ciphertext: bytes, key: bytes) -> bytes | None:
    """Decrypt ciphertext using QQ's 16-round OICQ-TEA chaining mode.

    Returns None if length/padding/trailing-zero verification fails.
    """
    if len(key) != 16:
        return None
    if len(ciphertext) < 16 or len(ciphertext) % 8 != 0:
        return None

    prev_plain = tea_decipher(ciphertext[0:8], key)
    pad_len = prev_plain[0] & 0x07
    out = bytearray(prev_plain)

    prev_crypt = ciphertext[0:8]
    for i in range(8, len(ciphertext), 8):
        crypt = ciphertext[i : i + 8]
        xored_plain = tea_decipher(_xor8(crypt, prev_plain), key)
        plain = _xor8(xored_plain, prev_crypt)
        out.extend(plain)
        prev_plain = xored_plain
        prev_crypt = crypt

    # Verify trailing 7 zero bytes
    if out[-7:] != b"\x00" * 7:
        return None

    start = 1 + pad_len + 2
    end = len(out) - 7
    if start > end:
        return None
    return bytes(out[start:end])
