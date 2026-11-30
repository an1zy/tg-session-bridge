"""Pure-Python MTProto AES-256-IGE, Qt stream helpers, and TDF$ container I/O."""

from __future__ import annotations

import hashlib
import os
import struct
from pathlib import Path
from typing import Tuple

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

TDF_MAGIC = b"TDF$"
DEFAULT_APP_VERSION = 5008003  # 5.8.3 format compatible with TDesktop 3.x-5.x


class TDataError(Exception):
    """Base error for tdata binary parsing or cryptographic operations."""


class TDataPasscodeError(TDataError):
    """Raised when tdata requires a local passcode or the provided passcode is wrong."""


def _xor16(a: bytes, b: bytes) -> bytes:
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(16, "big")


def aes_ige256_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    """Encrypts 16-byte aligned data using AES-256 in IGE mode (MTProto spec)."""
    if len(key) != 32 or len(iv) != 32:
        raise ValueError("AES-256-IGE requires 32-byte key and 32-byte IV")
    if len(data) % 16 != 0:
        raise ValueError("AES-IGE input must be a multiple of 16 bytes")

    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    iv1 = iv[:16]  # y_{i-1}
    iv2 = iv[16:]  # x_{i-1}
    out = bytearray(len(data))

    for offset in range(0, len(data), 16):
        plain_blk = data[offset : offset + 16]
        cipher_blk = _xor16(encryptor.update(_xor16(plain_blk, iv1)), iv2)
        out[offset : offset + 16] = cipher_blk
        iv1 = cipher_blk
        iv2 = plain_blk

    return bytes(out)


def aes_ige256_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    """Decrypts 16-byte aligned data using AES-256 in IGE mode (MTProto spec)."""
    if len(key) != 32 or len(iv) != 32:
        raise ValueError("AES-256-IGE requires 32-byte key and 32-byte IV")
    if len(data) % 16 != 0:
        raise ValueError("AES-IGE input must be a multiple of 16 bytes")

    decryptor = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    iv1 = iv[:16]  # y_{i-1}
    iv2 = iv[16:]  # x_{i-1}
    out = bytearray(len(data))

    for offset in range(0, len(data), 16):
        cipher_blk = data[offset : offset + 16]
        plain_blk = _xor16(decryptor.update(_xor16(cipher_blk, iv2)), iv1)
        out[offset : offset + 16] = plain_blk
        iv1 = cipher_blk
        iv2 = plain_blk

    return bytes(out)


def prepare_aes_oldmtp(key_256: bytes, msg_key: bytes, send: bool = False) -> Tuple[bytes, bytes]:
    """Derives 32-byte AES key and 32-byte IV via Telegram old-MTProto KDF."""
    if len(key_256) != 256:
        raise TDataError(f"Expected 256-byte key, got {len(key_256)}")
    x = 0 if send else 8
    mk = msg_key[:16]

    sha1_a = hashlib.sha1(mk + key_256[x : x + 32]).digest()
    sha1_b = hashlib.sha1(
        key_256[x + 32 : x + 48] + mk + key_256[x + 48 : x + 64]
    ).digest()
    sha1_c = hashlib.sha1(key_256[x + 64 : x + 96] + mk).digest()
    sha1_d = hashlib.sha1(mk + key_256[x + 96 : x + 128]).digest()

    aes_key = sha1_a[:8] + sha1_b[8:20] + sha1_c[4:16]
    aes_iv = sha1_a[8:20] + sha1_b[:8] + sha1_c[16:20] + sha1_d[:8]
    return aes_key, aes_iv


def create_local_key(salt: bytes, passcode: bytes = b"") -> bytes:
    """Derives 256-byte local passcode key using TDesktop SHA-512 + PBKDF2-HMAC-SHA512."""
    prehash = hashlib.sha512(salt + passcode + salt).digest()
    iterations = 1 if not passcode else 100_000
    return hashlib.pbkdf2_hmac("sha512", prehash, salt, iterations, 256)


def create_legacy_local_key(salt: bytes, passcode: bytes = b"") -> bytes:
    """Derives 256-byte legacy local key (used in legacy map files)."""
    iterations = 1 if not passcode else 100_000
    return hashlib.pbkdf2_hmac("sha512", passcode, salt, iterations, 256)


def decrypt_local(encrypted: bytes, local_key: bytes) -> bytes:
    """Decrypts a TDesktop PrepareEncrypted blob and returns inner serialized payload."""
    size = len(encrypted)
    if size <= 16 or (size & 0x0F):
        raise TDataError(f"Invalid encrypted block size: {size}")

    full_len = size - 16
    encrypted_key = encrypted[:16]
    encrypted_data = encrypted[16:]

    aes_key, aes_iv = prepare_aes_oldmtp(local_key, encrypted_key, send=False)
    decrypted = aes_ige256_decrypt(encrypted_data, aes_key, aes_iv)

    if hashlib.sha1(decrypted).digest()[:16] != encrypted_key:
        raise TDataPasscodeError("Failed to decrypt block (incorrect local passcode or corrupted key)")

    data_len = int.from_bytes(decrypted[:4], "little")
    if data_len > len(decrypted) or data_len <= full_len - 16 or data_len < 4:
        raise TDataError(f"Corrupted inner block length: {data_len} / {len(decrypted)}")

    return decrypted[4:data_len]


def encrypt_local(inner_payload: bytes, local_key: bytes) -> bytes:
    """Wraps inner_payload with 4-byte length, random 16B alignment, SHA-1 key128, and AES-IGE."""
    raw_len = 4 + len(inner_payload)
    padded_len = (raw_len + 15) & ~15
    pad_bytes = os.urandom(padded_len - raw_len) if padded_len > raw_len else b""
    to_encrypt = raw_len.to_bytes(4, "little") + inner_payload + pad_bytes

    encrypted_key = hashlib.sha1(to_encrypt).digest()[:16]
    aes_key, aes_iv = prepare_aes_oldmtp(local_key, encrypted_key, send=False)
    cipher_data = aes_ige256_encrypt(to_encrypt, aes_key, aes_iv)
    return encrypted_key + cipher_data


def pack_qbytearray(data: bytes | None) -> bytes:
    """Serializes bytes in QDataStream QByteArray format (big-endian uint32 length or 0xFFFFFFFF)."""
    if data is None:
        return b"\xff\xff\xff\xff"
    return struct.pack(">I", len(data)) + data


def unpack_qbytearray(buf: bytes, offset: int) -> Tuple[bytes, int]:
    """Reads a QByteArray from big-endian QDataStream buffer."""
    if offset + 4 > len(buf):
        raise TDataError("Unexpected EOF reading QByteArray length")
    raw_len = struct.unpack_from(">I", buf, offset)[0]
    offset += 4
    if raw_len == 0xFFFFFFFF:
        return b"", offset
    if offset + raw_len > len(buf):
        raise TDataError(f"QByteArray truncated: needed {raw_len}, remaining {len(buf) - offset}")
    return buf[offset : offset + raw_len], offset + raw_len


def read_tdf_file(base_path: Path, stem: str) -> Tuple[int, bytes]:
    """Reads and MD5-verifies a TDF$ file trying suffixes 's', '1', '0'."""
    last_err: Exception | None = None
    for suffix in ("s", "1", "0"):
        candidate = base_path / f"{stem}{suffix}"
        if not candidate.is_file():
            continue
        raw = candidate.read_bytes()
        if len(raw) < 24 or raw[:4] != TDF_MAGIC:
            last_err = TDataError(f"Invalid TDF$ magic in {candidate.name}")
            continue
        version = struct.unpack_from("<I", raw, 4)[0]
        payload = raw[8:-16]
        expected_md5 = raw[-16:]
        digest = hashlib.md5(
            payload + struct.pack("<I", len(payload)) + struct.pack("<I", version) + TDF_MAGIC
        ).digest()
        if digest != expected_md5:
            last_err = TDataError(f"Checksum mismatch in {candidate.name}")
            continue
        return version, payload

    if last_err is not None:
        raise last_err
    raise TDataError(f"Missing tdata file: {stem}s")


def write_tdf_file(
    base_path: Path,
    stem: str,
    chunks: list[bytes | None],
    version: int = DEFAULT_APP_VERSION,
) -> Path:
    """Writes chunks as QByteArrays wrapped in TDF$ header + MD5 trailer."""
    base_path.mkdir(parents=True, exist_ok=True)
    payload = b"".join(pack_qbytearray(c) for c in chunks)
    md5_digest = hashlib.md5(
        payload + struct.pack("<I", len(payload)) + struct.pack("<I", version) + TDF_MAGIC
    ).digest()
    target = base_path / f"{stem}s"
    target.write_bytes(TDF_MAGIC + struct.pack("<I", version) + payload + md5_digest)
    return target


def compute_data_name_key(data_name: str) -> int:
    """Computes little-endian uint128 from UTF-8 MD5 of data slot name ('data', 'data#2', ...)."""
    return int.from_bytes(hashlib.md5(data_name.encode("utf-8")).digest(), "little")


def to_file_part(val: int) -> str:
    """Formats the lower 64 bits as TDesktop's 16-char uppercase hex directory/file name."""
    chars = []
    for _ in range(16):
        nib = val & 0xF
        chars.append(chr(ord("0") + nib) if nib < 10 else chr(ord("A") + nib - 10))
        val >>= 4
    return "".join(chars)


def compose_data_string(key_file: str, index: int) -> str:
    base = key_file.replace("#", "")
    return base if index == 0 else f"{base}#{index + 1}"
