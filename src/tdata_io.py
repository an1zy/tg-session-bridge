"""Telegram Desktop (tdata) offline reader and writer."""

from __future__ import annotations

import hashlib
import os
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from src.crypto_ige import (
    DEFAULT_APP_VERSION,
    TDataError,
    TDataPasscodeError,
    compose_data_string,
    compute_data_name_key,
    create_local_key,
    decrypt_local,
    encrypt_local,
    pack_qbytearray,
    read_tdf_file,
    to_file_part,
    unpack_qbytearray,
    write_tdf_file,
)

DBI_MTP_AUTHORIZATION = 75
LSK_USER_SETTINGS = 0x09
DEFAULT_SETTINGS_KEY = 1851671142505648812
K_WIDE_IDS_TAG = -1
DEFAULT_KEY_FILE = "data"
MAX_ACCOUNTS = 3


@dataclass
class TDataAccount:
    """Single Telegram Desktop account slot extracted from or destined for tdata."""

    index: int
    user_id: int
    dc_id: int
    auth_key: bytes
    all_keys: Dict[int, bytes] = field(default_factory=dict)
    key_id: str = ""

    def __post_init__(self) -> None:
        if len(self.auth_key) == 256 and not self.key_id:
            digest = hashlib.sha1(self.auth_key).digest()
            self.key_id = digest[12:20].hex()
        if not self.all_keys and len(self.auth_key) == 256:
            self.all_keys = {self.dc_id: self.auth_key}


@dataclass
class TDataBundle:
    """Parsed tdata directory metadata and account slots."""

    path: Path
    version: int
    active_index: int
    has_passcode_hint: bool
    accounts: List[TDataAccount]


def resolve_tdata_dir(path: str | Path) -> Path:
    """Resolves either a direct tdata directory or a parent folder containing tdata/."""
    p = Path(path).expanduser().resolve()
    if not p.exists():
        raise TDataError(f"Path does not exist: {p}")
    if (p / "tdata").is_dir():
        sub = p / "tdata"
        if any((sub / f"key_data{sfx}").is_file() for sfx in ("s", "1", "0")):
            return sub
    if any((p / f"key_data{sfx}").is_file() for sfx in ("s", "1", "0")):
        return p
    raise TDataError(f"No key_datas found inside {p}")


def _parse_mtp_authorization(blob: bytes) -> tuple[int, int, Dict[int, bytes]]:
    """Parses serialized dbi.MtpAuthorization payload into (user_id, main_dc_id, keys_by_dc)."""
    if len(blob) < 12:
        raise TDataError("MtpAuthorization payload too short")
    off = 0
    user_id, main_dc_id = struct.unpack_from(">ii", blob, off)
    off += 8

    # Modern TDesktop writes int64(-1) tag before uint64 user_id + int32 dc_id
    if user_id == K_WIDE_IDS_TAG and main_dc_id == K_WIDE_IDS_TAG:
        if off + 12 > len(blob):
            raise TDataError("Truncated wide MtpAuthorization header")
        user_id, main_dc_id = struct.unpack_from(">qi", blob, off)
        off += 12

    if off + 4 > len(blob):
        raise TDataError("Missing key count in MtpAuthorization")
    key_count = struct.unpack_from(">i", blob, off)[0]
    off += 4
    if key_count < 0 or key_count > 64:
        raise TDataError(f"Invalid DC key count: {key_count}")

    keys: Dict[int, bytes] = {}
    for _ in range(key_count):
        if off + 4 + 256 > len(blob):
            raise TDataError("Truncated DC auth_key entry")
        dc_id = struct.unpack_from(">i", blob, off)[0]
        off += 4
        key_bytes = blob[off : off + 256]
        off += 256
        keys[dc_id] = key_bytes

    return user_id, main_dc_id, keys


def _serialize_mtp_authorization(account: TDataAccount) -> bytes:
    """Serializes account into TDesktop dbi.MtpAuthorization binary stream."""
    keys_map = dict(account.all_keys or {account.dc_id: account.auth_key})
    if account.dc_id not in keys_map:
        keys_map[account.dc_id] = account.auth_key

    parts = [
        struct.pack(">qqi", K_WIDE_IDS_TAG, int(account.user_id), int(account.dc_id)),
        struct.pack(">i", len(keys_map)),
    ]
    for dc_id, key_bytes in keys_map.items():
        if len(key_bytes) != 256:
            raise TDataError(f"AuthKey for DC {dc_id} must be 256 bytes")
        parts.append(struct.pack(">i", int(dc_id)) + key_bytes)
    parts.append(struct.pack(">i", 0))  # mtpKeysToDestroy count = 0
    return b"".join(parts)


def read_tdata(
    folder: str | Path,
    passcode: str = "",
    key_file: str = DEFAULT_KEY_FILE,
) -> TDataBundle:
    """Reads and decrypts accounts from a Telegram Desktop tdata directory offline."""
    tdata_dir = resolve_tdata_dir(folder)
    version, key_payload = read_tdf_file(tdata_dir, f"key_{key_file}")

    off = 0
    salt, off = unpack_qbytearray(key_payload, off)
    key_encrypted, off = unpack_qbytearray(key_payload, off)
    info_encrypted, off = unpack_qbytearray(key_payload, off)

    if len(salt) != 32:
        raise TDataError(f"Unexpected salt length in key_{key_file}: {len(salt)}")

    pass_bytes = passcode.encode("utf-8") if passcode else b""
    passcode_key = create_local_key(salt, pass_bytes)

    try:
        local_key_inner = decrypt_local(key_encrypted, passcode_key)
    except TDataPasscodeError as exc:
        if not passcode:
            raise TDataPasscodeError("This tdata is locked with a local passcode") from exc
        raise TDataPasscodeError("Incorrect local passcode for tdata") from exc

    if len(local_key_inner) < 256:
        raise TDataError("Decrypted localKey is shorter than 256 bytes")
    local_key = local_key_inner[:256]

    info_inner = decrypt_local(info_encrypted, local_key)
    if len(info_inner) < 4:
        raise TDataError("Empty account info block in key_datas")

    info_off = 0
    count = struct.unpack_from(">i", info_inner, info_off)[0]
    info_off += 4
    if count <= 0 or count > 16:
        raise TDataError(f"Invalid account slot count: {count}")

    indices: List[int] = []
    for _ in range(count):
        if info_off + 4 > len(info_inner):
            break
        indices.append(struct.unpack_from(">i", info_inner, info_off)[0])
        info_off += 4

    active_index = indices[0] if indices else 0
    if info_off + 4 <= len(info_inner):
        active_index = struct.unpack_from(">i", info_inner, info_off)[0]

    accounts: List[TDataAccount] = []
    for idx in indices:
        if idx < 0 or idx >= MAX_ACCOUNTS + 2:
            continue
        data_str = compose_data_string(key_file, idx)
        slot_stem = to_file_part(compute_data_name_key(data_str))
        try:
            _, mtp_payload = read_tdf_file(tdata_dir, slot_stem)
            mtp_enc, _ = unpack_qbytearray(mtp_payload, 0)
            mtp_inner = decrypt_local(mtp_enc, local_key)
        except TDataError:
            continue

        if len(mtp_inner) < 8:
            continue
        block_id = struct.unpack_from(">i", mtp_inner, 0)[0]
        if block_id != DBI_MTP_AUTHORIZATION:
            continue

        serialized, _ = unpack_qbytearray(mtp_inner, 4)
        user_id, main_dc_id, keys = _parse_mtp_authorization(serialized)
        main_key = keys.get(main_dc_id)
        if main_key is None and keys:
            first_dc = next(iter(keys))
            main_dc_id = first_dc
            main_key = keys[first_dc]
        if main_key is None:
            continue

        accounts.append(
            TDataAccount(
                index=idx,
                user_id=user_id,
                dc_id=main_dc_id,
                auth_key=main_key,
                all_keys=keys,
            )
        )

    if not accounts:
        raise TDataError("No valid authorized accounts found inside tdata")

    return TDataBundle(
        path=tdata_dir,
        version=version,
        active_index=active_index,
        has_passcode_hint=bool(passcode),
        accounts=accounts,
    )


def write_tdata(
    output_dir: str | Path,
    accounts: List[TDataAccount],
    passcode: str = "",
    key_file: str = DEFAULT_KEY_FILE,
    app_version: int = DEFAULT_APP_VERSION,
) -> Path:
    """Writes one or more accounts into a clean Telegram Desktop tdata directory."""
    if not accounts:
        raise TDataError("At least one account is required to build tdata")
    if len(accounts) > MAX_ACCOUNTS:
        raise TDataError(f"Telegram Desktop supports at most {MAX_ACCOUNTS} accounts per tdata")

    out_path = Path(output_dir).expanduser().resolve()
    if out_path.name.lower() != "tdata":
        tdata_dir = out_path / "tdata"
    else:
        tdata_dir = out_path
    tdata_dir.mkdir(parents=True, exist_ok=True)

    salt = os.urandom(32)
    local_key = os.urandom(256)
    pass_bytes = passcode.encode("utf-8") if passcode else b""
    passcode_key = create_local_key(salt, pass_bytes)

    key_encrypted = encrypt_local(local_key, passcode_key)

    slot_indices: List[int] = []
    for slot_idx, acc in enumerate(accounts):
        slot_indices.append(slot_idx)
        data_str = compose_data_string(key_file, slot_idx)
        slot_stem = to_file_part(compute_data_name_key(data_str))

        # Write <tdata>/<slot_stem>/maps (minimal lskUserSettings so TDesktop loads cleanly)
        slot_folder = tdata_dir / slot_stem
        map_inner = struct.pack(">IQ", LSK_USER_SETTINGS, DEFAULT_SETTINGS_KEY)
        map_encrypted = encrypt_local(map_inner, local_key)
        write_tdf_file(slot_folder, "map", [None, None, map_encrypted], version=app_version)

        # Write <tdata>/<slot_stem>s (dbi.MtpAuthorization)
        serialized_auth = _serialize_mtp_authorization(acc)
        mtp_inner = struct.pack(">i", DBI_MTP_AUTHORIZATION) + pack_qbytearray(serialized_auth)
        mtp_encrypted = encrypt_local(mtp_inner, local_key)
        write_tdf_file(tdata_dir, slot_stem, [mtp_encrypted], version=app_version)

    # Write <tdata>/key_datas
    info_parts = [struct.pack(">i", len(slot_indices))]
    info_parts.extend(struct.pack(">i", i) for i in slot_indices)
    info_parts.append(struct.pack(">i", slot_indices[0]))
    info_encrypted = encrypt_local(b"".join(info_parts), local_key)

    write_tdf_file(
        tdata_dir,
        f"key_{key_file}",
        [salt, key_encrypted, info_encrypted],
        version=app_version,
    )
    return tdata_dir
