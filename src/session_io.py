"""Telethon SQLite (.session), companion (.json), and StringSession v1 I/O."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import socket
import sqlite3
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Optional

from src.crypto_ige import TDataError

DC_INFO: Dict[int, Dict[str, Any]] = {
    1: {"ip": "149.154.175.53", "port": 443, "region": "DC1 · Miami, US"},
    2: {"ip": "149.154.167.51", "port": 443, "region": "DC2 · Amsterdam, NL"},
    3: {"ip": "149.154.175.100", "port": 443, "region": "DC3 · Miami, US"},
    4: {"ip": "149.154.167.91", "port": 443, "region": "DC4 · Amsterdam, NL"},
    5: {"ip": "91.108.56.130", "port": 443, "region": "DC5 · Singapore, SG"},
}

API_PROFILES: Dict[str, Dict[str, Any]] = {
    "tdesktop": {
        "label": "Telegram Desktop (2040)",
        "app_id": 2040,
        "app_hash": "b18441a1ff607e10a989891a5462e627",
        "sdk": "Windows 11",
        "device": "PC 64bit",
        "app_version": "5.8.3 x64",
        "lang_pack": "tdesktop",
        "system_lang_pack": "en-US",
    },
    "android": {
        "label": "Telegram Android (6)",
        "app_id": 6,
        "app_hash": "eb06d4abfb49dc3eeb1aeb98ae0f581e",
        "sdk": "SDK 34",
        "device": "Samsung SM-S928B",
        "app_version": "11.5.2 (5543)",
        "lang_pack": "android",
        "system_lang_pack": "en-US",
    },
    "macos": {
        "label": "Telegram macOS (2834)",
        "app_id": 2834,
        "app_hash": "68875f756c9b437a8b916ca3de215815",
        "sdk": "macOS 15.1",
        "device": "MacBookPro18,3",
        "app_version": "11.4",
        "lang_pack": "macos",
        "system_lang_pack": "en-US",
    },
}

TELETHON_SQLITE_VERSION = 7


@dataclass
class TelethonSessionData:
    """Normalized representation of a Telethon .session + optional .json metadata."""

    dc_id: int
    server_address: str
    port: int
    auth_key: bytes
    user_id: int = 0
    phone: str = ""
    username: str = ""
    first_name: str = ""
    last_name: str = ""
    two_fa: str = ""
    app_id: int = 2040
    app_hash: str = "b18441a1ff607e10a989891a5462e627"
    device: str = "PC 64bit"
    sdk: str = "Windows 11"
    app_version: str = "5.8.3 x64"
    lang_pack: str = "tdesktop"
    system_lang_pack: str = "en-US"
    extra_json: Dict[str, Any] = field(default_factory=dict)
    source_path: Optional[Path] = None
    json_path: Optional[Path] = None

    @property
    def key_id(self) -> str:
        return hashlib.sha1(self.auth_key).digest()[12:20].hex() if len(self.auth_key) == 256 else ""

    @property
    def dc_region(self) -> str:
        return DC_INFO.get(self.dc_id, {}).get("region", f"DC{self.dc_id} · Custom")


def encode_string_session(dc_id: int, server_address: str, port: int, auth_key: bytes) -> str:
    """Encodes session into Telethon v1 StringSession."""
    if len(auth_key) != 256:
        raise TDataError("AuthKey must be 256 bytes for StringSession")
    ip_obj = ipaddress.ip_address(server_address)
    ip_bytes = ip_obj.packed
    payload = struct.pack(f">B{len(ip_bytes)}sH256s", int(dc_id), ip_bytes, int(port), auth_key)
    return "1" + base64.urlsafe_b64encode(payload).decode("ascii")


def decode_string_session(session_str: str) -> TelethonSessionData:
    """Decodes a Telethon v1 StringSession string offline."""
    raw = session_str.strip()
    if not raw or raw[0] != "1":
        raise TDataError("Only Telethon StringSession v1 (starting with '1') is supported")
    body = raw[1:]
    pad = (-len(body)) % 4
    try:
        decoded = base64.urlsafe_b64decode(body + ("=" * pad))
    except Exception as exc:
        raise TDataError(f"Invalid Base64 in StringSession: {exc}") from exc

    if len(decoded) == 263:
        ip_len = 4
        af = socket.AF_INET
    elif len(decoded) == 275:
        ip_len = 16
        af = socket.AF_INET6
    else:
        raise TDataError(f"Unexpected StringSession payload length: {len(decoded)}")

    dc_id, ip_bytes, port, auth_key = struct.unpack(f">B{ip_len}sH256s", decoded)
    server_ip = socket.inet_ntop(af, ip_bytes)
    return TelethonSessionData(
        dc_id=dc_id,
        server_address=server_ip,
        port=port,
        auth_key=auth_key,
    )


def find_companion_json(session_path: Path) -> Optional[Path]:
    """Looks for a matching <stem>.json file alongside a .session file."""
    direct = session_path.with_suffix(".json")
    if direct.is_file():
        return direct
    return None


def _parse_int(val: Any, default: int = 0) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _infer_entity_meta(cur: sqlite3.Cursor) -> tuple[int, str, str, str]:
    try:
        ent = cur.execute(
            "SELECT id, username, phone, name FROM entities WHERE id > 0 ORDER BY date DESC LIMIT 1"
        ).fetchone()
    except sqlite3.Error:
        return 0, "", "", ""
    if not ent:
        return 0, "", "", ""
    return (
        _parse_int(ent[0], 0),
        str(ent[1] or ""),
        str(ent[2] or "") if ent[2] else "",
        str(ent[3] or ""),
    )


def read_telethon_session(
    session_path: str | Path,
    json_path: str | Path | None = None,
) -> TelethonSessionData:
    """Reads a Telethon SQLite .session file and optional companion .json metadata."""
    sp = Path(session_path).expanduser().resolve()
    if not sp.is_file():
        raise TDataError(f"Session file not found: {sp}")

    conn = sqlite3.connect(f"file:{sp}?mode=ro", uri=True)
    try:
        cur = conn.cursor()
        cols = {row[1] for row in cur.execute("PRAGMA table_info(sessions)").fetchall()}
        if not cols:
            raise TDataError(f"Missing 'sessions' table in {sp.name}")

        inferred_uid = 0
        inferred_phone = ""
        inferred_user = ""
        inferred_name = ""
        inferred_app_id = 0

        if {"dc_id", "server_address", "port", "auth_key"}.issubset(cols):
            row = cur.execute(
                "SELECT dc_id, server_address, port, auth_key FROM sessions LIMIT 1"
            ).fetchone()
            if not row:
                raise TDataError(f"No session row inside {sp.name}")
            dc_id, server_address, port, auth_key = row
        elif {"dc_id", "auth_key"}.issubset(cols):
            # Pyrogram SQLite session schema fallback
            select_cols = ["dc_id", "auth_key"]
            if "user_id" in cols:
                select_cols.append("user_id")
            if "api_id" in cols:
                select_cols.append("api_id")
            row = cur.execute(f"SELECT {', '.join(select_cols)} FROM sessions LIMIT 1").fetchone()
            if not row:
                raise TDataError(f"No session row inside {sp.name}")
            dc_id = row[0]
            auth_key = row[1]
            idx = 2
            if "user_id" in cols:
                inferred_uid = _parse_int(row[idx], 0)
                idx += 1
            if "api_id" in cols:
                inferred_app_id = _parse_int(row[idx], 0)
            server_address = DC_INFO.get(int(dc_id), {}).get("ip", "149.154.167.51")
            port = 443
        else:
            raise TDataError(f"Unsupported SQLite session schema in {sp.name}")

        if not isinstance(auth_key, (bytes, bytearray)) or len(auth_key) != 256:
            raise TDataError(f"Missing or invalid 256-byte auth_key in {sp.name}")
        auth_key = bytes(auth_key)

        if not inferred_uid:
            inferred_uid, inferred_user, inferred_phone, inferred_name = _infer_entity_meta(cur)
    except sqlite3.Error as exc:
        raise TDataError(f"Failed to read SQLite session {sp.name}: {exc}") from exc
    finally:
        conn.close()

    jp = Path(json_path).expanduser().resolve() if json_path else find_companion_json(sp)
    meta: Dict[str, Any] = {}
    if jp and jp.is_file():
        try:
            loaded = json.loads(jp.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                meta = loaded
        except Exception as exc:
            raise TDataError(f"Invalid companion JSON ({jp.name}): {exc}") from exc

    user_id = _parse_int(meta.get("user_id") or meta.get("id"), inferred_uid)
    phone = str(meta.get("phone") or inferred_phone or "").strip()
    username = str(meta.get("username") or inferred_user or "").lstrip("@").strip()
    first_name = str(meta.get("first_name") or inferred_name or "").strip()
    last_name = str(meta.get("last_name") or "").strip()
    two_fa = str(meta.get("twoFA") or meta.get("two_fa") or meta.get("password") or "").strip()

    return TelethonSessionData(
        dc_id=int(dc_id),
        server_address=str(server_address or DC_INFO.get(int(dc_id), {}).get("ip", "149.154.167.51")),
        port=int(port or 443),
        auth_key=auth_key,
        user_id=user_id,
        phone=phone,
        username=username,
        first_name=first_name,
        last_name=last_name,
        two_fa=two_fa,
        app_id=_parse_int(meta.get("app_id") or meta.get("api_id"), inferred_app_id or 2040),
        app_hash=str(meta.get("app_hash") or meta.get("api_hash") or API_PROFILES["tdesktop"]["app_hash"]),
        device=str(meta.get("device") or API_PROFILES["tdesktop"]["device"]),
        sdk=str(meta.get("sdk") or API_PROFILES["tdesktop"]["sdk"]),
        app_version=str(meta.get("app_version") or API_PROFILES["tdesktop"]["app_version"]),
        lang_pack=str(meta.get("lang_pack") or "tdesktop"),
        system_lang_pack=str(meta.get("system_lang_pack") or "en-US"),
        extra_json=meta,
        source_path=sp,
        json_path=jp if jp and jp.is_file() else None,
    )


def write_telethon_session_and_json(
    output_dir: str | Path,
    stem: str,
    dc_id: int,
    auth_key: bytes,
    user_id: int = 0,
    profile_key: str = "tdesktop",
    custom_app_id: int | None = None,
    custom_app_hash: str | None = None,
    extra_meta: Dict[str, Any] | None = None,
) -> tuple[Path, Path]:
    """Writes a standard Telethon v7 SQLite .session file and companion .json file."""
    if len(auth_key) != 256:
        raise TDataError("Cannot write .session: auth_key must be 256 bytes")

    out_dir = Path(output_dir).expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    safe_stem = "".join(ch if ch.isalnum() or ch in ("-", "_", ".") else "_" for ch in stem).strip("._") or "account"

    session_file = out_dir / f"{safe_stem}.session"
    json_file = out_dir / f"{safe_stem}.json"

    if session_file.exists():
        session_file.unlink()

    dc_meta = DC_INFO.get(int(dc_id), DC_INFO[2])
    server_ip = dc_meta["ip"]
    port = int(dc_meta["port"])

    conn = sqlite3.connect(str(session_file))
    try:
        cur = conn.cursor()
        cur.execute("CREATE TABLE version (version INTEGER PRIMARY KEY)")
        cur.execute(
            "CREATE TABLE sessions (dc_id INTEGER PRIMARY KEY, server_address TEXT, port INTEGER, auth_key BLOB, takeout_id INTEGER)"
        )
        cur.execute(
            "CREATE TABLE entities (id INTEGER PRIMARY KEY, hash INTEGER NOT NULL, username TEXT, phone INTEGER, name TEXT, date INTEGER)"
        )
        cur.execute(
            "CREATE TABLE sent_files (md5_digest BLOB, file_size INTEGER, type INTEGER, id INTEGER, hash INTEGER, PRIMARY KEY(md5_digest, file_size, type))"
        )
        cur.execute(
            "CREATE TABLE update_state (id INTEGER PRIMARY KEY, pts INTEGER, qts INTEGER, date INTEGER, seq INTEGER)"
        )

        cur.execute("INSERT INTO version VALUES (?)", (TELETHON_SQLITE_VERSION,))
        cur.execute(
            "INSERT INTO sessions VALUES (?, ?, ?, ?, ?)",
            (int(dc_id), server_ip, port, sqlite3.Binary(auth_key), None),
        )
        if user_id:
            cur.execute(
                "INSERT INTO entities VALUES (?, ?, ?, ?, ?, ?)",
                (int(user_id), 0, None, None, None, int(time.time())),
            )
        conn.commit()
    finally:
        conn.close()

    profile = API_PROFILES.get(profile_key, API_PROFILES["tdesktop"])
    app_id = int(custom_app_id) if custom_app_id else int(profile["app_id"])
    app_hash = (custom_app_hash or profile["app_hash"]).strip()

    json_payload: Dict[str, Any] = {
        "session_file": safe_stem,
        "phone": "",
        "user_id": int(user_id),
        "app_id": app_id,
        "app_hash": app_hash,
        "sdk": profile["sdk"],
        "app_version": profile["app_version"],
        "device": profile["device"],
        "lang_pack": profile["lang_pack"],
        "system_lang_pack": profile["system_lang_pack"],
        "twoFA": "",
        "first_name": "",
        "last_name": "",
        "username": "",
        "dc_id": int(dc_id),
        "register_time": int(time.time()),
        "proxy": None,
        "ipv6": False,
    }
    if extra_meta:
        for k in ("phone", "twoFA", "first_name", "last_name", "username"):
            if extra_meta.get(k):
                json_payload[k] = extra_meta[k]

    json_file.write_text(json.dumps(json_payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return session_file, json_file
