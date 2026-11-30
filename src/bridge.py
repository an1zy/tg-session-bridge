"""High-level offline inspector and bidirectional batch/single converter."""

from __future__ import annotations

import base64
import shutil
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Dict, List

from src.crypto_ige import TDataError
from src.session_io import (
    API_PROFILES,
    DC_INFO,
    decode_string_session,
    encode_string_session,
    read_telethon_session,
    write_telethon_session_and_json,
)
from src.tdata_io import TDataAccount, read_tdata, write_tdata


def safe_extract_zip(zip_path: str | Path, dest_dir: str | Path) -> Path:
    """Safely extracts a .zip archive guarding against ZipSlip path traversal."""
    zp = Path(zip_path).expanduser().resolve()
    dest = Path(dest_dir).expanduser().resolve()
    dest.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zp, "r") as zf:
        for member in zf.infolist():
            if member.is_dir():
                continue
            target = (dest / member.filename).resolve()
            if not str(target).startswith(str(dest)):
                raise TDataError(f"Unsafe path in archive: {member.filename}")
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(member, "r") as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst)
    return dest


def stage_dropped_entries(entries: List[Dict[str, str]], staging_root: str | Path) -> Dict[str, Any]:
    """Stages drag-and-dropped files/folders/zips into a temp dir and scans all sessions/tdata."""
    root = Path(staging_root).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    for item in entries:
        rel = item.get("relativePath", "").lstrip("/\\")
        b64 = item.get("dataBase64", "")
        if not rel or not b64:
            continue
        target = (root / rel).resolve()
        if not str(target).startswith(str(root)):
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(base64.b64decode(b64))

    for zfile in list(root.rglob("*.zip")):
        extract_dir = zfile.parent / f"_unzip_{zfile.stem}"
        try:
            safe_extract_zip(zfile, extract_dir)
        except Exception:
            continue

    return scan_batch_folder(root)


def scan_paths_or_zips(paths: List[str], temp_root: str | Path | None = None) -> Dict[str, Any]:
    """Collects tdata dirs and .session files from a mixed list of folders, .session, or .zip paths."""
    tdata_dirs: List[str] = []
    seen_td: set[str] = set()
    sessions: List[Dict[str, str | None]] = []
    seen_sess: set[str] = set()

    extract_base = Path(temp_root) if temp_root else Path(tempfile.mkdtemp(prefix="tg_bridge_"))

    def add_scan(sub: Dict[str, Any]) -> None:
        for td in sub["tdataDirs"]:
            if td not in seen_td:
                seen_td.add(td)
                tdata_dirs.append(td)
        for s in sub["sessions"]:
            sp = str(s["sessionPath"])
            if sp not in seen_sess:
                seen_sess.add(sp)
                sessions.append(s)

    for raw_p in paths:
        p = Path(raw_p).expanduser().resolve()
        if p.is_dir():
            add_scan(scan_batch_folder(p))
        elif p.is_file() and p.suffix.lower() == ".zip":
            dest = extract_base / p.stem
            safe_extract_zip(p, dest)
            add_scan(scan_batch_folder(dest))
        elif p.is_file() and p.suffix.lower() == ".session":
            sp_str = str(p)
            if sp_str not in seen_sess:
                seen_sess.add(sp_str)
                jp = p.with_suffix(".json")
                sessions.append({
                    "sessionPath": sp_str,
                    "jsonPath": str(jp) if jp.is_file() else None,
                    "name": p.stem,
                })

    return {"tdataDirs": sorted(tdata_dirs), "sessions": sessions, "stagingDir": str(extract_base)}


def inspect_tdata_folder(folder: str | Path, passcode: str = "") -> Dict[str, Any]:
    """Inspects a tdata folder offline and returns account slots + StringSession previews."""
    bundle = read_tdata(folder, passcode=passcode)
    items: List[Dict[str, Any]] = []
    for acc in bundle.accounts:
        dc_meta = DC_INFO.get(acc.dc_id, {"ip": "149.154.167.51", "port": 443, "region": f"DC{acc.dc_id}"})
        string_sess = encode_string_session(acc.dc_id, dc_meta["ip"], dc_meta["port"], acc.auth_key)
        items.append({
            "slotIndex": acc.index,
            "isActive": acc.index == bundle.active_index,
            "userId": acc.user_id,
            "dcId": acc.dc_id,
            "dcRegion": dc_meta["region"],
            "serverAddress": dc_meta["ip"],
            "port": dc_meta["port"],
            "keyId": acc.key_id,
            "extraDcCount": max(0, len(acc.all_keys) - 1),
            "stringSession": string_sess,
        })

    return {
        "kind": "tdata",
        "path": str(bundle.path),
        "version": bundle.version,
        "accountCount": len(items),
        "accounts": items,
    }


def inspect_session_file(session_path: str | Path, json_path: str | Path | None = None) -> Dict[str, Any]:
    """Inspects a Telethon .session + optional .json file completely offline."""
    sess = read_telethon_session(session_path, json_path=json_path)
    string_sess = encode_string_session(sess.dc_id, sess.server_address, sess.port, sess.auth_key)
    return {
        "kind": "session",
        "path": str(sess.source_path),
        "jsonPath": str(sess.json_path) if sess.json_path else None,
        "userId": sess.user_id,
        "dcId": sess.dc_id,
        "dcRegion": sess.dc_region,
        "serverAddress": sess.server_address,
        "port": sess.port,
        "keyId": sess.key_id,
        "phone": sess.phone,
        "username": sess.username,
        "firstName": sess.first_name,
        "lastName": sess.last_name,
        "twoFA": sess.two_fa,
        "appId": sess.app_id,
        "device": sess.device,
        "sdk": sess.sdk,
        "appVersion": sess.app_version,
        "stringSession": string_sess,
    }


def inspect_string_session(session_str: str) -> Dict[str, Any]:
    """Decodes and inspects a Telethon v1 StringSession offline."""
    sess = decode_string_session(session_str)
    return {
        "kind": "string_session",
        "dcId": sess.dc_id,
        "dcRegion": sess.dc_region,
        "serverAddress": sess.server_address,
        "port": sess.port,
        "keyId": sess.key_id,
        "stringSession": session_str.strip(),
    }


def convert_tdata_to_session(
    tdata_folder: str | Path,
    output_dir: str | Path,
    passcode: str = "",
    profile_key: str = "tdesktop",
    custom_app_id: int | None = None,
    custom_app_hash: str | None = None,
    slot_filter: int | None = None,
) -> List[Dict[str, Any]]:
    """Converts one or all account slots inside a tdata folder to .session + .json files."""
    bundle = read_tdata(tdata_folder, passcode=passcode)
    results: List[Dict[str, Any]] = []
    for acc in bundle.accounts:
        if slot_filter is not None and acc.index != slot_filter:
            continue
        stem = str(acc.user_id) if acc.user_id > 0 else f"account_slot_{acc.index}_{acc.key_id[:8]}"
        s_path, j_path = write_telethon_session_and_json(
            output_dir=output_dir,
            stem=stem,
            dc_id=acc.dc_id,
            auth_key=acc.auth_key,
            user_id=acc.user_id,
            profile_key=profile_key,
            custom_app_id=custom_app_id,
            custom_app_hash=custom_app_hash,
        )
        dc_meta = DC_INFO.get(acc.dc_id, DC_INFO[2])
        results.append({
            "slotIndex": acc.index,
            "userId": acc.user_id,
            "dcId": acc.dc_id,
            "sessionFile": str(s_path),
            "jsonFile": str(j_path),
            "stringSession": encode_string_session(acc.dc_id, dc_meta["ip"], dc_meta["port"], acc.auth_key),
        })

    if not results:
        raise TDataError("No matching account slot converted")
    return results


def convert_sessions_to_tdata(
    session_inputs: List[Dict[str, Any]],
    output_dir: str | Path,
    passcode: str = "",
    pack_multi_account: bool = False,
) -> List[Dict[str, Any]]:
    """Converts one or many Telethon .session (+ .json) items into tdata folder(s).

    If pack_multi_account=True and <=3 inputs, packs them into a single multi-account tdata.
    Otherwise creates <output_dir>/<stem>/tdata per session.
    """
    if not session_inputs:
        raise TDataError("No .session inputs provided")

    parsed: List[tuple[str, TDataAccount]] = []
    for idx, item in enumerate(session_inputs):
        sp = Path(item["sessionPath"])
        jp = item.get("jsonPath")
        sess = read_telethon_session(sp, json_path=jp)
        uid_override = item.get("userIdOverride")
        uid = int(uid_override) if uid_override else sess.user_id
        acc = TDataAccount(
            index=idx if pack_multi_account else 0,
            user_id=uid,
            dc_id=sess.dc_id,
            auth_key=sess.auth_key,
        )
        stem = sp.stem or (str(uid) if uid else f"session_{idx}")
        parsed.append((stem, acc))

    out_root = Path(output_dir).expanduser().resolve()
    outputs: List[Dict[str, Any]] = []

    if pack_multi_account:
        if len(parsed) > 3:
            raise TDataError("Telegram Desktop multi-account tdata holds at most 3 accounts")
        tdata_path = write_tdata(out_root, [acc for _, acc in parsed], passcode=passcode)
        outputs.append({
            "tdataPath": str(tdata_path),
            "accountCount": len(parsed),
            "userIds": [acc.user_id for _, acc in parsed],
        })
    else:
        for stem, acc in parsed:
            target = out_root / stem / "tdata"
            tdata_path = write_tdata(target, [acc], passcode=passcode)
            outputs.append({
                "stem": stem,
                "tdataPath": str(tdata_path),
                "userId": acc.user_id,
                "dcId": acc.dc_id,
            })
    return outputs


def convert_string_session(
    session_str: str,
    target_format: str,
    output_dir: str | Path,
    user_id: int = 0,
    passcode: str = "",
    stem: str = "string_session",
) -> Dict[str, Any]:
    """Converts a Telethon StringSession v1 into either 'tdata' or 'session_json'."""
    sess = decode_string_session(session_str)
    if target_format == "tdata":
        acc = TDataAccount(index=0, user_id=user_id, dc_id=sess.dc_id, auth_key=sess.auth_key)
        tdata_path = write_tdata(Path(output_dir) / stem / "tdata", [acc], passcode=passcode)
        return {"format": "tdata", "tdataPath": str(tdata_path), "dcId": sess.dc_id, "userId": user_id}

    s_path, j_path = write_telethon_session_and_json(
        output_dir=output_dir,
        stem=stem,
        dc_id=sess.dc_id,
        auth_key=sess.auth_key,
        user_id=user_id,
    )
    return {"format": "session_json", "sessionFile": str(s_path), "jsonFile": str(j_path), "dcId": sess.dc_id}


def scan_batch_folder(root_folder: str | Path) -> Dict[str, Any]:
    """Discovers all tdata directories and .session files inside a parent directory."""
    root = Path(root_folder).expanduser().resolve()
    if not root.is_dir():
        raise TDataError(f"Folder not found: {root}")

    tdata_dirs: List[str] = []
    seen_tdata = set()
    for kf in root.rglob("key_datas"):
        parent = str(kf.parent)
        if parent not in seen_tdata:
            seen_tdata.add(parent)
            tdata_dirs.append(parent)

    session_files: List[Dict[str, str | None]] = []
    for sf in sorted(root.rglob("*.session")):
        jp = sf.with_suffix(".json")
        session_files.append({
            "sessionPath": str(sf),
            "jsonPath": str(jp) if jp.is_file() else None,
            "name": sf.stem,
        })

    return {
        "root": str(root),
        "tdataDirs": sorted(tdata_dirs),
        "sessions": session_files,
        "profiles": API_PROFILES,
    }
