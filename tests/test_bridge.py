"""Unit tests for tg.bridge offline converter, crypto, and inspector."""

from __future__ import annotations

import base64
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path

from src.bridge import (
    convert_sessions_to_tdata,
    convert_string_session,
    convert_tdata_to_session,
    inspect_session_file,
    inspect_string_session,
    inspect_tdata_folder,
    safe_extract_zip,
    scan_batch_folder,
    scan_paths_or_zips,
    stage_dropped_entries,
)
from src.crypto_ige import (
    TDataError,
    TDataPasscodeError,
    aes_ige256_decrypt,
    aes_ige256_encrypt,
    decrypt_local,
    encrypt_local,
    read_tdf_file,
    write_tdf_file,
)
from src.session_io import decode_string_session, encode_string_session, write_telethon_session_and_json
from src.tdata_io import TDataAccount, read_tdata, write_tdata


class TestTgSessionBridge(unittest.TestCase):
    def test_aes_ige_and_local_block_roundtrip(self) -> None:
        key = os.urandom(32)
        iv = os.urandom(32)
        plain = os.urandom(64)
        enc = aes_ige256_encrypt(plain, key, iv)
        self.assertNotEqual(enc, plain)
        self.assertEqual(aes_ige256_decrypt(enc, key, iv), plain)

        local_key = os.urandom(256)
        inner = b"hello mtproto tdata block 12345"
        blob = encrypt_local(inner, local_key)
        self.assertEqual(decrypt_local(blob, local_key), inner)

    def test_tdf_checksum_detects_corruption(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            target = write_tdf_file(p, "test_data", [b"abc", b"12345"])
            _, payload = read_tdf_file(p, "test_data")
            self.assertIn(b"12345", payload)

            raw = bytearray(target.read_bytes())
            raw[10] ^= 0xFF
            target.write_bytes(bytes(raw))
            with self.assertRaises(TDataError):
                read_tdf_file(p, "test_data")

    def test_full_bidirectional_lossless_roundtrip(self) -> None:
        auth_key = os.urandom(256)
        uid = 7123456789  # > 32-bit wide Telegram user_id
        dc_id = 4

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdata_src = write_tdata(
                root / "src_acc",
                [TDataAccount(index=0, user_id=uid, dc_id=dc_id, auth_key=auth_key)],
            )

            inspected_td = inspect_tdata_folder(tdata_src)
            self.assertEqual(inspected_td["accountCount"], 1)
            self.assertEqual(inspected_td["accounts"][0]["userId"], uid)
            self.assertEqual(inspected_td["accounts"][0]["dcId"], dc_id)

            conv_sess = convert_tdata_to_session(tdata_src, root / "out_sessions", profile_key="android")
            self.assertEqual(len(conv_sess), 1)
            sf = Path(conv_sess[0]["sessionFile"])
            jf = Path(conv_sess[0]["jsonFile"])
            self.assertTrue(sf.is_file())
            self.assertTrue(jf.is_file())

            meta = json.loads(jf.read_text(encoding="utf-8"))
            self.assertEqual(meta["user_id"], uid)
            self.assertEqual(meta["dc_id"], dc_id)
            self.assertEqual(meta["app_id"], 6)

            inspected_sess = inspect_session_file(sf)
            self.assertEqual(inspected_sess["userId"], uid)
            self.assertEqual(inspected_sess["keyId"], inspected_td["accounts"][0]["keyId"])

            conv_td = convert_sessions_to_tdata(
                [{"sessionPath": str(sf), "jsonPath": str(jf)}],
                root / "rebuilt_tdata",
            )
            rebuilt = read_tdata(conv_td[0]["tdataPath"])
            self.assertEqual(rebuilt.accounts[0].user_id, uid)
            self.assertEqual(rebuilt.accounts[0].dc_id, dc_id)
            self.assertEqual(rebuilt.accounts[0].auth_key, auth_key)

    def test_multi_account_and_passcode_protection(self) -> None:
        accs = [
            TDataAccount(index=0, user_id=100001, dc_id=2, auth_key=os.urandom(256)),
            TDataAccount(index=1, user_id=5000000002, dc_id=4, auth_key=os.urandom(256)),
            TDataAccount(index=2, user_id=6000000003, dc_id=5, auth_key=os.urandom(256)),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Pack 3 sessions into one locked tdata via bridge
            sess_inputs = []
            for a in accs:
                sf, jf = write_telethon_session_and_json(
                    root / "inputs",
                    f"u_{a.user_id}",
                    a.dc_id,
                    a.auth_key,
                    user_id=a.user_id,
                )
                sess_inputs.append({"sessionPath": str(sf), "jsonPath": str(jf)})

            res = convert_sessions_to_tdata(
                sess_inputs,
                root / "multi_out",
                passcode="secret123",
                pack_multi_account=True,
            )
            td_path = Path(res[0]["tdataPath"])

            with self.assertRaises(TDataPasscodeError):
                read_tdata(td_path, passcode="")
            with self.assertRaises(TDataPasscodeError):
                read_tdata(td_path, passcode="wrong")

            bundle = read_tdata(td_path, passcode="secret123")
            self.assertEqual(len(bundle.accounts), 3)
            for orig, loaded in zip(accs, bundle.accounts):
                self.assertEqual(orig.user_id, loaded.user_id)
                self.assertEqual(orig.dc_id, loaded.dc_id)
                self.assertEqual(orig.auth_key, loaded.auth_key)

    def test_string_session_and_batch_scan(self) -> None:
        auth_key = os.urandom(256)
        ss = encode_string_session(2, "149.154.167.51", 443, auth_key)
        decoded = decode_string_session(ss)
        self.assertEqual(decoded.dc_id, 2)
        self.assertEqual(decoded.auth_key, auth_key)

        info = inspect_string_session(ss)
        self.assertEqual(info["keyId"], decoded.key_id)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            res = convert_string_session(ss, "tdata", root / "from_str", user_id=987654321)
            bundle = read_tdata(res["tdataPath"])
            self.assertEqual(bundle.accounts[0].user_id, 987654321)
            self.assertEqual(bundle.accounts[0].auth_key, auth_key)

            write_telethon_session_and_json(root / "extra", "acc1", 1, os.urandom(256), user_id=111)
            scan = scan_batch_folder(root)
            self.assertEqual(len(scan["tdataDirs"]), 1)
            self.assertEqual(len(scan["sessions"]), 1)
            self.assertIsNotNone(scan["sessions"][0]["jsonPath"])

    def test_pyrogram_sqlite_session_conversion(self) -> None:
        import sqlite3

        auth_key = os.urandom(256)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pyro_file = root / "pyro_acc.session"
            conn = sqlite3.connect(str(pyro_file))
            conn.execute(
                "CREATE TABLE sessions (dc_id INTEGER PRIMARY KEY, api_id INTEGER, test_mode INTEGER, auth_key BLOB, date INTEGER, user_id INTEGER, is_bot INTEGER)"
            )
            conn.execute(
                "INSERT INTO sessions VALUES (?, ?, ?, ?, ?, ?, ?)",
                (5, 2040, 0, sqlite3.Binary(auth_key), 1700000000, 8889990001, 0),
            )
            conn.commit()
            conn.close()

            info = inspect_session_file(pyro_file)
            self.assertEqual(info["userId"], 8889990001)
            self.assertEqual(info["dcId"], 5)

            out = convert_sessions_to_tdata([{"sessionPath": str(pyro_file)}], root / "pyro_to_td")
            bundle = read_tdata(out[0]["tdataPath"])
            self.assertEqual(bundle.accounts[0].user_id, 8889990001)
            self.assertEqual(bundle.accounts[0].dc_id, 5)
            self.assertEqual(bundle.accounts[0].auth_key, auth_key)

    def test_zip_intake_and_zipslip_protection(self) -> None:
        auth_key = os.urandom(256)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            td_dir = write_tdata(
                root / "pack_src",
                [TDataAccount(index=0, user_id=42424242, dc_id=2, auth_key=auth_key)],
            )
            archive_path = root / "acc_pack.zip"
            td_files = [f for f in td_dir.rglob("*") if f.is_file()]
            with zipfile.ZipFile(archive_path, "w") as zf:
                for file in td_files:
                    zf.write(file, arcname=Path("tdata") / file.relative_to(td_dir))

            scanned = scan_paths_or_zips([str(archive_path)], temp_root=root / "stage1")
            self.assertEqual(len(scanned["tdataDirs"]), 1)
            info = inspect_tdata_folder(scanned["tdataDirs"][0])
            self.assertEqual(info["accounts"][0]["userId"], 42424242)

            dropped = stage_dropped_entries(
                [{"relativePath": "acc_pack.zip", "dataBase64": base64.b64encode(archive_path.read_bytes()).decode("ascii")}],
                root / "stage2",
            )
            self.assertEqual(len(dropped["tdataDirs"]), 1)

            evil_zip = root / "evil.zip"
            with zipfile.ZipFile(evil_zip, "w") as zf:
                zf.writestr("../../outside.txt", "blocked")
            with self.assertRaises(TDataError):
                safe_extract_zip(evil_zip, root / "safe_dest")


if __name__ == "__main__":
    unittest.main()
