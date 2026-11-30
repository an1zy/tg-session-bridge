# tg.bridge — Offline Telegram TData ↔ Session+JSON Converter & Inspector

> **100% offline, open-source** desktop converter and inspector between Telegram Desktop (`tdata`), **Telethon** (`.session` + `.json`), **Pyrogram** (`.session`), and **StringSession v1** — built in pure Python with zero `PyQt5`/`opentele` legacy dependencies.

## Features

- **100% Offline & Zero Telemetry**: Uses pure-Python AES-256-IGE (`cryptography`), PBKDF2-HMAC-SHA512, `TDF$` MD5 checksum verification, and `sqlite3`. Your `auth_key` and sessions never touch the network.
- **Bidirectional Conversion**:
  - `TData → Session + JSON` (extracts all 1..3 slots inside `tdata` into Telethon v7 `.session` + companion `.json` + `StringSession`).
  - `Session + JSON → TData` (supports both **Telethon** and **Pyrogram** `.session` schemas, auto-pairs matching `.json`, and packs single accounts or up to 3 accounts into one multi-account `tdata`).
  - `StringSession v1` decoder & converter (into either `tdata` or `.session + .json`).
- **Passcode Protection**: Unlock passcode-protected `tdata` when converting, and optionally set a local passcode when building a new `tdata`.
- **Recursive Batch Mode**: Point at a root folder containing dozens of `tdata` directories or `.session + .json` pairs and convert everything cleanly at once.
- **Offline Session Inspector**: View `User ID`, `DC ID` & region, server IP:port, `Key ID` fingerprint, `app_id`, `username`, `phone`, `2FA` hint from `.json`, and copy `StringSession` in one click.
- **Python 3.10–3.14 Ready**: Only requires `pywebview` and `cryptography` (no C++ compiler, no `tgcrypto` build errors, no `PyQt5`).

## Quick Start

```bash
pip install -r requirements.txt
python main.py
```

### CLI Usage

```bash
# Inspect tdata or .session offline (JSON output)
python main.py --inspect ./path/to/tdata
python main.py --inspect ./account.session

# Convert tdata -> .session + .json
python main.py --to-session ./path/to/tdata --out ./sessions

# Convert .session (+ auto companion .json) -> tdata
python main.py --to-tdata ./account.session --out ./rebuilt_tdata
```

### Run Tests

```bash
python -m unittest discover -s tests -v
```
