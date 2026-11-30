<div align="center">

# ● tg-session-bridge
### *Offline Bidirectional Converter & Inspector for TData, Telethon, Pyrogram & StringSession*

[![Platform](https://img.shields.io/badge/platform-Windows_10_%7C_11-18181b.svg?style=for-the-badge&logo=windows&logoColor=white)](#)
[![Cipher](https://img.shields.io/badge/cipher-AES--256--IGE-18181b.svg?style=for-the-badge)](src/crypto_ige.py)
[![Formats](https://img.shields.io/badge/formats-TData_%C2%B7_Session_%C2%B7_String-18181b.svg?style=for-the-badge)](src/bridge.py)
[![Python](https://img.shields.io/badge/python-3.10%2B-18181b.svg?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)

**English** · [Русский](README.ru.md)

<br/>

<img src="assets/preview.png" alt="tg.bridge interface" width="880" />

</div>

---

## Overview

Converting Telegram accounts between **Telegram Desktop (`tdata`)**, **Telethon (`.session + .json`)**, **Pyrogram**, and **StringSession** usually requires either uploading sensitive auth keys to untrusted web services/bots, or fighting broken legacy packages (`opentele` / `PyQt5` / `tgcrypto` build failures on modern Python 3.12–3.14).

**tg.bridge** implements Telegram Desktop's `TDF$` container format, `AES-256-IGE` local encryption, `PBKDF2-HMAC-SHA512` key derivation, and SQLite/StringSession serialization in clean, dependency-light Python (`cryptography` + stdlib `sqlite3`). Everything executes **100% offline** with zero network requests.

---

## Architecture

```mermaid
flowchart TD
    A["Input Intake (Drag-Drop / Folder / .zip / .session)"] --> B{"Detected Source Format"}

    B -- "Telegram Desktop (tdata)" --> C["Verify TDF$ Header & MD5 Checksum"]
    C --> D["CreateLocalKey (SHA-512 + PBKDF2-SHA512)"]
    D --> E["AES-256-IGE Decrypt key_datas & Slot MtpAuthorization"]
    E --> F["Extract AuthKey (256B), DC ID, User ID (1..3 slots)"]

    B -- "SQLite (.session + .json) or StringSession" --> G["Auto-Detect Telethon v7 / Pyrogram Schema"]
    G --> H["Pair Companion .json & Inspect Entities"]

    F --> I["Export Telethon .session + .json + StringSession"]
    H --> J["Encrypt Fresh LocalKey & Pack TDF$ tdata (1..3 slots)"]
```

### Key Capabilities

1. **Zero Legacy Dependency Hell (Python 3.10 – 3.14+)**:
   - No `opentele`, no `PyQt5`, no MSVC build tools required for `tgcrypto`.
   - Pure-Python `AES-256-IGE` built over `cryptography`'s AES block primitive plus native `sqlite3`.

2. **Lossless Bidirectional Conversion**:
   - **`TData → Session + JSON`**: Reads `key_datas`, verifies `TDF$` MD5 trailers, handles 64-bit `User ID` tags (`kWideIdsTag`), extracts up to **3 account slots** per `tdata`, and writes Telethon v7 SQLite `.session` + companion `.json` + `StringSession v1`.
   - **`Session + JSON → TData`**: Reads both **Telethon** and **Pyrogram** SQLite `.session` schemas, auto-pairs matching `.json` metadata, and generates clean `TDF$` `tdata` directories (single accounts or packed **multi-account `tdata` up to 3 slots**).
   - **`StringSession v1`**: Single and multi-line bulk decode & conversion directly into `tdata` or `.session + .json`.

3. **Mass Upload & Safe ZIP Intake**:
   - Drag and drop folders, `.session + .json` pairs, or `.zip` archives directly into the Edge WebView2 window.
   - Built-in ZipSlip path traversal protection (`safe_extract_zip`) and automatic staging cleanup on exit.

4. **Local Passcode Support**:
   - Decrypts `PBKDF2-HMAC-SHA512` passcode-locked `tdata` folders and lets you optionally protect newly generated `tdata` folders with a local passcode.

5. **Offline Session Inspector**:
   - Displays `User ID`, Datacenter & region (`DC1..DC5`), server IP/port, `AuthKey` SHA-1 fingerprint (`Key ID`), `app_id`, `username`/`phone`/`2FA` from companion `.json`, and copies `StringSession` in one click.

---

## Installation & Usage

### Run from Source

```bash
git clone https://github.com/an1zy/tg-session-bridge.git
cd tg-session-bridge
pip install -r requirements.txt
python main.py
```

### CLI Mode

```bash
# Inspect tdata or .session offline (JSON output)
python main.py --inspect ./path/to/tdata
python main.py --inspect ./account.session

# Convert tdata -> .session + .json
python main.py --to-session ./path/to/tdata --out ./sessions

# Convert .session (+ auto companion .json) -> tdata
python main.py --to-tdata ./account.session --out ./rebuilt_tdata
```

### Build Standalone Executable

```bash
pyinstaller --noconsole --onefile --name "tg-bridge" --add-data "src/ui.html;src" --collect-all webview main.py
```

### Run Unit Tests

```bash
python -m unittest discover -s tests -v
```

---

## License

This project is released under the [MIT License](LICENSE).
