# tg.bridge — Оффлайн-менеджер и конвертер TData ↔ Session+JSON

> **100% оффлайн и open-source** инструмент для конвертации и инспекции сессий между **Telegram Desktop (`tdata`)**, **Telethon (`.session + .json`)**, **Pyrogram (`.session`)** и **StringSession v1**.

Написан на чистом Python (`cryptography` + `sqlite3` + `pywebview`) — работает на Python 3.10–3.14 **без `opentele`, без `PyQt5` и без компиляции `tgcrypto`**.

## Зачем и в чём фишка

- **Никаких сайтов, ботов и сети:** все криптографические операции (`AES-256-IGE`, `PBKDF2-HMAC-SHA512`, проверка контрольных сумм `TDF$`) выполняются строго локально на вашем ПК.
- **Конвертация в обе стороны:**
  - **`TData → Session + JSON`**: достаёт все слоты (до 3 аккаунтов из одной `tdata`), генерирует чистый SQLite `.session` (Telethon v7), `.json` с нужным API-профилем (`Desktop 2040`, `Android 6`, `macOS 2834` или свой `app_id/hash`) и `StringSession`.
  - **`Session + JSON → TData`**: автоматически распознаёт форматы **Telethon** и **Pyrogram**, подхватывает лежащий рядом `.json`, умеет собирать как отдельные `tdata`, так и **мульти-аккаунт `tdata` (до 3 слотов)**.
  - **`StringSession v1`**: декодирует и конвертирует строку либо в `tdata`, либо в `.session + .json`.
- **Локальный пароль (`passcode`):** умеет расшифровывать запароленные `tdata` (PBKDF2-SHA512) и задавать пароль при сборке новой `tdata`.
- **Пакетная (Batch) обработка:** рекурсивно находит все `tdata` и `.session` в выбранной папке и конвертирует их пачкой.
- **Оффлайн-инспектор:** сразу показывает `User ID`, `DC` + регион, `Key ID` (отпечаток `auth_key`), `username`/`phone`/`2FA` из `.json` и готовую `StringSession`.

## Запуск

```bash
pip install -r requirements.txt
python main.py
```

### Консольный режим (CLI)

```bash
# Оффлайн-инспекция tdata или .session
python main.py --inspect ./path/to/tdata
python main.py --inspect ./account.session

# TData -> .session + .json
python main.py --to-session ./path/to/tdata --out ./sessions

# .session (+ .json) -> tdata
python main.py --to-tdata ./account.session --out ./tdata_out
```

### Тесты

```bash
python -m unittest discover -s tests -v
```
