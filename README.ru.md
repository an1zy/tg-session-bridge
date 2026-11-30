<div align="center">

# ● tg-session-bridge
### *Оффлайн-конвертер и инспектор сессий TData ↔ Telethon / Pyrogram (.session + .json) & StringSession*

[![Platform](https://img.shields.io/badge/platform-Windows_10_%7C_11-18181b.svg?style=for-the-badge&logo=windows&logoColor=white)](#)
[![Cipher](https://img.shields.io/badge/cipher-AES--256--IGE-18181b.svg?style=for-the-badge)](src/crypto_ige.py)
[![Formats](https://img.shields.io/badge/formats-TData_%C2%B7_Session_%C2%B7_String-18181b.svg?style=for-the-badge)](src/bridge.py)
[![Python](https://img.shields.io/badge/python-3.10%2B-18181b.svg?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)

[English](README.md) · **Русский**

<br/>

<img src="assets/preview.png" alt="Интерфейс tg.bridge" width="880" />

</div>

---

## Описание

Конвертация аккаунтов между **Telegram Desktop (`tdata`)**, **Telethon (`.session + .json`)**, **Pyrogram** и **StringSession** обычно сводится либо к загрузке приватных ключей на сомнительные сайты и в ботов, либо к борьбе со сломанными зависимостями (`opentele`, `PyQt5`, ошибки сборки `tgcrypto` на Python 3.12–3.14).

**tg.bridge** реализует бинарный формат `TDF$`, локальное шифрование `AES-256-IGE`, вывод ключей `PBKDF2-HMAC-SHA512` и работу с SQLite/`.session` на чистом Python (`cryptography` + встроенный `sqlite3`). Все операции выполняются **на 100% локально без выхода в сеть**.

---

## Архитектура

```mermaid
flowchart TD
    A["Загрузка (Drag-Drop / Папки / .zip / .session)"] --> B{"Определение формата"}

    B -- "Telegram Desktop (tdata)" --> C["Проверка заголовка TDF$ и MD5"]
    C --> D["CreateLocalKey (SHA-512 + PBKDF2-SHA512)"]
    D --> E["AES-256-IGE Расшифровка key_datas и MtpAuthorization"]
    E --> F["Извлечение AuthKey (256B), DC ID, User ID (1..3 слота)"]

    B -- "SQLite (.session + .json) или StringSession" --> G["Автодетект схемы Telethon v7 / Pyrogram"]
    G --> H["Подбор .json и чтение таблицы entities"]

    F --> I["Экспорт Telethon .session + .json + StringSession"]
    H --> J["Генерация LocalKey и сборка TDF$ tdata (1..3 слота)"]
```

### Основные возможности

1. **Без `opentele`, `PyQt5` и компиляции C++ расширений**:
   - Работает из коробки на Python 3.10–3.14+.
   - Нужны только `pywebview` и `cryptography`.

2. **Двусторонняя конвертация без потерь**:
   - **`TData → Session + JSON`**: проверяет контрольные суммы `TDF$`, читает 64-битные `User ID`, выгружает все слоты аккаунтов (до 3 в одной `tdata`), генерирует SQLite `.session` (Telethon v7), `.json` с выбранным профилем (`Desktop 2040`, `Android 6`, `macOS 2834` или свой `app_id/hash`) и `StringSession v1`.
   - **`Session + JSON → TData`**: автоматически распознаёт форматы **Telethon** и **Pyrogram**, подхватывает лежащий рядом `.json` и собирает как отдельные папки `tdata`, так и **мульти-аккаунт `tdata` (до 3 слотов)**.
   - **`StringSession v1`**: одиночное и построчное массовое декодирование/конвертация в `tdata` или `.session + .json`.

3. **Массовая загрузка и `.zip` архивы**:
   - Drag & Drop папок, пачек `.session + .json` и `.zip` архивов прямо в окно программы.
   - Встроенная защита от ZipSlip при распаковке архивов и автоматическая очистка временных директорий при выходе.

4. **Локальный пароль (`passcode`)**:
   - Умеет открывать запароленные `tdata` (PBKDF2-SHA512) и опционально шифровать паролем новые собранные `tdata`.

5. **Оффлайн-инспектор**:
   - Показывает `User ID`, датацентр и регион (`DC1..DC5`), IP:порт сервера, отпечаток `AuthKey` (`Key ID`), `app_id`, `username`/`phone`/`2FA` из `.json` и позволяет в один клик скопировать `StringSession`.

---

## Установка и запуск

### Из исходников

```bash
git clone https://github.com/an1zy/tg-session-bridge.git
cd tg-session-bridge
pip install -r requirements.txt
python main.py
```

### Консольный режим (CLI)

```bash
# Оффлайн-инспекция tdata или .session
python main.py --inspect ./path/to/tdata
python main.py --inspect ./account.session

# Конвертация tdata -> .session + .json
python main.py --to-session ./path/to/tdata --out ./sessions

# Конвертация .session (+ .json рядом) -> tdata
python main.py --to-tdata ./account.session --out ./rebuilt_tdata
```

### Сборка в единый `.exe`

```bash
pyinstaller --noconsole --onefile --name "tg-bridge" --add-data "src/ui.html;src" --collect-all webview main.py
```

### Запуск тестов

```bash
python -m unittest discover -s tests -v
```

---

## Лицензия

Проект распространяется под свободной лицензией [MIT](LICENSE).
