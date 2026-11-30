"""Edge WebView2 host window and JavaScript-to-Python bridge for tg.bridge."""

from __future__ import annotations

import ctypes
import logging
import os
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List

import webview

from src.bridge import (
    convert_sessions_to_tdata,
    convert_string_session,
    convert_tdata_to_session,
    inspect_session_file,
    inspect_string_session,
    inspect_tdata_folder,
    scan_batch_folder,
    scan_paths_or_zips,
    stage_dropped_entries,
)
from src.crypto_ige import TDataError
from src.session_io import API_PROFILES

logger = logging.getLogger(__name__)


def _resolve_root() -> Path:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(getattr(sys, "_MEIPASS"))
    if getattr(sys, "frozen", False):
        return Path(sys.executable).parent
    return Path(__file__).resolve().parent.parent


def _apply_dark_titlebar(window: webview.Window) -> None:
    """Applies Windows 10/11 dark titlebar matching #070708 using DWM."""
    try:
        hwnd = 0
        native = getattr(window, "native", None)
        if native is not None and hasattr(native, "Handle"):
            hwnd = int(native.Handle.ToInt64())
        if not hwnd:
            hwnd = ctypes.windll.user32.FindWindowW(None, window.title)
        if not hwnd:
            return

        val = ctypes.c_int(1)
        res = ctypes.windll.dwmapi.DwmSetWindowAttribute(
            hwnd, 20, ctypes.byref(val), ctypes.sizeof(val)
        )
        if res != 0:
            ctypes.windll.dwmapi.DwmSetWindowAttribute(
                hwnd, 19, ctypes.byref(val), ctypes.sizeof(val)
            )
        color = ctypes.c_int(0x00080707)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(
            hwnd, 35, ctypes.byref(color), ctypes.sizeof(color)
        )
    except Exception as exc:
        logger.debug("DWM dark titlebar skipped: %s", exc)


class BridgeApi:
    """JS-to-Python bridge exposed on window.pywebview.api."""

    def __init__(self, app: BridgeApp) -> None:
        self._app = app

    def get_profiles(self) -> Dict[str, Any]:
        return {"profiles": API_PROFILES}

    def pick_folder(self) -> str:
        return self._app.open_dialog(webview.FileDialog.FOLDER)

    def pick_session_files(self) -> List[str]:
        res = self._app.open_dialog(
            webview.FileDialog.OPEN,
            allow_multiple=True,
            file_types=("Telethon/Pyrogram Session (*.session)", "All files (*.*)"),
        )
        if isinstance(res, list):
            return res
        return [res] if res else []

    def pick_json_file(self) -> str:
        return self._app.open_dialog(
            webview.FileDialog.OPEN,
            file_types=("JSON Metadata (*.json)", "All files (*.*)"),
        )

    def pick_zip_or_session_files(self) -> List[str]:
        res = self._app.open_dialog(
            webview.FileDialog.OPEN,
            allow_multiple=True,
            file_types=("Archives & Sessions (*.zip;*.session)", "ZIP Archives (*.zip)", "Sessions (*.session)", "All files (*.*)"),
        )
        if isinstance(res, list):
            return res
        return [res] if res else []

    def intake_paths(self, paths: List[str]) -> Dict[str, Any]:
        try:
            staging = self._app.new_staging_dir()
            data = scan_paths_or_zips(paths, temp_root=staging)
            return {"ok": True, "data": data}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def intake_dropped(self, entries: List[Dict[str, str]]) -> Dict[str, Any]:
        try:
            staging = self._app.new_staging_dir()
            data = stage_dropped_entries(entries, staging)
            return {"ok": True, "data": data}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def _convert_mass_tdata_item(
        self,
        td_path: str,
        idx: int,
        output_dir: str,
        passcode: str,
        profile_key: str,
        custom_app_id: int,
        custom_app_hash: str,
    ) -> tuple[List[Dict[str, Any]], Dict[str, str] | None]:
        try:
            p = Path(td_path)
            sub_name = p.parent.name if p.name.lower() == "tdata" else p.name
            if sub_name.startswith("_unzip_"):
                sub_name = sub_name[7:]
            out_sub = Path(output_dir) / (sub_name or f"account_{idx}")
            res = convert_tdata_to_session(
                td_path,
                out_sub,
                passcode=passcode,
                profile_key=profile_key,
                custom_app_id=custom_app_id or None,
                custom_app_hash=custom_app_hash or None,
            )
            return res, None
        except Exception as exc:
            return [], {"source": td_path, "error": str(exc)}

    def _convert_mass_session_item(
        self,
        item: Dict[str, Any],
        output_dir: str,
        passcode: str,
    ) -> tuple[List[Dict[str, Any]], Dict[str, str] | None]:
        try:
            res = convert_sessions_to_tdata(
                [item], output_dir, passcode=passcode, pack_multi_account=False
            )
            return res, None
        except Exception as exc:
            return [], {"source": str(item.get("sessionPath")), "error": str(exc)}

    def convert_mass(
        self,
        mode: str,
        tdata_dirs: List[str],
        session_items: List[Dict[str, Any]],
        output_dir: str,
        passcode: str = "",
        profile_key: str = "tdesktop",
        custom_app_id: int = 0,
        custom_app_hash: str = "",
        pack_multi: bool = False,
    ) -> Dict[str, Any]:
        if mode not in ("tdata_to_session", "session_to_tdata"):
            return {"ok": False, "error": f"Unknown mode: {mode}"}
        try:
            converted: List[Dict[str, Any]] = []
            errors: List[Dict[str, str]] = []
            if mode == "tdata_to_session":
                for idx, td_path in enumerate(tdata_dirs):
                    items, err = self._convert_mass_tdata_item(
                        td_path, idx, output_dir, passcode, profile_key, custom_app_id, custom_app_hash
                    )
                    converted.extend(items)
                    if err:
                        errors.append(err)
                return {"ok": True, "converted": converted, "errors": errors}

            if pack_multi:
                res = convert_sessions_to_tdata(
                    session_items, output_dir, passcode=passcode, pack_multi_account=True
                )
                return {"ok": True, "converted": res, "errors": []}

            for item in session_items:
                items, err = self._convert_mass_session_item(item, output_dir, passcode)
                converted.extend(items)
                if err:
                    errors.append(err)
            return {"ok": True, "converted": converted, "errors": errors}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def open_in_explorer(self, target_path: str) -> Dict[str, Any]:
        p = Path(target_path)
        folder = p if p.is_dir() else p.parent
        if folder.exists():
            os.startfile(str(folder))
            return {"ok": True}
        return {"ok": False, "error": "Folder does not exist"}

    def inspect_tdata(self, folder: str, passcode: str = "") -> Dict[str, Any]:
        try:
            data = inspect_tdata_folder(folder, passcode=passcode)
            return {"ok": True, "data": data}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def inspect_session(self, session_path: str, json_path: str = "") -> Dict[str, Any]:
        try:
            data = inspect_session_file(session_path, json_path or None)
            return {"ok": True, "data": data}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def inspect_string(self, session_str: str) -> Dict[str, Any]:
        try:
            data = inspect_string_session(session_str)
            return {"ok": True, "data": data}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def convert_to_session(
        self,
        tdata_folder: str,
        output_dir: str,
        passcode: str = "",
        profile_key: str = "tdesktop",
        custom_app_id: int = 0,
        custom_app_hash: str = "",
        slot_filter: int | None = None,
    ) -> Dict[str, Any]:
        try:
            items = convert_tdata_to_session(
                tdata_folder=tdata_folder,
                output_dir=output_dir,
                passcode=passcode,
                profile_key=profile_key,
                custom_app_id=custom_app_id or None,
                custom_app_hash=custom_app_hash or None,
                slot_filter=slot_filter,
            )
            return {"ok": True, "items": items}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def convert_to_tdata(
        self,
        session_inputs: List[Dict[str, Any]],
        output_dir: str,
        passcode: str = "",
        pack_multi: bool = False,
    ) -> Dict[str, Any]:
        try:
            items = convert_sessions_to_tdata(
                session_inputs=session_inputs,
                output_dir=output_dir,
                passcode=passcode,
                pack_multi_account=pack_multi,
            )
            return {"ok": True, "items": items}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def convert_string(
        self,
        session_str: str,
        target_format: str,
        output_dir: str,
        user_id: int = 0,
        passcode: str = "",
        stem: str = "string_session",
    ) -> Dict[str, Any]:
        try:
            res = convert_string_session(
                session_str=session_str,
                target_format=target_format,
                output_dir=output_dir,
                user_id=user_id,
                passcode=passcode,
                stem=stem or "string_session",
            )
            return {"ok": True, "result": res}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def scan_batch(self, root_folder: str) -> Dict[str, Any]:
        try:
            data = scan_batch_folder(root_folder)
            return {"ok": True, "data": data}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def _batch_convert_item(
        self,
        mode: str,
        item: Any,
        idx: int,
        output_dir: str,
        passcode: str,
        profile_key: str,
    ) -> tuple[List[Dict[str, Any]], Dict[str, str] | None]:
        try:
            if mode == "tdata_to_session":
                folder_name = Path(item).parent.name or f"tdata_{idx}"
                res = convert_tdata_to_session(
                    item,
                    Path(output_dir) / folder_name,
                    passcode=passcode,
                    profile_key=profile_key,
                )
                return res, None
            res = convert_sessions_to_tdata(
                [{"sessionPath": item["sessionPath"], "jsonPath": item["jsonPath"]}],
                output_dir,
                passcode=passcode,
                pack_multi_account=False,
            )
            return res, None
        except TDataError as exc:
            src_label = str(item) if mode == "tdata_to_session" else str(item["sessionPath"])
            return [], {"source": src_label, "error": str(exc)}

    def run_batch(
        self,
        mode: str,
        root_folder: str,
        output_dir: str,
        passcode: str = "",
        profile_key: str = "tdesktop",
    ) -> Dict[str, Any]:
        if mode not in ("tdata_to_session", "session_to_tdata"):
            return {"ok": False, "error": f"Unknown batch mode: {mode}"}
        try:
            scan = scan_batch_folder(root_folder)
            sources = scan["tdataDirs"] if mode == "tdata_to_session" else scan["sessions"]
            converted: List[Dict[str, Any]] = []
            errors: List[Dict[str, str]] = []
            for idx, item in enumerate(sources):
                items, err = self._batch_convert_item(
                    mode, item, idx, output_dir, passcode, profile_key
                )
                converted.extend(items)
                if err:
                    errors.append(err)
            return {"ok": True, "converted": converted, "errors": errors}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}


class BridgeApp:
    """Manages Edge WebView2 window lifecycle and native file/folder dialogs."""

    def __init__(self) -> None:
        self.root = _resolve_root()
        self.window: webview.Window | None = None
        self.api = BridgeApi(self)
        self._staging_dirs: List[Path] = []

    def new_staging_dir(self) -> Path:
        d = Path(tempfile.mkdtemp(prefix="tg_bridge_stage_"))
        self._staging_dirs.append(d)
        return d

    def cleanup_staging(self) -> None:
        for d in self._staging_dirs:
            shutil.rmtree(d, ignore_errors=True)
        self._staging_dirs.clear()

    def open_dialog(
        self,
        dialog_type: Any,
        allow_multiple: bool = False,
        file_types: tuple[str, ...] = (),
    ) -> Any:
        if self.window is None:
            return [] if allow_multiple else ""
        res = self.window.create_file_dialog(
            dialog_type,
            allow_multiple=allow_multiple,
            file_types=file_types,
        )
        if not res:
            return [] if allow_multiple else ""
        if allow_multiple:
            return list(res) if isinstance(res, (list, tuple)) else [str(res)]
        return str(res[0] if isinstance(res, (list, tuple)) else res)

    def run(self) -> None:
        ui_path = self.root / "src" / "ui.html"
        if not ui_path.exists():
            raise FileNotFoundError(f"Missing UI template: {ui_path}")

        self.window = webview.create_window(
            title="tg.bridge",
            url=ui_path.as_uri(),
            js_api=self.api,
            width=1160,
            height=760,
            min_size=(960, 660),
            background_color="#070708",
            text_select=True,
        )

        def on_loaded() -> None:
            if self.window is not None:
                _apply_dark_titlebar(self.window)

        self.window.events.loaded += on_loaded
        try:
            webview.start(gui="edgechromium", debug=False)
        finally:
            self.cleanup_staging()
