"""
Local Guardian AI — Standalone Native Desktop GUI Application.

Runs Local Guardian AI inside its own dedicated OS window (zero browser chrome,
zero Chrome/Edge tabs, zero visible terminal/CLI window):
  - Windows 10/11 : Native Edge WebView2 + Immersive Dark Title Bar + custom Taskbar icon
  - macOS         : Native Apple WKWebView (Cocoa)
  - Linux         : Native GTK/Qt WebKit

Also hides all background CLI tools (Ollama, Defender/ClamAV, FFmpeg/FFprobe)
completely inside the application and exposes native OS File/Folder pickers to the UI.
"""

import ctypes
import os
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path
from typing import Any, Optional

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))

from platform_utils import IS_WINDOWS

# When launched via pythonw.exe (windowless on Windows), sys.stdout/stderr can be None.
# Redirect cleanly to reports/desktop_app.log so nothing ever opens a console or crashes on print().
LOG_DIR = BASE_DIR / "reports"
LOG_DIR.mkdir(parents=True, exist_ok=True)
LOG_PATH = LOG_DIR / "desktop_app.log"
if sys.stdout is None or sys.stderr is None:
    _log_fh = open(LOG_PATH, "a", encoding="utf-8", buffering=1)
    if sys.stdout is None:
        sys.stdout = _log_fh
    if sys.stderr is None:
        sys.stderr = _log_fh

ICON_ICO = BASE_DIR / "static" / "favicon.ico"
ICON_PNG = BASE_DIR / "static" / "logo.png"


def _set_windows_app_id() -> None:
    if not IS_WINDOWS:
        return
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("LocalGuardianAI.Desktop.App")
    except Exception:
        pass


def _style_windows_window(title: str) -> None:
    """Applies Windows 10/11 Immersive Dark Title Bar, matching dark caption color, and custom shield icon."""
    if not IS_WINDOWS:
        return
    try:
        user32 = ctypes.windll.user32
        dwmapi = ctypes.windll.dwmapi

        hwnd = 0
        for _ in range(30):
            hwnd = user32.FindWindowW(None, title)
            if hwnd:
                break
            time.sleep(0.08)
        if not hwnd:
            return

        # 1. Immersive Dark Mode titlebar (attribute 20 on Win11/Win10 20H1+, 19 on older Win10)
        dark_val = ctypes.c_int(1)
        for attr in (20, 19):
            try:
                dwmapi.DwmSetWindowAttribute(hwnd, attr, ctypes.byref(dark_val), ctypes.sizeof(dark_val))
            except Exception:
                pass

        # 2. Match Windows 11 caption bar color to Local Guardian obsidian header (#0a0f1f -> COLORREF 0x001F0F0A)
        try:
            caption_color = ctypes.c_int(0x001F0F0A)
            dwmapi.DwmSetWindowAttribute(hwnd, 35, ctypes.byref(caption_color), ctypes.sizeof(caption_color))
        except Exception:
            pass

        # 3. Apply custom Local Guardian AI shield icon to titlebar, Alt+Tab, and Taskbar
        if ICON_ICO.exists():
            IMAGE_ICON = 1
            LR_LOADFROMFILE = 0x0010
            LR_DEFAULTSIZE = 0x0040
            WM_SETICON = 0x0080
            ICON_SMALL = 0
            ICON_BIG = 1
            hicon_big = user32.LoadImageW(None, str(ICON_ICO), IMAGE_ICON, 48, 48, LR_LOADFROMFILE)
            hicon_small = user32.LoadImageW(None, str(ICON_ICO), IMAGE_ICON, 16, 16, LR_LOADFROMFILE)
            if not hicon_big:
                hicon_big = user32.LoadImageW(None, str(ICON_ICO), IMAGE_ICON, 0, 0, LR_LOADFROMFILE | LR_DEFAULTSIZE)
            if hicon_small:
                user32.SendMessageW(hwnd, WM_SETICON, ICON_SMALL, hicon_small)
            if hicon_big:
                user32.SendMessageW(hwnd, WM_SETICON, ICON_BIG, hicon_big)
    except Exception:
        pass


class DesktopBridge:
    """JS-callable bridge exposed to the UI as window.pywebview.api."""

    def __init__(self) -> None:
        self._window: Any = None

    def attach(self, window: Any) -> None:
        self._window = window

    def is_desktop_app(self) -> bool:
        return True

    def open_external(self, url: str) -> bool:
        if url and url.startswith(("http://", "https://")):
            webbrowser.open(url)
            return True
        return False

    def pick_file(self, title: str = "Select a file") -> str:
        if not self._window:
            return ""
        try:
            import webview
            dialog_type = getattr(getattr(webview, "FileDialog", None), "OPEN", getattr(webview, "OPEN_DIALOG", 10))
            res = self._window.create_file_dialog(dialog_type, allow_multiple=False)
            if res and len(res) > 0:
                return str(res[0])
        except Exception:
            pass
        return ""

    def pick_folder(self, title: str = "Select a folder") -> str:
        if not self._window:
            return ""
        try:
            import webview
            dialog_type = getattr(getattr(webview, "FileDialog", None), "FOLDER", getattr(webview, "FOLDER_DIALOG", 20))
            res = self._window.create_file_dialog(dialog_type)
            if res and len(res) > 0:
                return str(res[0])
        except Exception:
            pass
        return ""


def _wait_for_server(url: str, timeout_sec: float = 8.0) -> bool:
    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"{url}/api/activity", timeout=1.0) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.1)
    return False


def launch_desktop_app() -> None:
    # Allow explicit browser fallback via --web flag
    if "--web" in sys.argv:
        import server
        server.main()
        return

    try:
        import webview
    except ImportError:
        print(
            "pywebview is not installed. Install it for the native standalone GUI:\n"
            "  python -m pip install -r requirements.txt\n"
            "Falling back to local browser dashboard..."
        )
        import server
        server.main()
        return

    _set_windows_app_id()

    import server
    httpd, url, owns_server = server.start_embedded_server()
    _wait_for_server(url, timeout_sec=8.0)

    app_title = server.CONFIG.get("app_name", "Local Guardian AI")
    bridge = DesktopBridge()

    window = webview.create_window(
        title=app_title,
        url=url,
        js_api=bridge,
        width=1360,
        height=890,
        min_size=(980, 660),
        resizable=True,
        background_color="#070a14",
        text_select=True,
    )
    bridge.attach(window)

    def _on_shown() -> None:
        if IS_WINDOWS:
            threading.Thread(target=_style_windows_window, args=(app_title,), daemon=True).start()

    window.events.shown += _on_shown

    icon_arg: Optional[str] = None
    if IS_WINDOWS and ICON_ICO.exists():
        icon_arg = str(ICON_ICO)
    elif ICON_PNG.exists():
        icon_arg = str(ICON_PNG)

    start_kwargs = {"private_mode": False}
    if icon_arg:
        start_kwargs["icon"] = icon_arg
    if IS_WINDOWS:
        start_kwargs["gui"] = "edgechromium"

    try:
        webview.start(**start_kwargs)
    except TypeError:
        # Older pywebview versions may not support icon kwarg on all platforms
        start_kwargs.pop("icon", None)
        webview.start(**start_kwargs)
    finally:
        if owns_server:
            server.stop_embedded_server(httpd)


if __name__ == "__main__":
    launch_desktop_app()
