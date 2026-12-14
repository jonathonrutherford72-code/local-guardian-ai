"""
Cross-Platform OS Utilities for Local Guardian AI (Windows, macOS, Linux).

Provides unified, zero-dependency Python standard library implementations for:
  - OS detection & path expansion/containment
  - Native desktop notifications (Windows NotifyIcon, macOS osascript, Linux notify-send)
  - Safe Trash / Recycle Bin deletion
  - Hidden file attributes (Windows Hidden flag, macOS chflags, Linux/macOS dotfile)
  - Process suspend/resume/terminate (Windows ntdll/kernel32, POSIX SIGSTOP/SIGCONT/SIGTERM)
  - Disk usage across Windows drive letters or macOS/Linux mount points
  - Native application launching & binary discovery
"""

import ctypes
import os
import platform
import shutil
import signal
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SYSTEM = platform.system().lower()
IS_WINDOWS = SYSTEM == "windows"
IS_MACOS = SYSTEM == "darwin"
IS_LINUX = SYSTEM == "linux"
OS_DISPLAY_NAME = "Windows" if IS_WINDOWS else ("macOS" if IS_MACOS else ("Linux" if IS_LINUX else platform.system()))


def popen_no_window_kwargs() -> Dict[str, Any]:
    if IS_WINDOWS:
        return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)}
    return {}


def expand_path(raw: str) -> str:
    if not raw:
        return ""
    return os.path.expanduser(os.path.expandvars(raw.strip().strip('"')))


def norm_path(path_str: str) -> str:
    return os.path.normcase(os.path.abspath(expand_path(path_str)))


def is_same_or_subpath(child: str, parent: str) -> bool:
    if not child or not parent:
        return False
    c = norm_path(child)
    p = norm_path(parent)
    if c == p:
        return True
    sep = os.sep
    p_prefix = p if p.endswith(sep) else (p + sep)
    return c.startswith(p_prefix)


def is_filesystem_root(path_str: str) -> bool:
    p = Path(expand_path(path_str)).resolve()
    return p == p.parent


def find_binary(candidates: List[str], cli_name: Optional[str] = None) -> Optional[Path]:
    for raw in candidates:
        if not raw:
            continue
        p = Path(expand_path(raw))
        if p.exists() and p.is_file():
            return p
    if cli_name:
        found = shutil.which(cli_name)
        if found:
            return Path(found)
    return None


def launch_executable(exe_path: Path) -> Tuple[bool, str]:
    try:
        if IS_WINDOWS:
            subprocess.Popen(
                ["explorer.exe", str(exe_path)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        elif IS_MACOS:
            target = str(exe_path)
            if ".app/" in target:
                app_bundle = target.split(".app/")[0] + ".app"
                subprocess.Popen(["open", "-a", app_bundle], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            elif target.endswith(".app"):
                subprocess.Popen(["open", "-a", target], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            else:
                subprocess.Popen([target], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        else:
            subprocess.Popen(
                [str(exe_path)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        return True, f"Launched {exe_path.name}"
    except Exception as exc:
        return False, str(exc)


def send_desktop_notification(title: str, message: str, icon_path: Optional[Path] = None) -> None:
    safe_title = title[:80]
    safe_msg = message[:200]
    try:
        if IS_WINDOWS:
            t_esc = safe_title.replace("'", "''")
            m_esc = safe_msg.replace("'", "''")
            if icon_path and icon_path.exists():
                i_esc = str(icon_path).replace("'", "''")
                icon_expr = f"New-Object System.Drawing.Icon('{i_esc}')"
            else:
                icon_expr = "[System.Drawing.SystemIcons]::Shield"
            ps = (
                "Add-Type -AssemblyName System.Windows.Forms; "
                "Add-Type -AssemblyName System.Drawing; "
                "$n = New-Object System.Windows.Forms.NotifyIcon; "
                f"$n.Icon = {icon_expr}; "
                "$n.BalloonTipIcon = [System.Windows.Forms.ToolTipIcon]::Warning; "
                f"$n.BalloonTipTitle = '{t_esc}'; "
                f"$n.BalloonTipText = '{m_esc}'; "
                "$n.Visible = $true; "
                "$n.ShowBalloonTip(7000); "
                "Start-Sleep -Seconds 8; "
                "$n.Dispose()"
            )
            subprocess.Popen(
                ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                **popen_no_window_kwargs(),
            )
        elif IS_MACOS:
            t_esc = safe_title.replace('"', '\\"')
            m_esc = safe_msg.replace('"', '\\"')
            subprocess.Popen(
                ["osascript", "-e", f'display notification "{m_esc}" with title "{t_esc}"'],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        else:
            if shutil.which("notify-send"):
                args = ["notify-send", "-u", "critical", safe_title, safe_msg]
                if icon_path and icon_path.exists():
                    args = ["notify-send", "-u", "critical", "-i", str(icon_path), safe_title, safe_msg]
                subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass


def send_to_trash(file_path: Path) -> Tuple[bool, str]:
    """Moves a file to the OS Recycle Bin / Trash safely without external packages."""
    if not file_path.exists():
        return False, "File does not exist"
    try:
        if IS_WINDOWS:
            escaped = str(file_path).replace("'", "''")
            ps = (
                "Add-Type -AssemblyName Microsoft.VisualBasic; "
                f"[Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile('{escaped}', 'OnlyErrorDialogs', 'SendToRecycleBin')"
            )
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps],
                capture_output=True,
                text=True,
                timeout=20,
                **popen_no_window_kwargs(),
            )
            if proc.returncode == 0 and not file_path.exists():
                return True, "Moved original to Windows Recycle Bin"
            return False, proc.stderr.strip() or "Recycle Bin move failed"

        if IS_MACOS:
            esc = str(file_path).replace('"', '\\"')
            proc = subprocess.run(
                ["osascript", "-e", f'tell application "Finder" to delete POSIX file "{esc}"'],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if proc.returncode == 0 and not file_path.exists():
                return True, "Moved original to macOS Trash"
            # Fallback to ~/.Trash
            trash_dir = Path.home() / ".Trash"
            trash_dir.mkdir(parents=True, exist_ok=True)
            dest = trash_dir / file_path.name
            if dest.exists():
                dest = trash_dir / f"{file_path.stem}_{os.getpid()}{file_path.suffix}"
            shutil.move(str(file_path), str(dest))
            return True, f"Moved original to {trash_dir}"

        # Linux: gio trash -> trash-put -> FreeDesktop ~/.local/share/Trash/files
        for cmd in (["gio", "trash", str(file_path)], ["trash-put", str(file_path)]):
            if shutil.which(cmd[0]):
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
                if proc.returncode == 0 and not file_path.exists():
                    return True, f"Moved original to Trash via {cmd[0]}"
        trash_files = Path.home() / ".local" / "share" / "Trash" / "files"
        trash_files.mkdir(parents=True, exist_ok=True)
        dest = trash_files / file_path.name
        if dest.exists():
            dest = trash_files / f"{file_path.stem}_{os.getpid()}{file_path.suffix}"
        shutil.move(str(file_path), str(dest))
        return True, f"Moved original to {trash_files}"
    except Exception as exc:
        return False, str(exc)


def set_hidden_attribute(path: Path) -> None:
    try:
        if IS_WINDOWS:
            ctypes.windll.kernel32.SetFileAttributesW(str(path), 0x02)
        elif IS_MACOS and shutil.which("chflags"):
            subprocess.run(["chflags", "hidden", str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
    except Exception:
        pass


def clear_hidden_attribute(path: Path) -> None:
    try:
        if IS_WINDOWS:
            ctypes.windll.kernel32.SetFileAttributesW(str(path), 0x80)
        elif IS_MACOS and shutil.which("chflags"):
            subprocess.run(["chflags", "nohidden", str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
    except Exception:
        pass


def suspend_process_pid(pid: int) -> Dict[str, Any]:
    if pid <= 4 or pid == os.getpid():
        return {"ok": False, "error": "Safety block: refusing to suspend system or self PID."}
    try:
        if IS_WINDOWS:
            PROCESS_SUSPEND_RESUME = 0x0800
            handle = ctypes.windll.kernel32.OpenProcess(PROCESS_SUSPEND_RESUME, False, int(pid))
            if not handle:
                return {"ok": False, "error": f"Could not open PID {pid} (may require Administrator rights)."}
            try:
                ntstatus = ctypes.windll.ntdll.NtSuspendProcess(handle)
                if ntstatus == 0:
                    return {"ok": True, "pid": pid, "message": f"Suspended (frozen) PID {pid}."}
                return {"ok": False, "error": f"NtSuspendProcess returned status {ntstatus}."}
            finally:
                ctypes.windll.kernel32.CloseHandle(handle)
        else:
            os.kill(int(pid), signal.SIGSTOP)
            return {"ok": True, "pid": pid, "message": f"Suspended (SIGSTOP) PID {pid}."}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def resume_process_pid(pid: int) -> Dict[str, Any]:
    try:
        if IS_WINDOWS:
            PROCESS_SUSPEND_RESUME = 0x0800
            handle = ctypes.windll.kernel32.OpenProcess(PROCESS_SUSPEND_RESUME, False, int(pid))
            if not handle:
                return {"ok": False, "error": f"Could not open PID {pid}."}
            try:
                ntstatus = ctypes.windll.ntdll.NtResumeProcess(handle)
                return {"ok": ntstatus == 0, "pid": pid, "message": f"Resumed PID {pid}." if ntstatus == 0 else f"Status {ntstatus}"}
            finally:
                ctypes.windll.kernel32.CloseHandle(handle)
        else:
            os.kill(int(pid), signal.SIGCONT)
            return {"ok": True, "pid": pid, "message": f"Resumed (SIGCONT) PID {pid}."}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def terminate_process_pid(pid: int) -> Dict[str, Any]:
    if pid <= 4 or pid == os.getpid():
        return {"ok": False, "error": "Safety block: refusing to terminate system or self PID."}
    try:
        if IS_WINDOWS:
            PROCESS_TERMINATE = 0x0001
            handle = ctypes.windll.kernel32.OpenProcess(PROCESS_TERMINATE, False, int(pid))
            if not handle:
                return {"ok": False, "error": f"Could not open PID {pid} (may require Administrator rights)."}
            try:
                ok = ctypes.windll.kernel32.TerminateProcess(handle, 1)
                return {"ok": bool(ok), "pid": pid, "message": f"Terminated PID {pid}." if ok else "TerminateProcess failed."}
            finally:
                ctypes.windll.kernel32.CloseHandle(handle)
        else:
            os.kill(int(pid), signal.SIGTERM)
            return {"ok": True, "pid": pid, "message": f"Terminated (SIGTERM) PID {pid}."}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def get_storage_stats(config: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Returns disk usage cards across Windows drive letters or macOS/Linux mount points."""
    targets: Dict[str, str] = {}
    custom_labels = config.get("drive_labels", {})

    if IS_WINDOWS:
        targets["C:\\"] = custom_labels.get("C:\\", "System")
        for key, lib in config.get("media_libraries", {}).items():
            lp = expand_path(lib.get("path", ""))
            if len(lp) >= 2 and lp[1] == ":":
                root = f"{lp[0].upper()}:\\"
                targets[root] = custom_labels.get(root, lib.get("label", key.title()))
        for rk, lbl in custom_labels.items():
            targets[rk] = lbl
    else:
        seen_devs = set()
        try:
            sys_dev = os.stat("/").st_dev
            seen_devs.add(sys_dev)
            targets["/"] = custom_labels.get("/", "System (/)")
        except Exception:
            pass
        for key, lib in config.get("media_libraries", {}).items():
            lp = expand_path(lib.get("path", ""))
            if lp and os.path.exists(lp):
                try:
                    dev = os.stat(lp).st_dev
                    if dev not in seen_devs:
                        seen_devs.add(dev)
                        targets[lp] = custom_labels.get(lp, lib.get("label", key.title()))
                except Exception:
                    pass

    drives: List[Dict[str, Any]] = []
    for root, label in targets.items():
        if not os.path.exists(root):
            continue
        try:
            usage = shutil.disk_usage(root)
            drives.append({
                "drive": root,
                "label": label,
                "total_gb": round(usage.total / (1024 ** 3), 1),
                "used_gb": round(usage.used / (1024 ** 3), 1),
                "free_gb": round(usage.free / (1024 ** 3), 1),
                "used_pct": round((usage.used / usage.total) * 100, 1) if usage.total else 0,
            })
        except Exception:
            pass
    return drives
