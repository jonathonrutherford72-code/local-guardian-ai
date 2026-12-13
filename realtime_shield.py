"""
Local Guardian Shield — Real-Time Folder Watcher (Alert & Hold Mode).

Continuously watches Downloads, %TEMP%, and configured Media roots for newly
created or modified suspicious files (executables, scripts, double-extension traps,
MalwareBazaar SHA-256 matches, and behavioral policy rule hits).

Mode: Alert & Hold for 1-Click Approval
  - NEVER silently deletes or quarantines files on its own.
  - Logs live alerts for the Local Guardian AI Dashboard (with 1-Click Quarantine / Allowlist / Dismiss).
  - Fires a native Windows desktop balloon notification on High/Critical alerts.
"""

import json
import os
import subprocess
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ransomware_canary import RansomwareCanary

BASE_DIR = Path(__file__).resolve().parent


def _now_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def send_windows_notification(title: str, message: str) -> None:
    """Fires a non-blocking native Windows notification balloon without external packages."""
    safe_title = title.replace("'", "''")[:80]
    safe_msg = message.replace("'", "''")[:200]
    ico_file = BASE_DIR / "static" / "favicon.ico"
    icon_expr = (
        f"New-Object System.Drawing.Icon('{str(ico_file).replace(chr(39), chr(39)+chr(39))}')"
        if ico_file.exists()
        else "[System.Drawing.SystemIcons]::Shield"
    )
    ps = (
        "Add-Type -AssemblyName System.Windows.Forms; "
        "Add-Type -AssemblyName System.Drawing; "
        "$n = New-Object System.Windows.Forms.NotifyIcon; "
        f"$n.Icon = {icon_expr}; "
        "$n.BalloonTipIcon = [System.Windows.Forms.ToolTipIcon]::Warning; "
        f"$n.BalloonTipTitle = '{safe_title}'; "
        f"$n.BalloonTipText = '{safe_msg}'; "
        "$n.Visible = $true; "
        "$n.ShowBalloonTip(7000); "
        "Start-Sleep -Seconds 8; "
        "$n.Dispose()"
    )
    try:
        subprocess.Popen(
            ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except Exception:
        pass


class RealTimeShield:
    def __init__(self, config: Dict[str, Any], security_scanner: Any, canary: Optional[RansomwareCanary] = None):
        self.config = config
        self.security = security_scanner
        self.intel = security_scanner.intel
        self.canary = canary or RansomwareCanary(config)
        self._lock = threading.Lock()
        self._running = False
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._baseline: Dict[str, Tuple[float, int]] = {}
        self.alerts: List[Dict[str, Any]] = []
        self.started_at: Optional[str] = None
        self.files_inspected: int = 0
        self.last_sweep_at: Optional[str] = None

        raw_r = config.get("reports_dir", "reports")
        rep_dir = Path(raw_r) if Path(raw_r).is_absolute() else (BASE_DIR / raw_r)
        rep_dir.mkdir(parents=True, exist_ok=True)
        self.alerts_path = rep_dir / "shield_alerts.json"
        self._load_alerts()

    def _load_alerts(self) -> None:
        if self.alerts_path.exists():
            try:
                self.alerts = json.loads(self.alerts_path.read_text(encoding="utf-8"))[:100]
            except Exception:
                self.alerts = []

    def _save_alerts(self) -> None:
        try:
            self.alerts_path.write_text(json.dumps(self.alerts[:100], indent=2), encoding="utf-8")
        except Exception:
            pass

    def get_watched_paths(self) -> List[Path]:
        candidates: List[str] = list(self.config.get("security_scan_paths", []))
        dl = str(Path.home() / "Downloads")
        if dl not in candidates:
            candidates.append(dl)
        tmp = os.environ.get("TEMP", "")
        if tmp and tmp not in candidates:
            candidates.append(tmp)
        paths: List[Path] = []
        seen = set()
        for c in candidates:
            p = Path(c)
            if p.exists() and p.is_dir():
                norm = os.path.normcase(str(p))
                if norm not in seen:
                    seen.add(norm)
                    paths.append(p)
        return paths

    def _iter_watched_files(self, roots: List[Path], watched_exts: set) -> List[Path]:
        results: List[Path] = []
        for root in roots:
            # Keep TEMP shallow (depth 2) and media/Downloads shallow (depth 3) for ultra-low CPU
            base_depth = len(root.parts)
            max_depth = 1 if root.name.lower() == "temp" else 3
            for dirpath, dirnames, filenames in os.walk(root):
                cur = Path(dirpath)
                depth = len(cur.parts) - base_depth
                dirnames[:] = [
                    d for d in dirnames
                    if depth < max_depth and d.lower() not in {"$recycle.bin", "system volume information", "windowsapps", "xbox", "collections"}
                ]
                for fn in filenames:
                    ext = Path(fn).suffix.lower()
                    if ext in watched_exts:
                        results.append(cur / fn)
        return results

    def start(self) -> Dict[str, Any]:
        with self._lock:
            if self._running:
                return self.get_status()
            self._stop_event.clear()
            self._running = True
            self.started_at = _now_iso()
            self._thread = threading.Thread(target=self._watch_loop, daemon=True)
            self._thread.start()
        return self.get_status()

    def stop(self) -> Dict[str, Any]:
        with self._lock:
            self._running = False
            self._stop_event.set()
        return self.get_status()

    def _watch_loop(self) -> None:
        watched_exts = {e.lower() for e in self.intel.rules_data.get("watched_extensions_realtime", [])}
        roots = self.get_watched_paths()

        # Ensure Ransomware Canary decoys are deployed when Shield starts
        if not self.canary.deployed_canaries:
            self.canary.deploy_canaries()

        # Build baseline snapshot so pre-existing files don't trigger alerts on startup
        self._baseline.clear()
        for f in self._iter_watched_files(roots, watched_exts):
            try:
                st = f.stat()
                self._baseline[os.path.normcase(str(f))] = (st.st_mtime, st.st_size)
            except Exception:
                pass

        tick = 0
        while not self._stop_event.is_set():
            self._stop_event.wait(1.5)
            if self._stop_event.is_set():
                break
            tick += 1
            try:
                # Ultra-fast 1.5s Ransomware Canary integrity check
                canary_events = self.canary.check_integrity()
                for ev in canary_events:
                    with self._lock:
                        self.alerts.insert(0, ev)
                        self._save_alerts()
                    send_windows_notification(
                        "CRITICAL: RANSOMWARE CANARY TRIPPED!",
                        f"{ev['verdict']} in {Path(ev['folder']).name}. Open Local Guardian AI immediately!",
                    )
            except Exception:
                pass
            if tick % 3 == 0:
                try:
                    self._sweep(roots, watched_exts)
                except Exception:
                    pass

    def _sweep(self, roots: List[Path], watched_exts: set) -> None:
        media_roots = {
            os.path.normcase(lib.get("path", ""))
            for lib in self.config.get("media_libraries", {}).values()
            if lib.get("path")
        }
        current_files = self._iter_watched_files(roots, watched_exts)
        self.last_sweep_at = _now_iso()

        for f in current_files:
            norm = os.path.normcase(str(f))
            try:
                st = f.stat()
            except Exception:
                continue
            sig_tuple = (st.st_mtime, st.st_size)
            prev = self._baseline.get(norm)
            if prev == sig_tuple:
                continue
            self._baseline[norm] = sig_tuple

            # Skip partial/temp zero-byte files still being written
            if st.st_size == 0 or f.name.lower().endswith((".tmp", ".crdownload", ".part", ".!qb")):
                continue

            self.files_inspected += 1
            if self.intel.is_allowlisted(path=str(f), name=f.name):
                continue

            # Run fast policy + hash + signature inspection (skip heavy Defender per-file unless triggered)
            scan = self.security.scan_single_file(
                str(f),
                auto_update_policies=False,
                use_ai=True,
                run_defender=False,
            )
            if not scan.get("ok"):
                continue

            finding = scan.get("finding", {})
            in_media = any(norm.startswith(mr + "\\") for mr in media_roots if mr)
            indicators = finding.get("indicators", [])
            risk = finding.get("risk_level", "Benign")

            # Alert if inside a media drive OR has any policy/hash/signature indicator OR High/Critical risk
            if in_media and "Executable/script dropped inside a media library" not in indicators:
                indicators.insert(0, "Executable/script dropped inside a media library")
                if risk in ("Benign", "Low", "Medium"):
                    risk = "High"
                    finding["risk_level"] = "High"

            if not indicators and risk in ("Benign", "Low"):
                continue

            alert = {
                "id": f"shd-{uuid.uuid4().hex[:8]}",
                "detected_at": _now_iso(),
                "status": "open",
                "name": finding.get("name", f.name),
                "path": str(f),
                "sha256": finding.get("sha256", ""),
                "risk_level": risk,
                "verdict": finding.get("verdict", "Suspicious file detected"),
                "explanation": finding.get("explanation", ""),
                "indicators": indicators,
                "signature_status": finding.get("signature_status", ""),
                "action_type": "quarantine_file",
            }
            with self._lock:
                self.alerts.insert(0, alert)
                self._save_alerts()

            if risk in ("Critical", "High"):
                send_windows_notification(
                    f"Local Guardian Shield ({risk})",
                    f"{f.name} flagged in {f.parent.name}. Open Local Guardian AI to review & quarantine.",
                )

    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            open_alerts = sum(1 for a in self.alerts if a.get("status") == "open")
            return {
                "running": self._running,
                "mode": "Alert & Hold (1-Click Approve)",
                "started_at": self.started_at,
                "last_sweep_at": self.last_sweep_at,
                "files_inspected": self.files_inspected,
                "watched_paths": [str(p) for p in self.get_watched_paths()],
                "open_alerts": open_alerts,
            }

    def list_alerts(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self.alerts)

    def record_alert(self, alert: Dict[str, Any], notify: bool = True) -> None:
        with self._lock:
            self.alerts.insert(0, alert)
            self._save_alerts()
        if notify:
            send_windows_notification(
                alert.get("name", "Local Guardian Shield Alert"),
                alert.get("verdict", "Open Local Guardian AI to inspect."),
            )

    def dismiss_alert(self, alert_id: str, new_status: str = "dismissed") -> Dict[str, Any]:
        with self._lock:
            for a in self.alerts:
                if a.get("id") == alert_id:
                    a["status"] = new_status
                    self._save_alerts()
                    return {"ok": True}
        return {"ok": False, "error": "Alert not found"}
