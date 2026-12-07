"""
Local Guardian Shield — Ransomware Canary Tripwire Engine.

Places hidden, Jellyfin-safe decoy ("canary") files across Downloads, Documents,
Desktop, and configured Media library roots. Continuously verifies every canary's
existence and SHA-256 hash (~1.5s interval, near-zero CPU).

If any canary is modified, encrypted, deleted, or renamed (e.g., `.locked`/`.crypt`):
  1. Raises an immediate CRITICAL Ransomware Tripwire Alert + Windows notification.
  2. Captures currently running unsigned / high-I/O suspect processes (strictly
     excluding Windows system processes, Ollama, Jellyfin, qBittorrent, and self).
  3. Optionally freezes (suspends) unsigned high-I/O suspect processes via
     ntdll.NtSuspendProcess if Auto-Suspend Emergency Brake is enabled by user.
  4. Also checks Windows Defender's native kernel-level Controlled Folder Access status.
"""

import ctypes
import hashlib
import json
import os
import subprocess
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

BASE_DIR = Path(__file__).resolve().parent

CANARY_PREFIX = "00_lg_canary_"
CANARY_FILENAMES = (
    f"{CANARY_PREFIX}docs.txt",
    f"{CANARY_PREFIX}backup.pdf",
)

FILE_ATTRIBUTE_HIDDEN = 0x02

PROTECTED_PROCESS_NAMES = {
    "system", "idle", "registry", "smss", "csrss", "wininit", "services",
    "lsass", "svchost", "winlogon", "dwm", "explorer", "taskhostw", "sihost",
    "ctfmon", "fontdrvhost", "runtimebroker", "searchindexer", "searchhost",
    "msmpeng", "mpcmdrun", "nissrv", "securityhealthservice", "securityhealthsystray",
    "shellexperiencehost", "startmenuexperiencehost", "audiodg", "spoolsv",
    "conhost", "cmd", "powershell", "pwsh", "python", "pythonw",
    "ollama", "jellyfin", "jellyfin.windows.tray", "qbittorrent", "ampchor",
    "chrome", "msedge", "firefox", "discord", "steam", "steamwebhelper",
}


def _now_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> Optional[str]:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except Exception:
        return None


def _set_hidden_windows(path: Path) -> None:
    try:
        ctypes.windll.kernel32.SetFileAttributesW(str(path), FILE_ATTRIBUTE_HIDDEN)
    except Exception:
        pass


def suspend_process_pid(pid: int) -> Dict[str, Any]:
    """Suspends (freezes) a running process by PID via ntdll.NtSuspendProcess."""
    if pid <= 4 or pid == os.getpid():
        return {"ok": False, "error": "Safety block: refusing to suspend system or self PID."}
    PROCESS_SUSPEND_RESUME = 0x0800
    try:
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
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def resume_process_pid(pid: int) -> Dict[str, Any]:
    """Resumes a previously suspended process by PID."""
    PROCESS_SUSPEND_RESUME = 0x0800
    try:
        handle = ctypes.windll.kernel32.OpenProcess(PROCESS_SUSPEND_RESUME, False, int(pid))
        if not handle:
            return {"ok": False, "error": f"Could not open PID {pid}."}
        try:
            ntstatus = ctypes.windll.ntdll.NtResumeProcess(handle)
            return {"ok": ntstatus == 0, "pid": pid, "message": f"Resumed PID {pid}." if ntstatus == 0 else f"Status {ntstatus}"}
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def terminate_process_pid(pid: int) -> Dict[str, Any]:
    """Terminates a user-confirmed malicious process by PID."""
    if pid <= 4 or pid == os.getpid():
        return {"ok": False, "error": "Safety block: refusing to terminate system or self PID."}
    PROCESS_TERMINATE = 0x0001
    try:
        handle = ctypes.windll.kernel32.OpenProcess(PROCESS_TERMINATE, False, int(pid))
        if not handle:
            return {"ok": False, "error": f"Could not open PID {pid} (may require Administrator rights)."}
        try:
            ok = ctypes.windll.kernel32.TerminateProcess(handle, 1)
            return {"ok": bool(ok), "pid": pid, "message": f"Terminated PID {pid}." if ok else "TerminateProcess failed."}
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def get_controlled_folder_access_status() -> Dict[str, Any]:
    ps = (
        "try { "
        "$p = Get-MpPreference -ErrorAction Stop; "
        "[PSCustomObject]@{ "
        "  state = [int]$p.EnableControlledFolderAccess; "
        "  folders_count = if($p.ControlledFolderAccessProtectedFolders){$p.ControlledFolderAccessProtectedFolders.Count}else{0} "
        "} | ConvertTo-Json -Compress "
        "} catch { Write-Output '{\"state\":-1,\"folders_count\":0}' }"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps],
            capture_output=True,
            text=True,
            timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        data = json.loads(proc.stdout.strip() or '{"state":-1,"folders_count":0}')
        state_map = {0: "Disabled", 1: "Enabled", 2: "Audit Mode", 3: "Block Disk Modification"}
        st = int(data.get("state", -1))
        return {
            "state_code": st,
            "label": state_map.get(st, "Unknown"),
            "enabled": st == 1,
            "protected_folders_count": int(data.get("folders_count", 0)),
        }
    except Exception:
        return {"state_code": -1, "label": "Unknown", "enabled": False, "protected_folders_count": 0}


def find_suspect_processes() -> List[Dict[str, Any]]:
    """Finds unsigned non-system processes currently running (ordered by CPU/memory activity)."""
    ps = r"""
$out = @()
$procs = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Id -gt 4 } | Sort-Object CPU -Descending | Select-Object -First 45
foreach ($p in $procs) {
    $pp = $p.Path
    if ($pp -match '(?i)^C:\\Windows\\') { continue }
    $sig = 'Unknown'; $signer = ''
    try {
        $s = Get-AuthenticodeSignature -LiteralPath $pp -ErrorAction Stop
        $sig = [string]$s.Status
        if ($s.SignerCertificate) { $signer = $s.SignerCertificate.Subject }
    } catch {}
    if ($sig -ne 'Valid') {
        $out += [PSCustomObject]@{
            pid = $p.Id
            name = $p.Name
            path = $pp
            signature = $sig
            cpu = if($p.CPU){[math]::Round($p.CPU, 1)}else{0}
        }
    }
}
ConvertTo-Json -InputObject $out -Compress -Depth 3
"""
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps],
            capture_output=True,
            text=True,
            timeout=15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        raw = proc.stdout.strip()
        if not raw:
            return []
        rows = json.loads(raw)
        if isinstance(rows, dict):
            rows = [rows]
        filtered = []
        my_pid = os.getpid()
        for r in rows:
            pid = int(r.get("pid", 0))
            name_low = str(r.get("name", "")).lower()
            if pid == my_pid or name_low in PROTECTED_PROCESS_NAMES:
                continue
            filtered.append(r)
        return filtered[:10]
    except Exception:
        return []


class RansomwareCanary:
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        raw_db_dir = config.get("threat_db_dir", "threat_db")
        db_dir = Path(raw_db_dir) if Path(raw_db_dir).is_absolute() else (BASE_DIR / raw_db_dir)
        db_dir.mkdir(parents=True, exist_ok=True)
        self.manifest_path = db_dir / "canary_manifest.json"
        self.auto_suspend: bool = False
        self.deployed_canaries: List[Dict[str, Any]] = []
        self.triggered_ids: set = set()
        self._load_manifest()

    def _load_manifest(self) -> None:
        if self.manifest_path.exists():
            try:
                data = json.loads(self.manifest_path.read_text(encoding="utf-8"))
                self.auto_suspend = bool(data.get("auto_suspend", False))
                self.deployed_canaries = data.get("canaries", [])
            except Exception:
                self.deployed_canaries = []

    def _save_manifest(self) -> None:
        payload = {
            "updated_at": _now_iso(),
            "auto_suspend": self.auto_suspend,
            "canaries": self.deployed_canaries,
        }
        self.manifest_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    def get_target_folders(self) -> List[Path]:
        home = Path.home()
        candidates = [
            home / "Downloads",
            home / "Documents",
            home / "OneDrive" / "Documents",
            home / "Desktop",
            home / "OneDrive" / "Desktop",
        ]
        for lib in self.config.get("media_libraries", {}).values():
            lp = lib.get("path")
            if lp:
                candidates.append(Path(lp))

        result: List[Path] = []
        seen = set()
        for c in candidates:
            if c.exists() and c.is_dir():
                norm = os.path.normcase(str(c))
                if norm not in seen:
                    seen.add(norm)
                    result.append(c)
        return result

    def deploy_canaries(self) -> Dict[str, Any]:
        """Deploys or repairs hidden decoy canary files across protected folders."""
        folders = self.get_target_folders()
        deployed: List[Dict[str, Any]] = []

        for folder in folders:
            for fname in CANARY_FILENAMES:
                fpath = folder / fname
                token = hashlib.sha256(f"LG-CANARY|{os.path.normcase(str(fpath))}".encode("utf-8")).hexdigest()[:24]
                if fname.endswith(".pdf"):
                    content = (
                        f"%PDF-1.4\n% Local Guardian AI Ransomware Canary Tripwire ({token})\n"
                        f"% Do not edit or delete this hidden decoy file.\n%%EOF\n"
                    ).encode("utf-8")
                else:
                    content = (
                        f"Local Guardian AI Ransomware Canary Tripwire ({token})\n"
                        f"Folder: {folder.name}\n"
                        f"This hidden decoy file protects your system against mass encryption.\n"
                    ).encode("utf-8")

                try:
                    # Write if missing or previously tampered
                    need_write = not fpath.exists() or _sha256_file(fpath) != _sha256_bytes(content)
                    if need_write:
                        # Clear hidden attr before overwrite on Windows if exists
                        if fpath.exists():
                            try:
                                ctypes.windll.kernel32.SetFileAttributesW(str(fpath), 0x80)
                            except Exception:
                                pass
                        fpath.write_bytes(content)
                    _set_hidden_windows(fpath)
                    deployed.append({
                        "id": f"can-{token[:8]}",
                        "folder": str(folder),
                        "path": str(fpath),
                        "filename": fname,
                        "sha256": _sha256_bytes(content),
                        "size": len(content),
                    })
                except Exception:
                    continue

        self.deployed_canaries = deployed
        self.triggered_ids.clear()
        self._save_manifest()
        return {"ok": True, "deployed_count": len(deployed), "folders_count": len(folders)}

    def remove_canaries(self) -> Dict[str, Any]:
        removed = 0
        for c in self.deployed_canaries:
            p = Path(c["path"])
            if p.exists():
                try:
                    ctypes.windll.kernel32.SetFileAttributesW(str(p), 0x80)
                    p.unlink()
                    removed += 1
                except Exception:
                    pass
        self.deployed_canaries = []
        self.triggered_ids.clear()
        self._save_manifest()
        return {"ok": True, "removed_count": removed}

    def set_auto_suspend(self, enabled: bool) -> Dict[str, Any]:
        self.auto_suspend = bool(enabled)
        self._save_manifest()
        return {"ok": True, "auto_suspend": self.auto_suspend}

    def check_integrity(self) -> List[Dict[str, Any]]:
        """Fast integrity check of all deployed canary files. Returns any newly tripped events."""
        events: List[Dict[str, Any]] = []
        if not self.deployed_canaries:
            return events

        for c in self.deployed_canaries:
            cid = c["id"]
            if cid in self.triggered_ids:
                continue
            p = Path(c["path"])
            reason = None
            suspicious_siblings: List[str] = []

            if not p.exists():
                reason = "Canary decoy file was DELETED or RENAMED (possible ransomware encryption)"
                # Look for newly renamed encrypted version like 00_lg_canary_docs.txt.locked
                parent = Path(c["folder"])
                if parent.exists():
                    try:
                        for sib in parent.iterdir():
                            if sib.name.startswith(c["filename"]) and sib.name != c["filename"]:
                                suspicious_siblings.append(sib.name)
                    except Exception:
                        pass
                if suspicious_siblings:
                    reason = f"Canary decoy was RENAMED/ENCRYPTED to: {', '.join(suspicious_siblings[:3])}"
            else:
                cur_hash = _sha256_file(p)
                if cur_hash and cur_hash != c["sha256"]:
                    reason = "Canary decoy content was MODIFIED/ENCRYPTED (SHA-256 mismatch!)"

            if reason:
                self.triggered_ids.add(cid)
                suspects = find_suspect_processes()
                suspended_pids: List[int] = []
                if self.auto_suspend:
                    for sp in suspects[:3]:
                        sres = suspend_process_pid(int(sp["pid"]))
                        if sres.get("ok"):
                            suspended_pids.append(int(sp["pid"]))

                events.append({
                    "id": f"rsw-{uuid.uuid4().hex[:8]}",
                    "canary_id": cid,
                    "detected_at": _now_iso(),
                    "status": "open",
                    "is_ransomware_canary": True,
                    "name": f"RANSOMWARE TRIPWIRE: {c['filename']}",
                    "path": c["path"],
                    "folder": c["folder"],
                    "risk_level": "Critical",
                    "verdict": reason,
                    "explanation": (
                        "A hidden Ransomware Canary decoy file was altered or removed. "
                        "Inspect the suspect processes below immediately and Suspend/Terminate any unrecognized program."
                    ),
                    "indicators": [reason] + ([f"Renamed artifacts: {', '.join(suspicious_siblings)}"] if suspicious_siblings else []),
                    "suspect_processes": suspects,
                    "auto_suspended_pids": suspended_pids,
                    "action_type": "ransomware_canary",
                })
        return events

    def run_safe_drill(self) -> Dict[str, Any]:
        """Safely modifies 1 canary temporarily to verify the tripwire triggers, then repairs it."""
        if not self.deployed_canaries:
            self.deploy_canaries()
        if not self.deployed_canaries:
            return {"ok": False, "error": "No target folders available to deploy a canary."}

        target = self.deployed_canaries[0]
        p = Path(target["path"])
        try:
            if p.exists():
                ctypes.windll.kernel32.SetFileAttributesW(str(p), 0x80)
            p.write_bytes(b"SIMULATED_RANSOMWARE_ENCRYPTION_DRILL_" + os.urandom(32))
            events = self.check_integrity()
            # Repair the canary immediately after verifying detection!
            self.deploy_canaries()
            if events:
                ev = events[0]
                ev["name"] = f"[SAFE DRILL] {ev['name']}"
                ev["explanation"] = (
                    "Safe Ransomware Drill succeeded! Local Guardian Shield detected the modified decoy file "
                    "in milliseconds and automatically restored the clean canary."
                )
                return {"ok": True, "triggered": True, "event": ev}
            return {"ok": False, "triggered": False, "error": "Canary did not trigger during drill."}
        except Exception as exc:
            self.deploy_canaries()
            return {"ok": False, "error": str(exc)}

    def get_status(self) -> Dict[str, Any]:
        healthy = 0
        for c in self.deployed_canaries:
            p = Path(c["path"])
            if p.exists() and _sha256_file(p) == c["sha256"]:
                healthy += 1
        folders = sorted({c["folder"] for c in self.deployed_canaries})
        return {
            "active": len(self.deployed_canaries) > 0,
            "deployed_count": len(self.deployed_canaries),
            "healthy_count": healthy,
            "tripped_count": len(self.triggered_ids),
            "folders_count": len(folders),
            "folders": folders,
            "auto_suspend": self.auto_suspend,
            "controlled_folder_access": get_controlled_folder_access_status(),
        }
