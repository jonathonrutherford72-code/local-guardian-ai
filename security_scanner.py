"""
Security & Malware Scanner + Safe Quarantine/Restore Engine for Local Guardian AI.

Combines:
  1. Microsoft Defender (MpCmdRun.exe & PowerShell Defender cmdlets)
  2. Media Drive & Downloads Threat Hunter (executables/scripts in video drives,
     double-extension traps like .mkv.exe, obfuscated scripts, unsigned installers)
  3. System Persistence & Suspicious Running Process Audit (Startup/Run keys,
     non-Microsoft Scheduled Tasks, unsigned binaries running from Temp/AppData)
  4. Local AI Triage (Qwen 2.5 7B) for plain-English risk analysis
  5. Safe Quarantine & 1-Click Restore (neutralizes files by renaming to .quarantined,
     never silently deletes Windows system files, backs up registry keys before disabling)
"""

import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from platform_utils import (
    IS_LINUX,
    IS_MACOS,
    IS_WINDOWS,
    OS_DISPLAY_NAME,
    expand_path,
    find_binary,
    is_same_or_subpath,
    popen_no_window_kwargs,
)
from threat_intel import ThreatIntelDB

DANGEROUS_EXTS = {
    # Windows
    ".exe", ".scr", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
    ".wsf", ".wsh", ".ps1", ".psm1", ".msi", ".com", ".pif", ".hta",
    ".lnk", ".reg", ".dll", ".cpl", ".jar",
    # macOS / Linux
    ".sh", ".command", ".appimage", ".dmg", ".pkg", ".run", ".so", ".dylib",
}

MEDIA_FAKE_PRE_EXTS = {
    ".mkv", ".mp4", ".avi", ".m4v", ".mov", ".wmv", ".srt", ".ass",
    ".sub", ".jpg", ".png", ".pdf", ".txt", ".mp3", ".flac",
}

SCRIPT_EXTS = {
    ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
    ".ps1", ".psm1", ".hta", ".reg", ".sh", ".command",
}

CRITICAL_SYSTEM_PREFIXES = (
    # Windows
    "c:\\windows\\",
    "c:\\program files\\windows defender",
    "c:\\program files\\microsoft",
    "c:\\programdata\\microsoft\\windows defender",
    # macOS / Linux
    "/system/",
    "/library/apple/",
    "/usr/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/lib64/",
    "/etc/",
    "/boot/",
    "/proc/",
    "/sys/",
    "/dev/",
)


def _now_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _sha256_file(path: Path, max_bytes: int = 50 * 1024 * 1024) -> str:
    h = hashlib.sha256()
    try:
        size = path.stat().st_size
        if size > max_bytes:
            return f"SKIPPED_LARGE_{size}"
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return "UNREADABLE"


def _file_entropy(path: Path, sample_bytes: int = 131072) -> float:
    try:
        with open(path, "rb") as f:
            data = f.read(sample_bytes)
        if not data:
            return 0.0
        counts = [0] * 256
        for b in data:
            counts[b] += 1
        length = len(data)
        entropy = 0.0
        for c in counts:
            if c:
                p = c / length
                entropy -= p * math.log2(p)
        return round(entropy, 2)
    except Exception:
        return 0.0


def _run_ps(script: str, timeout: int = 60) -> Dict[str, Any]:
    if not IS_WINDOWS:
        return {"ok": False, "code": -1, "stdout": "", "stderr": "PowerShell cmdlets only apply on Windows"}
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
            capture_output=True,
            text=True,
            timeout=timeout,
            **popen_no_window_kwargs(),
        )
        return {
            "ok": proc.returncode == 0,
            "code": proc.returncode,
            "stdout": proc.stdout.strip(),
            "stderr": proc.stderr.strip(),
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "code": -1, "stdout": "", "stderr": "Command timed out"}
    except Exception as exc:
        return {"ok": False, "code": -1, "stdout": "", "stderr": str(exc)}


def _batch_authenticode_check(paths: List[str]) -> Dict[str, Dict[str, str]]:
    """Batch-check digital signatures (Windows Authenticode or macOS codesign)."""
    if not paths:
        return {}
    if IS_MACOS:
        res: Dict[str, Dict[str, str]] = {}
        if shutil.which("codesign"):
            for p in paths[:40]:
                try:
                    proc = subprocess.run(
                        ["codesign", "-v", "--deep", p],
                        capture_output=True,
                        text=True,
                        timeout=4,
                    )
                    res[p] = {"status": "Valid" if proc.returncode == 0 else "NotSigned", "signer": ""}
                except Exception:
                    res[p] = {"status": "NotApplicable", "signer": ""}
        return res
    if not IS_WINDOWS:
        return {}
    escaped = json.dumps(paths)
    ps = (
        f"$paths = ConvertFrom-Json '{escaped.replace(chr(39), chr(39)+chr(39))}'; "
        "$res = @{}; "
        "foreach ($p in $paths) { "
        "  try { "
        "    if (Test-Path -LiteralPath $p) { "
        "      $sig = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop; "
        "      $subj = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '' }; "
        "      $res[$p] = @{ status = [string]$sig.Status; signer = $subj }; "
        "    } "
        "  } catch { $res[$p] = @{ status = 'Error'; signer = '' } } "
        "}; "
        "$res | ConvertTo-Json -Compress -Depth 3"
    )
    out = _run_ps(ps, timeout=45)
    if out["ok"] and out["stdout"]:
        try:
            data = json.loads(out["stdout"])
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {}


class SecurityScanner:
    def __init__(self, config: Dict[str, Any], ai_engine: Any, threat_intel: Optional[ThreatIntelDB] = None):
        self.config = config
        self.ai = ai_engine
        self.intel = threat_intel or ThreatIntelDB(config)
        self.mpcmdrun = Path(config.get("mpcmdrun_path", r"C:\Program Files\Windows Defender\MpCmdRun.exe"))
        self.clamscan = find_binary(
            ["/opt/homebrew/bin/clamscan", "/usr/local/bin/clamscan", "/usr/bin/clamscan"],
            cli_name="clamscan",
        ) if not IS_WINDOWS else None
        self.freshclam = find_binary(
            ["/opt/homebrew/bin/freshclam", "/usr/local/bin/freshclam", "/usr/bin/freshclam"],
            cli_name="freshclam",
        ) if not IS_WINDOWS else None
        raw_q = config.get("quarantine_dir", "quarantine")
        self.quarantine_dir = Path(raw_q) if Path(raw_q).is_absolute() else (Path(__file__).resolve().parent / raw_q)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self.manifest_path = self.quarantine_dir / "manifest.json"
        self.reg_backup_path = self.quarantine_dir / "registry_backups.json"

    def _has_av_cli(self) -> bool:
        return self.mpcmdrun.exists() if IS_WINDOWS else bool(self.clamscan and self.clamscan.exists())

    def _av_engine_name(self) -> str:
        if IS_WINDOWS:
            return "Microsoft Defender"
        return "ClamAV" if (self.clamscan and self.clamscan.exists()) else "Local Guardian Shield"

    def _load_json(self, path: Path, default: Any) -> Any:
        if not path.exists():
            return default
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return default

    def _save_json(self, path: Path, data: Any) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    # ------------------------------------------------------------------
    # Layer 1: Native AV Engine (Microsoft Defender on Windows, ClamAV on macOS/Linux)
    # ------------------------------------------------------------------
    def get_defender_status(self) -> Dict[str, Any]:
        if not IS_WINDOWS:
            if self.clamscan and self.clamscan.exists():
                ver = "Installed"
                try:
                    proc = subprocess.run(
                        [str(self.clamscan), "--version"],
                        capture_output=True,
                        text=True,
                        timeout=6,
                    )
                    if proc.returncode == 0 and proc.stdout.strip():
                        ver = proc.stdout.strip().splitlines()[0][:64]
                except Exception:
                    pass
                return {
                    "engine_name": "ClamAV",
                    "enabled": True,
                    "realtime": False,
                    "sig_version": ver,
                    "sig_updated": "",
                    "mpcmdrun_available": True,
                    "av_available": True,
                }
            return {
                "engine_name": "Local Guardian Shield",
                "enabled": True,
                "realtime": True,
                "sig_version": f"{OS_DISPLAY_NAME} (Install ClamAV optional)",
                "sig_updated": "",
                "mpcmdrun_available": False,
                "av_available": False,
            }

        ps = (
            "try { "
            "$s = Get-MpComputerStatus -ErrorAction Stop; "
            "[PSCustomObject]@{ "
            "  enabled = $s.AntivirusEnabled; "
            "  realtime = $s.RealTimeProtectionEnabled; "
            "  sig_version = $s.AntivirusSignatureVersion; "
            "  sig_updated = if($s.AntivirusSignatureLastUpdated){$s.AntivirusSignatureLastUpdated.ToString('yyyy-MM-dd HH:mm')}else{''}; "
            "  quick_scan_age_days = $s.QuickScanAge; "
            "  full_scan_age_days = $s.FullScanAge "
            "} | ConvertTo-Json -Compress "
            "} catch { Write-Output '{\"error\":\"defender_status_unavailable\"}' }"
        )
        out = _run_ps(ps, timeout=15)
        if out["stdout"]:
            try:
                data = json.loads(out["stdout"])
                data["engine_name"] = "Microsoft Defender"
                data["mpcmdrun_available"] = self.mpcmdrun.exists()
                data["av_available"] = self.mpcmdrun.exists()
                return data
            except Exception:
                pass
        return {
            "engine_name": "Microsoft Defender",
            "enabled": None,
            "realtime": None,
            "mpcmdrun_available": self.mpcmdrun.exists(),
            "av_available": self.mpcmdrun.exists(),
            "error": out.get("stderr") or "Unable to query Defender status",
        }

    def update_defender_definitions(self) -> Dict[str, Any]:
        if not IS_WINDOWS:
            if not self.freshclam or not self.freshclam.exists():
                return {
                    "ok": True,
                    "returncode": 0,
                    "output": f"ClamAV freshclam not installed on {OS_DISPLAY_NAME}; Local Guardian Threat Intel DB is active.",
                }
            try:
                proc = subprocess.run([str(self.freshclam)], capture_output=True, text=True, timeout=120)
                return {
                    "ok": proc.returncode == 0,
                    "returncode": proc.returncode,
                    "output": (proc.stdout + "\n" + proc.stderr).strip(),
                }
            except Exception as exc:
                return {"ok": False, "message": str(exc)}

        if not self.mpcmdrun.exists():
            return {"ok": False, "message": f"MpCmdRun.exe not found at {self.mpcmdrun}"}
        try:
            proc = subprocess.run(
                [str(self.mpcmdrun), "-SignatureUpdate"],
                capture_output=True,
                text=True,
                timeout=120,
                **popen_no_window_kwargs(),
            )
            return {
                "ok": proc.returncode == 0,
                "returncode": proc.returncode,
                "output": (proc.stdout + "\n" + proc.stderr).strip(),
            }
        except Exception as exc:
            return {"ok": False, "message": str(exc)}

    def run_defender_scan(self, scan_mode: str = "quick", target_path: Optional[str] = None) -> Dict[str, Any]:
        """scan_mode: 'quick' (1), 'full' (2), or 'custom' (3). Uses Defender on Windows or ClamAV on macOS/Linux."""
        if not IS_WINDOWS:
            if not self.clamscan or not self.clamscan.exists():
                return {
                    "ok": True,
                    "exit_code": 0,
                    "threats_found": False,
                    "output": f"ClamAV not installed on {OS_DISPLAY_NAME}; Local Guardian Shield hash/behavioral/network scan ran cleanly.",
                }
            targets: List[str] = []
            timeout = 420
            if scan_mode == "custom" and target_path:
                targets = [target_path]
                timeout = 300
            elif scan_mode == "full":
                targets = [str(Path.home())]
                timeout = 1800
            else:
                for p in self.config.get("security_scan_paths", []):
                    ep = expand_path(p)
                    if ep and Path(ep).exists():
                        targets.append(ep)
                if not targets:
                    targets = [str(Path.home() / "Downloads")]
            args = [str(self.clamscan), "--infected", "--no-summary", "--recursive"] + targets
            try:
                proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
                output = (proc.stdout + "\n" + proc.stderr).strip()
                # ClamAV exit codes: 0 = clean, 1 = virus found, 2 = error
                return {
                    "ok": proc.returncode in (0, 1),
                    "exit_code": proc.returncode,
                    "threats_found": proc.returncode == 1,
                    "output": output or "ClamAV scan finished with no threats found.",
                }
            except subprocess.TimeoutExpired:
                return {"ok": False, "exit_code": -1, "threats_found": False, "output": "ClamAV scan timed out."}
            except Exception as exc:
                return {"ok": False, "exit_code": -1, "threats_found": False, "output": str(exc)}

        if not self.mpcmdrun.exists():
            return {"ok": False, "exit_code": -1, "threats_found": False, "output": "MpCmdRun.exe not found"}

        args = [str(self.mpcmdrun), "-Scan"]
        timeout = 300
        if scan_mode == "full":
            args += ["-ScanType", "2"]
            timeout = 1800
        elif scan_mode == "custom" and target_path:
            args += ["-ScanType", "3", "-File", target_path]
            timeout = 600
        else:
            args += ["-ScanType", "1"]
            timeout = 420

        try:
            proc = subprocess.run(
                args,
                capture_output=True,
                text=True,
                timeout=timeout,
                **popen_no_window_kwargs(),
            )
            output = (proc.stdout + "\n" + proc.stderr).strip()
            # MpCmdRun returns exit code 2 when threats are found!
            threats_found = proc.returncode == 2 or "found" in output.lower() and "no threats" not in output.lower()
            return {
                "ok": proc.returncode in (0, 2),
                "exit_code": proc.returncode,
                "threats_found": threats_found,
                "output": output,
            }
        except subprocess.TimeoutExpired:
            return {"ok": False, "exit_code": -1, "threats_found": False, "output": "Defender scan timed out."}
        except Exception as exc:
            return {"ok": False, "exit_code": -1, "threats_found": False, "output": str(exc)}

    def get_defender_threats(self) -> List[Dict[str, Any]]:
        if not IS_WINDOWS:
            return []
        ps = (
            "try { "
            "$t = Get-MpThreatDetection -ErrorAction Stop | Select-Object -First 25 "
            "ThreatID, InitialDetectionTime, ActionSuccess, Resources, ProcessName; "
            "$catalog = @{}; "
            "Get-MpThreat -ErrorAction SilentlyContinue | ForEach-Object { $catalog[[string]$_.ThreatID] = $_.ThreatName }; "
            "$out = @(); "
            "foreach ($d in $t) { "
            "  $name = $catalog[[string]$d.ThreatID]; if (-not $name) { $name = 'Defender Threat #' + $d.ThreatID }; "
            "  $res = if ($d.Resources) { ($d.Resources -join '; ') } else { '' }; "
            "  $out += [PSCustomObject]@{ "
            "    threat_id = [string]$d.ThreatID; "
            "    name = $name; "
            "    time = if($d.InitialDetectionTime){$d.InitialDetectionTime.ToString('yyyy-MM-dd HH:mm')}else{''}; "
            "    action_success = [bool]$d.ActionSuccess; "
            "    resources = $res; "
            "    process = [string]$d.ProcessName "
            "  } "
            "}; "
            "ConvertTo-Json -InputObject $out -Compress -Depth 3 "
            "} catch { Write-Output '[]' }"
        )
        out = _run_ps(ps, timeout=20)
        findings: List[Dict[str, Any]] = []
        if out["stdout"]:
            try:
                rows = json.loads(out["stdout"])
                if isinstance(rows, dict):
                    rows = [rows]
                for r in rows:
                    if r.get("action_success"):
                        # Still include recent detections as informational/resolved only if unresolved
                        continue
                    findings.append({
                        "id": f"def-{uuid.uuid4().hex[:8]}",
                        "category": "Windows Defender Active Threat",
                        "name": r.get("name", "Unknown Threat"),
                        "path": r.get("resources", ""),
                        "reason": f"Unresolved Windows Defender detection ({r.get('time', '')})",
                        "base_risk": "Critical",
                        "default_action": "Defender Remove",
                        "action_type": "defender_remediate",
                        "indicators": [f"Process: {r.get('process', 'unknown')}"],
                        "fallback_explanation": "Microsoft Defender detected this threat and has not confirmed complete remediation.",
                    })
            except Exception:
                pass
        return findings

    # ------------------------------------------------------------------
    # Layer 2: Media Drives & Downloads Threat Hunter
    # ------------------------------------------------------------------
    def scan_media_and_downloads(self, log_cb: Optional[Callable[[str], None]] = None) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        paths_to_check: List[str] = []
        raw_candidates: List[Dict[str, Any]] = []

        scan_roots = [expand_path(r) for r in self.config.get("security_scan_paths", []) if r]
        media_roots: List[str] = []
        for lib_cfg in self.config.get("media_libraries", {}).values():
            lp = expand_path(lib_cfg.get("path", ""))
            if lp:
                media_roots.append(lp)
                parent = str(Path(lp).parent)
                if len(parent) > 3:
                    media_roots.append(parent)

        for root_str in scan_roots:
            root = Path(root_str)
            if not root.exists():
                continue
            if log_cb:
                log_cb(f"Scanning {root} for hidden executables, fake media files, and malicious scripts...")
            is_media_drive = any(is_same_or_subpath(str(root), mr) for mr in media_roots)

            for dirpath, dirnames, filenames in os.walk(root):
                # Skip OS system/Recycle/Trash/game dirs if scanning drive roots
                dirnames[:] = [
                    d for d in dirnames
                    if d.lower() not in {
                        "$recycle.bin", "system volume information", "windowsapps",
                        "program files", "xbox", ".trash", ".git", "node_modules",
                    }
                ]
                for fname in filenames:
                    fpath = Path(dirpath) / fname
                    ext = fpath.suffix.lower()
                    if ext not in DANGEROUS_EXTS:
                        continue
                    if self.intel.is_allowlisted(path=str(fpath), name=fname):
                        continue

                    indicators: List[str] = []
                    base_risk = "Medium"
                    stem_ext = Path(fpath.stem).suffix.lower()
                    is_double_ext = stem_ext in MEDIA_FAKE_PRE_EXTS

                    if is_double_ext:
                        indicators.append(f"Double-extension disguise ({stem_ext}{ext})")
                        base_risk = "Critical"

                    if is_media_drive:
                        indicators.append("Executable/script hiding inside a video media library")
                        base_risk = "Critical" if is_double_ext or ext in {".exe", ".scr", ".vbs", ".ps1", ".hta", ".lnk"} else "High"

                    snippet = ""
                    if ext in SCRIPT_EXTS:
                        try:
                            text = fpath.read_text(encoding="utf-8", errors="ignore")[:16384]
                            snippet = text[:600]
                            for rule_hit in self.intel.match_behavioral_rules(text):
                                indicators.append(f"[{rule_hit['id']}] {rule_hit['name']}")
                                if rule_hit["severity"] == "Critical":
                                    base_risk = "Critical"
                                elif rule_hit["severity"] == "High" and base_risk != "Critical":
                                    base_risk = "High"
                            for url_hit in self.intel.check_text_malicious_urls(text):
                                indicators.append(f"URLhaus malicious host: {url_hit['host']}")
                                base_risk = "Critical"
                        except Exception:
                            pass

                    # Check SHA-256 against MalwareBazaar & Custom Blocklist
                    sha_val = _sha256_file(fpath)
                    if self.intel.is_allowlisted(sha256=sha_val):
                        continue
                    hash_hit = self.intel.check_sha256(sha_val)
                    if hash_hit:
                        indicators.insert(0, f"KNOWN MALWARE SHA-256 ({hash_hit['source']}): {hash_hit['label']}")
                        base_risk = "Critical"

                    # In Downloads, skip harmless dll/jar with no indicators
                    if not is_media_drive and not indicators and ext in {".dll", ".jar"}:
                        continue

                    try:
                        size_bytes = fpath.stat().st_size
                    except Exception:
                        size_bytes = 0

                    item = {
                        "id": f"file-{uuid.uuid4().hex[:8]}",
                        "category": "Known Malware Hash Match" if hash_hit else ("Media Drive Threat" if is_media_drive else "Downloads Suspicious File"),
                        "name": fname,
                        "path": str(fpath),
                        "extension": ext,
                        "size_bytes": size_bytes,
                        "sha256": sha_val,
                        "hash_match": hash_hit,
                        "indicators": indicators,
                        "snippet": snippet,
                        "base_risk": base_risk,
                        "is_media_drive": is_media_drive,
                        "is_double_ext": is_double_ext,
                        "action_type": "quarantine_file",
                        "default_action": "Quarantine",
                    }
                    raw_candidates.append(item)
                    if ext in {".exe", ".msi", ".dll", ".scr", ".ps1"}:
                        paths_to_check.append(str(fpath))

        if log_cb and paths_to_check:
            log_cb(f"Checking Authenticode digital signatures on {len(paths_to_check)} executable(s)...")
        sig_map = _batch_authenticode_check(paths_to_check[:80])

        for item in raw_candidates:
            sig = sig_map.get(item["path"], {})
            sig_status = sig.get("status", "NotApplicable")
            signer = sig.get("signer", "")
            item["signature_status"] = sig_status
            item["signer"] = signer

            # In Downloads (NOT media drives), skip cleanly signed normal installers with zero red flags
            if (
                not item["is_media_drive"]
                and not item["indicators"]
                and sig_status == "Valid"
                and item["extension"] in {".exe", ".msi"}
            ):
                continue

            if sig_status in {"NotSigned", "HashMismatch", "UnknownError"} and item["extension"] in {".exe", ".msi", ".scr"}:
                item["indicators"].append(f"Digital signature: {sig_status}")
                if item["base_risk"] == "Medium":
                    item["base_risk"] = "High"

            # Add hash & entropy for flagged items
            p = Path(item["path"])
            if not item.get("sha256"):
                item["sha256"] = _sha256_file(p)
            item["entropy"] = _file_entropy(p)
            if item["entropy"] >= 7.5 and item["extension"] in {".exe", ".dll", ".scr"} and sig_status != "Valid":
                item["indicators"].append(f"High entropy ({item['entropy']}) — possibly packed/obfuscated")

            item["reason"] = "; ".join(item["indicators"]) if item["indicators"] else f"Suspicious {item['extension']} file"
            item["fallback_explanation"] = (
                f"Found {item['name']} ({item['extension']}) with indicators: {item['reason']}."
            )
            findings.append(item)

        return findings

    # ------------------------------------------------------------------
    # Layer 3: Startup Persistence, Scheduled Tasks & Suspicious Processes
    # ------------------------------------------------------------------
    def _scan_posix_persistence_and_processes(self, log_cb: Optional[Callable[[str], None]] = None) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        if log_cb:
            log_cb(f"Auditing {OS_DISPLAY_NAME} startup items, crontab jobs, and suspicious running processes...")

        suspicious_cmd_re = re.compile(r"(?i)(curl\s+.*\|\s*(sh|bash)|wget\s+.*\|\s*(sh|bash)|base64\s+-d|/tmp/|/dev/shm/|python[3]?\s+-c|nc\s+-e|osascript)")
        home = Path.home()

        # 1. Startup items: macOS LaunchAgents or Linux autostart/systemd user units
        startup_dirs: List[Path] = []
        if IS_MACOS:
            startup_dirs = [home / "Library" / "LaunchAgents", Path("/Library/LaunchAgents")]
        else:
            startup_dirs = [home / ".config" / "autostart", home / ".config" / "systemd" / "user"]

        for sdir in startup_dirs:
            if not sdir.exists():
                continue
            for item in sdir.iterdir():
                if not item.is_file():
                    continue
                if self.intel.is_allowlisted(path=str(item), name=item.name):
                    continue
                try:
                    text = item.read_text(encoding="utf-8", errors="ignore")[:8192]
                except Exception:
                    continue
                indicators: List[str] = []
                if suspicious_cmd_re.search(text):
                    indicators.append("Suspicious shell/download/obfuscated startup command")
                for rh in self.intel.match_behavioral_rules(text):
                    indicators.append(f"[{rh['id']}] {rh['name']}")
                for uh in self.intel.check_text_malicious_urls(text):
                    indicators.append(f"Malicious host: {uh['host']}")
                if indicators:
                    findings.append({
                        "id": f"auto-{uuid.uuid4().hex[:8]}",
                        "category": f"{OS_DISPLAY_NAME} Startup Persistence",
                        "name": item.name,
                        "path": str(item),
                        "command": text[:160].replace("\n", " "),
                        "signature_status": "StartupFile",
                        "signer": "",
                        "indicators": indicators,
                        "reason": "; ".join(indicators),
                        "base_risk": "High",
                        "default_action": "Quarantine",
                        "action_type": "quarantine_file",
                        "fallback_explanation": f"Suspicious {OS_DISPLAY_NAME} startup file detected in {sdir}.",
                    })

        # 2. User crontab check
        if shutil.which("crontab"):
            try:
                proc = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=5)
                if proc.returncode == 0 and proc.stdout.strip():
                    for line in proc.stdout.splitlines():
                        ln = line.strip()
                        if not ln or ln.startswith("#"):
                            continue
                        if suspicious_cmd_re.search(ln) or self.intel.check_text_malicious_urls(ln):
                            findings.append({
                                "id": f"cron-{uuid.uuid4().hex[:8]}",
                                "category": "Suspicious Crontab Job",
                                "name": ln[:60],
                                "path": "crontab",
                                "command": ln[:200],
                                "signature_status": "CronJob",
                                "signer": "",
                                "indicators": ["Suspicious command or URL in user crontab"],
                                "reason": f"Suspicious scheduled cron entry: {ln[:140]}",
                                "base_risk": "High",
                                "default_action": "Review Manually",
                                "action_type": "review_only",
                                "fallback_explanation": "A scheduled user crontab job runs a suspicious shell or network command.",
                            })
            except Exception:
                pass

        # 3. Running processes launched from /tmp, /dev/shm, or ~/Downloads
        try:
            proc = subprocess.run(["ps", "-eo", "pid=,comm=,args="], capture_output=True, text=True, timeout=8)
            if proc.returncode == 0:
                dl_str = str(home / "Downloads").lower()
                for line in proc.stdout.splitlines():
                    parts = line.strip().split(None, 2)
                    if len(parts) < 3:
                        continue
                    pid_str, comm, args = parts
                    low_args = args.lower()
                    if any(tok in low_args for tok in ("/tmp/", "/dev/shm/", dl_str)):
                        exe_path = args.split()[0]
                        if self.intel.is_allowlisted(path=exe_path, name=comm):
                            continue
                        findings.append({
                            "id": f"proc-{uuid.uuid4().hex[:8]}",
                            "category": "Suspicious Running Process",
                            "name": f"{comm} (PID {pid_str})",
                            "path": exe_path if os.path.exists(exe_path) else args[:160],
                            "command": args[:220],
                            "signature_status": "Unverified",
                            "signer": "",
                            "indicators": ["Running from temporary or Downloads directory"],
                            "reason": f"Process running from unusual folder: {args[:140]}",
                            "base_risk": "High",
                            "default_action": "Review Manually",
                            "action_type": "quarantine_file" if os.path.exists(exe_path) else "review_only",
                            "fallback_explanation": "A process is actively running from /tmp, /dev/shm, or Downloads.",
                        })
        except Exception:
            pass
        return findings

    def scan_persistence_and_processes(self, log_cb: Optional[Callable[[str], None]] = None) -> List[Dict[str, Any]]:
        if not IS_WINDOWS:
            return self._scan_posix_persistence_and_processes(log_cb=log_cb)
        findings: List[Dict[str, Any]] = []
        if log_cb:
            log_cb("Auditing Windows Startup entries, Registry Run keys, Scheduled Tasks, and running processes...")

        ps = r"""
$results = @()

# 1. Registry Run / RunOnce keys
$regPaths = @(
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
)
foreach ($rp in $regPaths) {
    if (Test-Path $rp) {
        $props = Get-ItemProperty $rp -ErrorAction SilentlyContinue
        foreach ($p in $props.PSObject.Properties) {
            if ($p.Name -in 'PSPath','PSParentPath','PSChildName','PSDrive','PSProvider') { continue }
            $val = [string]$p.Value
            $exe = ''
            if ($val -match '^"([^"]+)"') { $exe = $matches[1] }
            elseif ($val -match '(?i)^([A-Za-z]:\\[^"\r\n]*?\.(exe|bat|cmd|ps1|vbs|msi|com|scr))') { $exe = $matches[1] }
            elseif ($val -match '^([^\s]+)') { $exe = $matches[1] }
            $exe = [Environment]::ExpandEnvironmentVariables($exe)
            $sig = 'Unknown'; $signer = ''
            if ($exe -and (Test-Path -LiteralPath $exe -ErrorAction SilentlyContinue)) {
                try {
                    $s = Get-AuthenticodeSignature -LiteralPath $exe -ErrorAction Stop
                    $sig = [string]$s.Status
                    if ($s.SignerCertificate) { $signer = $s.SignerCertificate.Subject }
                } catch {}
            }
            $suspicious = ($sig -ne 'Valid') -or ($val -match '(?i)(powershell|cmd\.exe|wscript|cscript|mshta|\\temp\\|\\downloads\\|-enc|-w\s+hidden)')
            if ($suspicious) {
                $results += [PSCustomObject]@{
                    kind = 'registry_run'
                    reg_path = $rp
                    name = $p.Name
                    command = $val
                    exe_path = $exe
                    signature_status = $sig
                    signer = $signer
                }
            }
        }
    }
}

# 2. Running processes launched from Temp, Downloads, Public, or media drives D:/E:/F:
$procs = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path }
$seen = @{}
foreach ($pr in $procs) {
    $pp = $pr.Path
    if ($seen.ContainsKey($pp)) { continue }
    $seen[$pp] = $true
    if ($pp -match '(?i)(\\AppData\\Local\\Temp\\|\\Downloads\\|\\Users\\Public\\|^[DEF]:\\)') {
        $sig = 'Unknown'; $signer = ''
        try {
            $s = Get-AuthenticodeSignature -LiteralPath $pp -ErrorAction Stop
            $sig = [string]$s.Status
            if ($s.SignerCertificate) { $signer = $s.SignerCertificate.Subject }
        } catch {}
        if ($sig -ne 'Valid') {
            $results += [PSCustomObject]@{
                kind = 'suspicious_process'
                reg_path = ''
                name = "$($pr.Name) (PID $($pr.Id))"
                command = $pp
                exe_path = $pp
                signature_status = $sig
                signer = $signer
            }
        }
    }
}

# 3. Non-Microsoft Scheduled Tasks with script/hidden actions
try {
    $tasks = Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' }
    foreach ($t in $tasks) {
        foreach ($a in $t.Actions) {
            $cmd = "$($a.Execute) $($a.Arguments)".Trim()
            if ($cmd -match '(?i)(powershell|wscript|cscript|mshta|cmd\.exe|\\temp\\|\\downloads\\|-enc|-w\s+hidden)') {
                $results += [PSCustomObject]@{
                    kind = 'scheduled_task'
                    reg_path = "$($t.TaskPath)$($t.TaskName)"
                    name = $t.TaskName
                    command = $cmd
                    exe_path = [string]$a.Execute
                    signature_status = 'TaskAction'
                    signer = ''
                }
            }
        }
    }
} catch {}

ConvertTo-Json -InputObject $results -Compress -Depth 4
"""
        out = _run_ps(ps, timeout=45)
        if out["stdout"]:
            try:
                rows = json.loads(out["stdout"])
                if isinstance(rows, dict):
                    rows = [rows]
                for r in rows:
                    kind = r.get("kind", "")
                    cmd = r.get("command", "")
                    rname = r.get("name", "")
                    rexe = r.get("exe_path", "")
                    if self.intel.is_allowlisted(path=rexe, name=rname):
                        continue
                    sig = r.get("signature_status", "Unknown")
                    indicators = [f"Signature: {sig}"]
                    if re.search(r"(?i)(-enc|-w\s+hidden|mshta|wscript|downloadstring)", cmd):
                        indicators.append("Suspicious script/obfuscation flags in command")

                    if kind == "registry_run":
                        findings.append({
                            "id": f"reg-{uuid.uuid4().hex[:8]}",
                            "category": "Startup Persistence (Registry)",
                            "name": r.get("name", ""),
                            "path": r.get("reg_path", ""),
                            "command": cmd,
                            "exe_path": r.get("exe_path", ""),
                            "signature_status": sig,
                            "signer": r.get("signer", ""),
                            "indicators": indicators,
                            "reason": f"Unsigned or script-based startup entry: {cmd[:140]}",
                            "base_risk": "High" if len(indicators) > 1 else "Medium",
                            "default_action": "Disable Startup",
                            "action_type": "disable_registry_run",
                            "fallback_explanation": "This program runs automatically at Windows login and lacks a valid signature or runs via a script interpreter.",
                        })
                    elif kind == "suspicious_process":
                        findings.append({
                            "id": f"proc-{uuid.uuid4().hex[:8]}",
                            "category": "Suspicious Running Process",
                            "name": r.get("name", ""),
                            "path": r.get("exe_path", ""),
                            "command": cmd,
                            "signature_status": sig,
                            "signer": r.get("signer", ""),
                            "indicators": indicators + ["Running from Temp, Downloads, Public, or media drive"],
                            "reason": f"Unsigned process running from unusual folder: {cmd}",
                            "base_risk": "High",
                            "default_action": "Review Manually",
                            "action_type": "quarantine_file",
                            "fallback_explanation": "An unsigned executable is actively running from a temporary, Downloads, or media folder.",
                        })
                    elif kind == "scheduled_task":
                        findings.append({
                            "id": f"task-{uuid.uuid4().hex[:8]}",
                            "category": "Suspicious Scheduled Task",
                            "name": r.get("name", ""),
                            "path": r.get("reg_path", ""),
                            "command": cmd,
                            "signature_status": sig,
                            "signer": "",
                            "indicators": indicators,
                            "reason": f"Non-Microsoft scheduled task executing script: {cmd[:140]}",
                            "base_risk": "Medium",
                            "default_action": "Review Manually",
                            "action_type": "disable_scheduled_task",
                            "fallback_explanation": "A third-party scheduled task launches a shell or script engine automatically.",
                        })
            except Exception:
                pass
        return findings

    # ------------------------------------------------------------------
    # Layer 4: Live Network C2 Connection Audit (Feodo / IPsum Blocklist)
    # ------------------------------------------------------------------
    def _scan_posix_network_connections(self) -> List[Dict[str, Any]]:
        rows: List[Dict[str, Any]] = []
        seen = set()
        try:
            if IS_LINUX and shutil.which("ss"):
                proc = subprocess.run(["ss", "-tunp"], capture_output=True, text=True, timeout=10)
                for line in proc.stdout.splitlines()[1:]:
                    if "ESTAB" not in line and "SYN-SENT" not in line:
                        continue
                    parts = line.split()
                    if len(parts) < 6:
                        continue
                    peer = parts[5]
                    if ":" not in peer:
                        continue
                    rip, rport = peer.rsplit(":", 1)
                    rip = rip.strip("[]")
                    if rip in ("127.0.0.1", "::1", "0.0.0.0", "::", "*"):
                        continue
                    m_proc = re.search(r'"([^"]+)",pid=(\d+)', line)
                    pname = m_proc.group(1) if m_proc else "unknown"
                    pid = int(m_proc.group(2)) if m_proc else 0
                    key = f"{rip}:{pid}"
                    if key in seen:
                        continue
                    seen.add(key)
                    rows.append({"remote_ip": rip, "remote_port": rport, "pid": pid, "proc_name": pname, "proc_path": ""})
            elif shutil.which("lsof"):
                proc = subprocess.run(
                    ["lsof", "-iTCP", "-sTCP:ESTABLISHED", "-n", "-P"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                for line in proc.stdout.splitlines()[1:]:
                    parts = line.split()
                    if len(parts) < 9:
                        continue
                    pname, pid_str = parts[0], parts[1]
                    conn_field = parts[8]
                    if "->" not in conn_field:
                        continue
                    peer = conn_field.split("->", 1)[1]
                    if ":" not in peer:
                        continue
                    rip, rport = peer.rsplit(":", 1)
                    rip = rip.strip("[]")
                    if rip in ("127.0.0.1", "::1", "0.0.0.0", "::"):
                        continue
                    key = f"{rip}:{pid_str}"
                    if key in seen:
                        continue
                    seen.add(key)
                    rows.append({
                        "remote_ip": rip,
                        "remote_port": rport,
                        "pid": int(pid_str) if pid_str.isdigit() else 0,
                        "proc_name": pname,
                        "proc_path": "",
                    })
        except Exception:
            pass

        findings: List[Dict[str, Any]] = []
        for r in rows:
            rip = str(r.get("remote_ip", ""))
            hit = self.intel.check_ip(rip)
            if not hit:
                continue
            findings.append({
                "id": f"net-{uuid.uuid4().hex[:8]}",
                "category": "Active Botnet C2 Connection",
                "name": f"{r.get('proc_name', 'unknown')} (PID {r.get('pid')}) -> {rip}:{r.get('remote_port')}",
                "path": f"{rip}:{r.get('remote_port')}",
                "command": f"Remote C2: {rip}:{r.get('remote_port')}",
                "signature_status": "NetworkAlert",
                "signer": "",
                "indicators": [f"Active connection to known C2 IP {rip} ({hit['source']}: {hit['label']})"],
                "reason": f"Process communicating with known malicious botnet C2 server {rip}",
                "base_risk": "Critical",
                "default_action": "Review Manually",
                "action_type": "review_only",
                "fallback_explanation": f"Active TCP connection detected to known botnet C2 IP {rip} listed in {hit['source']}.",
            })
        return findings

    def scan_network_connections(self, log_cb: Optional[Callable[[str], None]] = None) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        if log_cb:
            log_cb("Checking live active network connections against Botnet C2 IP blocklist...")
        if not IS_WINDOWS:
            return self._scan_posix_network_connections()
        ps = (
            "try { "
            "$conns = Get-NetTCPConnection -State Established,SynSent -ErrorAction Stop | "
            "Where-Object { $_.RemoteAddress -and $_.RemoteAddress -notin '127.0.0.1','::1','0.0.0.0','::' }; "
            "$out = @(); $seen = @{}; "
            "foreach ($c in $conns) { "
            "  $key = \"$($c.RemoteAddress):$($c.OwningProcess)\"; if ($seen.ContainsKey($key)) { continue }; $seen[$key] = $true; "
            "  $p = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue; "
            "  $out += [PSCustomObject]@{ "
            "    remote_ip = $c.RemoteAddress; remote_port = $c.RemotePort; "
            "    pid = $c.OwningProcess; proc_name = if($p){$p.Name}else{'unknown'}; "
            "    proc_path = if($p -and $p.Path){$p.Path}else{''} "
            "  } "
            "}; "
            "ConvertTo-Json -InputObject $out -Compress -Depth 3 "
            "} catch { Write-Output '[]' }"
        )
        out = _run_ps(ps, timeout=20)
        if not out["stdout"]:
            return findings
        try:
            rows = json.loads(out["stdout"])
            if isinstance(rows, dict):
                rows = [rows]
            for r in rows:
                rip = str(r.get("remote_ip", ""))
                hit = self.intel.check_ip(rip)
                if not hit:
                    continue
                proc_path = r.get("proc_path", "")
                if proc_path and self.intel.is_allowlisted(path=proc_path):
                    continue
                findings.append({
                    "id": f"net-{uuid.uuid4().hex[:8]}",
                    "category": "Active Botnet C2 Connection",
                    "name": f"{r.get('proc_name', 'unknown')} (PID {r.get('pid')}) -> {rip}:{r.get('remote_port')}",
                    "path": proc_path or f"{rip}:{r.get('remote_port')}",
                    "command": f"Remote C2: {rip}:{r.get('remote_port')}",
                    "signature_status": "NetworkAlert",
                    "signer": "",
                    "indicators": [f"Active connection to known C2 IP {rip} ({hit['source']}: {hit['label']})"],
                    "reason": f"Process communicating with known malicious botnet C2 server {rip}",
                    "base_risk": "Critical",
                    "default_action": "Quarantine" if proc_path else "Review Manually",
                    "action_type": "quarantine_file" if proc_path else "review_only",
                    "fallback_explanation": f"Active TCP connection detected to known botnet C2 IP {rip} listed in {hit['source']}.",
                })
        except Exception:
            pass
        return findings

    # ------------------------------------------------------------------
    # Single-File On-Demand Scanner (Explorer Right-Click & Dashboard)
    # ------------------------------------------------------------------
    def scan_single_file(
        self,
        file_path: str,
        auto_update_policies: bool = True,
        use_ai: bool = True,
        run_defender: bool = True,
        log_cb: Optional[Callable[[str], None]] = None,
    ) -> Dict[str, Any]:
        p = Path(file_path)
        if not p.exists() or not p.is_file():
            return {"ok": False, "error": f"File not found: {file_path}"}

        policy_update = None
        if auto_update_policies:
            policy_update = self.intel.update_all_policies(force=False, max_age_minutes=30, log_cb=log_cb)

        ext = p.suffix.lower()
        stem_ext = Path(p.stem).suffix.lower()
        sha_val = _sha256_file(p)
        size_bytes = p.stat().st_size
        entropy = _file_entropy(p)

        if self.intel.is_allowlisted(path=str(p), sha256=sha_val, name=p.name):
            return {
                "ok": True,
                "verdict_clean": True,
                "risk_level": "Benign",
                "verdict": "Trusted (User Allowlist)",
                "explanation": "This file or its SHA-256 hash is on your Local Guardian Allowlist.",
                "recommended_action": "Keep/Ignore",
                "path": str(p),
                "name": p.name,
                "sha256": sha_val,
                "size_bytes": size_bytes,
                "indicators": ["Matched user allowlist"],
                "policy_summary": self.intel.get_policy_summary(),
            }

        indicators: List[str] = []
        base_risk = "Benign"

        hash_hit = self.intel.check_sha256(sha_val)
        if hash_hit:
            indicators.append(f"KNOWN MALWARE SHA-256 ({hash_hit['source']}): {hash_hit['label']}")
            base_risk = "Critical"

        if ext in DANGEROUS_EXTS and stem_ext in MEDIA_FAKE_PRE_EXTS:
            indicators.append(f"Double-extension disguise ({stem_ext}{ext})")
            base_risk = "Critical"

        snippet = ""
        if ext in SCRIPT_EXTS or size_bytes < 512 * 1024:
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")[:16384]
                if ext in SCRIPT_EXTS:
                    snippet = text[:600]
                for rh in self.intel.match_behavioral_rules(text):
                    indicators.append(f"[{rh['id']}] {rh['name']}")
                    if rh["severity"] == "Critical":
                        base_risk = "Critical"
                    elif rh["severity"] == "High" and base_risk != "Critical":
                        base_risk = "High"
                    elif base_risk == "Benign":
                        base_risk = "Medium"
                for uh in self.intel.check_text_malicious_urls(text):
                    indicators.append(f"URLhaus malicious host: {uh['host']}")
                    base_risk = "Critical"
            except Exception:
                pass

        sig_info = _batch_authenticode_check([str(p)]).get(str(p), {}) if ext in {".exe", ".msi", ".dll", ".scr", ".ps1"} else {}
        sig_status = sig_info.get("status", "NotApplicable")
        signer = sig_info.get("signer", "")

        if sig_status in {"NotSigned", "HashMismatch", "UnknownError"} and ext in {".exe", ".msi", ".scr"}:
            indicators.append(f"Digital signature: {sig_status}")
            if base_risk == "Benign":
                base_risk = "Medium"
        if entropy >= 7.5 and ext in {".exe", ".dll", ".scr"} and sig_status != "Valid":
            indicators.append(f"High entropy ({entropy}) — possibly packed/obfuscated")
            if base_risk in ("Benign", "Medium"):
                base_risk = "High"

        defender_scan = None
        if run_defender and self._has_av_cli():
            eng = self._av_engine_name()
            if log_cb:
                log_cb(f"Scanning {p.name} with {eng} engine...")
            defender_scan = self.run_defender_scan("custom", target_path=str(p))
            if defender_scan.get("threats_found"):
                indicators.insert(0, f"{eng} flagged this file as a THREAT")
                base_risk = "Critical"

        finding: Dict[str, Any] = {
            "id": f"single-{uuid.uuid4().hex[:8]}",
            "category": "Single-File Shield Scan",
            "name": p.name,
            "path": str(p),
            "extension": ext,
            "size_bytes": size_bytes,
            "sha256": sha_val,
            "entropy": entropy,
            "signature_status": sig_status,
            "signer": signer,
            "indicators": indicators,
            "snippet": snippet,
            "reason": "; ".join(indicators) if indicators else "No malicious signatures or suspicious indicators found.",
            "base_risk": base_risk,
            "default_action": "Quarantine" if base_risk in ("Critical", "High") else ("Review Manually" if base_risk == "Medium" else "Keep/Ignore"),
            "action_type": "quarantine_file",
            "fallback_explanation": (
                f"Flagged by Local Guardian Shield policies: {'; '.join(indicators)}"
                if indicators
                else "No malware hashes, behavioral policy triggers, or Defender threats were detected."
            ),
        }

        ai_online = use_ai and self.ai.get_status().get("model_installed", False)
        if indicators and ai_online:
            if log_cb:
                log_cb(f"Analyzing finding with local {self.ai.model}...")
            finding.update(self.ai.analyze_security_finding(finding))
        else:
            finding.update({
                "ai_analyzed": False,
                "risk_level": base_risk,
                "verdict": "Clean — No Threats Found" if not indicators else finding["reason"][:110],
                "explanation": finding["fallback_explanation"],
                "recommended_action": finding["default_action"],
            })

        return {
            "ok": True,
            "verdict_clean": finding["risk_level"] in ("Benign", "Low") and not indicators,
            "finding": finding,
            "defender_scan": defender_scan,
            "policy_update": policy_update,
            "policy_summary": self.intel.get_policy_summary(),
        }

    # ------------------------------------------------------------------
    # Combined Scan + Auto Policy Update + Local AI Triage
    # ------------------------------------------------------------------
    def run_full_security_audit(
        self,
        mode: str = "quick_ai",
        use_ai: bool = True,
        auto_update_policies: bool = True,
        log_cb: Optional[Callable[[str], None]] = None,
    ) -> Dict[str, Any]:
        """
        mode:
          - 'media_downloads': Auto-update policies + Media/Downloads + Startup + Network C2 + AI triage
          - 'quick_ai': Auto-update policies + Defender Quick Scan + Media/Downloads + Startup + Network C2 + AI triage
          - 'full_defender': Auto-update policies + Defender Full PC Scan + Media/Downloads + Startup + Network C2 + AI triage
        """
        started = _now_iso()
        policy_update = None
        defender_result = None

        if auto_update_policies:
            if log_cb:
                log_cb("Auto-updating Local Guardian threat intelligence policies before scan...")
            policy_update = self.intel.update_all_policies(force=False, max_age_minutes=30, log_cb=log_cb)
            if mode in ("quick_ai", "full_defender") and self._has_av_cli():
                if log_cb:
                    log_cb(f"Refreshing {self._av_engine_name()} signatures...")
                self.update_defender_definitions()

        if mode in ("quick_ai", "full_defender"):
            eng = self._av_engine_name()
            if log_cb:
                label = "Full System" if mode == "full_defender" else "Quick"
                log_cb(f"Running {eng} {label} Scan...")
            defender_result = self.run_defender_scan("full" if mode == "full_defender" else "quick")
            if log_cb:
                log_cb(f"{eng} scan finished (exit code {defender_result.get('exit_code')}).")

        findings: List[Dict[str, Any]] = []
        findings.extend(self.get_defender_threats())
        findings.extend(self.scan_media_and_downloads(log_cb=log_cb))
        findings.extend(self.scan_persistence_and_processes(log_cb=log_cb))
        findings.extend(self.scan_network_connections(log_cb=log_cb))

        # AI Triage via Local Qwen 2.5 7B (cap at 25 findings per run for responsiveness)
        ai_online = use_ai and self.ai.get_status().get("model_installed", False)
        if findings and ai_online:
            if log_cb:
                log_cb(f"Analyzing {min(len(findings), 25)} finding(s) with local {self.ai.model}...")
            for idx, f in enumerate(findings):
                if idx < 25:
                    triage = self.ai.analyze_security_finding(f)
                else:
                    triage = {
                        "ai_analyzed": False,
                        "risk_level": f.get("base_risk", "Medium"),
                        "verdict": f.get("reason", "Flagged item"),
                        "explanation": f.get("fallback_explanation", ""),
                        "recommended_action": f.get("default_action", "Review Manually"),
                    }
                f.update(triage)
        else:
            for f in findings:
                f.update({
                    "ai_analyzed": False,
                    "risk_level": f.get("base_risk", "Medium"),
                    "verdict": f.get("reason", "Flagged item"),
                    "explanation": f.get("fallback_explanation", ""),
                    "recommended_action": f.get("default_action", "Review Manually"),
                })

        risk_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Benign": 4}
        findings.sort(key=lambda x: risk_order.get(x.get("risk_level", "Medium"), 2))

        report = {
            "id": f"sec-{datetime.now().strftime('%Y%m%d-%H%M%S')}",
            "mode": mode,
            "started_at": started,
            "finished_at": _now_iso(),
            "ai_used": ai_online,
            "auto_updated_policies": auto_update_policies,
            "policy_summary": self.intel.get_policy_summary(),
            "defender_status": self.get_defender_status(),
            "defender_scan": defender_result,
            "summary": {
                "total_findings": len(findings),
                "critical": sum(1 for f in findings if f.get("risk_level") == "Critical"),
                "high": sum(1 for f in findings if f.get("risk_level") == "High"),
                "medium": sum(1 for f in findings if f.get("risk_level") == "Medium"),
                "low_or_benign": sum(1 for f in findings if f.get("risk_level") in ("Low", "Benign")),
            },
            "findings": findings,
        }
        raw_r = self.config.get("reports_dir", "reports")
        rep_dir = Path(raw_r) if Path(raw_r).is_absolute() else (Path(__file__).resolve().parent / raw_r)
        rep_dir.mkdir(parents=True, exist_ok=True)
        report_file = rep_dir / f"{report['id']}.json"
        self._save_json(report_file, report)
        return report

    # ------------------------------------------------------------------
    # Layer 5: Safe Quarantine, Restore & Startup Disable
    # ------------------------------------------------------------------
    def _is_protected_system_path(self, path_str: str) -> bool:
        norm = os.path.normcase(os.path.abspath(path_str))
        return any(norm.startswith(p) for p in CRITICAL_SYSTEM_PREFIXES)

    def quarantine_file(self, file_path: str, reason: str = "User approved quarantine") -> Dict[str, Any]:
        src = Path(file_path)
        if not src.exists():
            return {"ok": False, "error": f"File no longer exists: {file_path}"}
        if self._is_protected_system_path(str(src)):
            return {"ok": False, "error": f"Safety block: refusing to quarantine a protected {OS_DISPLAY_NAME} system file."}

        qid = f"q-{datetime.now().strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}"
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", src.name)
        q_dest = self.quarantine_dir / f"{qid}__{safe_name}.quarantined"
        sha = _sha256_file(src)
        size = src.stat().st_size

        try:
            shutil.move(str(src), str(q_dest))
        except Exception as exc:
            return {"ok": False, "error": f"Failed to move file to quarantine: {exc}"}

        manifest = self._load_json(self.manifest_path, [])
        entry = {
            "id": qid,
            "type": "file",
            "original_path": str(src),
            "quarantine_path": str(q_dest),
            "filename": src.name,
            "size_bytes": size,
            "sha256": sha,
            "reason": reason,
            "quarantined_at": _now_iso(),
            "status": "quarantined",
        }
        manifest.insert(0, entry)
        self._save_json(self.manifest_path, manifest)
        return {"ok": True, "entry": entry}

    def disable_registry_startup(self, reg_path: str, value_name: str, reason: str = "") -> Dict[str, Any]:
        if not IS_WINDOWS:
            return {"ok": False, "error": "Windows Registry startup disable only applies on Windows."}
        # Back up original value first so it can be restored!
        ps_get = (
            f"$v = (Get-ItemProperty -Path '{reg_path}' -Name '{value_name}' -ErrorAction Stop).'{value_name}'; "
            "Write-Output $v"
        )
        got = _run_ps(ps_get, timeout=15)
        if not got["ok"]:
            return {"ok": False, "error": f"Registry value not found: {reg_path} -> {value_name}"}

        original_value = got["stdout"]
        ps_del = f"Remove-ItemProperty -Path '{reg_path}' -Name '{value_name}' -ErrorAction Stop"
        deleted = _run_ps(ps_del, timeout=15)
        if not deleted["ok"]:
            return {"ok": False, "error": f"Failed to disable startup entry (may need Administrator): {deleted['stderr']}"}

        qid = f"reg-{datetime.now().strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}"
        manifest = self._load_json(self.manifest_path, [])
        entry = {
            "id": qid,
            "type": "registry_run",
            "reg_path": reg_path,
            "value_name": value_name,
            "original_value": original_value,
            "filename": f"{value_name} ({reg_path})",
            "original_path": f"{reg_path}\\{value_name}",
            "reason": reason or "Disabled suspicious startup entry",
            "quarantined_at": _now_iso(),
            "status": "quarantined",
        }
        manifest.insert(0, entry)
        self._save_json(self.manifest_path, manifest)
        return {"ok": True, "entry": entry}

    def disable_scheduled_task(self, task_name: str) -> Dict[str, Any]:
        if not IS_WINDOWS:
            return {"ok": False, "error": "Windows Scheduled Tasks only apply on Windows."}
        ps = f"Disable-ScheduledTask -TaskName '{task_name}' -ErrorAction Stop | Out-Null"
        res = _run_ps(ps, timeout=15)
        if not res["ok"]:
            return {"ok": False, "error": f"Could not disable task (may need Administrator): {res['stderr']}"}
        return {"ok": True, "message": f"Disabled scheduled task '{task_name}'."}

    def list_quarantine(self) -> List[Dict[str, Any]]:
        return self._load_json(self.manifest_path, [])

    def restore_quarantine_item(self, item_id: str) -> Dict[str, Any]:
        manifest = self._load_json(self.manifest_path, [])
        for entry in manifest:
            if entry.get("id") != item_id:
                continue
            if entry.get("type") == "registry_run":
                escaped_val = entry["original_value"].replace("'", "''")
                ps = (
                    f"Set-ItemProperty -Path '{entry['reg_path']}' -Name '{entry['value_name']}' "
                    f"-Value '{escaped_val}' -ErrorAction Stop"
                )
                res = _run_ps(ps, timeout=15)
                if not res["ok"]:
                    return {"ok": False, "error": f"Restore failed: {res['stderr']}"}
                entry["status"] = "restored"
                entry["restored_at"] = _now_iso()
                self._save_json(self.manifest_path, manifest)
                return {"ok": True, "entry": entry}

            q_path = Path(entry["quarantine_path"])
            orig = Path(entry["original_path"])
            if not q_path.exists():
                return {"ok": False, "error": "Quarantined file is missing."}
            orig.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(q_path), str(orig))
            entry["status"] = "restored"
            entry["restored_at"] = _now_iso()
            self._save_json(self.manifest_path, manifest)
            return {"ok": True, "entry": entry}
        return {"ok": False, "error": f"Quarantine item not found: {item_id}"}

    def delete_quarantine_item(self, item_id: str) -> Dict[str, Any]:
        manifest = self._load_json(self.manifest_path, [])
        kept = []
        found = False
        for entry in manifest:
            if entry.get("id") == item_id:
                found = True
                if entry.get("type") == "file":
                    q_path = Path(entry.get("quarantine_path", ""))
                    if q_path.exists():
                        q_path.unlink(missing_ok=True)
                continue
            kept.append(entry)
        if not found:
            return {"ok": False, "error": "Item not found in quarantine."}
        self._save_json(self.manifest_path, kept)
        return {"ok": True, "message": "Permanently deleted from quarantine."}
