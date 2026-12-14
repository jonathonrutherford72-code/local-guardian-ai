"""
Local Guardian AI — Extensible Media & Companion Services Manager.

Supports Ampchor, Jellyfin, Plex, Emby, or ANY user-added custom local service:
  - Auto-detects installed executable, running PIDs, listening TCP ports, and HTTP reachability
  - Persists custom services and the user's active selected service in config.json
  - Launches apps cleanly, opens Web UIs, and allowlists service folders in Guardian Shield
  - Generates AI channel/playlist ideas (e.g. AmpTV channels or Jellyfin collections) locally
"""

import json
import os
import re
import shutil
import subprocess
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

from platform_utils import (
    IS_LINUX,
    IS_MACOS,
    IS_WINDOWS,
    expand_path,
    is_same_or_subpath,
    launch_executable,
    popen_no_window_kwargs,
)


def _get_default_services() -> List[Dict[str, Any]]:
    if IS_WINDOWS:
        amp_exe = "%LOCALAPPDATA%\\Programs\\Ampchor\\Ampchor.exe"
        jf_exe = "C:\\Program Files\\Jellyfin\\Server\\jellyfin-windows-tray\\Jellyfin.Windows.Tray.exe"
    elif IS_MACOS:
        amp_exe = "/Applications/Ampchor.app"
        jf_exe = "/Applications/Jellyfin.app"
    else:
        amp_exe = "/usr/bin/ampchor"
        jf_exe = "/usr/bin/jellyfin"
    return [
        {
            "id": "ampchor",
            "name": "Ampchor",
            "category": "streaming",
            "exe_path": amp_exe,
            "process_match": "ampchor",
            "web_url": "http://127.0.0.1:3000",
            "builtin": True,
        },
        {
            "id": "jellyfin",
            "name": "Jellyfin",
            "category": "streaming",
            "exe_path": jf_exe,
            "process_match": "jellyfin",
            "web_url": "http://127.0.0.1:8096",
            "builtin": True,
        },
    ]


DEFAULT_SERVICES: List[Dict[str, Any]] = _get_default_services()


def _run_ps(script: str, timeout: int = 12) -> str:
    if not IS_WINDOWS:
        return ""
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", script],
            capture_output=True,
            text=True,
            timeout=timeout,
            **popen_no_window_kwargs(),
        )
        return proc.stdout.strip()
    except Exception:
        return ""


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return slug or "custom-service"


class ServicesManager:
    def __init__(self, config: Dict[str, Any], config_path: Path, ai_engine: Any, threat_intel: Any):
        self.config = config
        self.config_path = config_path
        self.ai = ai_engine
        self.intel = threat_intel
        self._ensure_services_config()

    def _ensure_services_config(self) -> None:
        if "services" not in self.config or not isinstance(self.config["services"], list) or not self.config["services"]:
            self.config["services"] = [dict(s) for s in DEFAULT_SERVICES]
        if not self.config.get("active_service"):
            self.config["active_service"] = self.config["services"][0]["id"]

    def _save_config(self) -> None:
        self.config_path.write_text(json.dumps(self.config, indent=2), encoding="utf-8")

    def _resolve_exe(self, svc: Dict[str, Any]) -> Optional[Path]:
        raw = svc.get("exe_path", "").strip()
        if not raw:
            return None
        expanded = expand_path(raw)
        p = Path(expanded)
        if p.exists() and (p.is_file() or (IS_MACOS and p.is_dir() and p.suffix.lower() == ".app")):
            return p
        which = shutil.which(expanded)
        if which:
            return Path(which)
        return None

    def _probe_http(self, url: str) -> bool:
        if not url:
            return False
        try:
            req = urllib.request.Request(url, method="GET")
            with urllib.request.urlopen(req, timeout=1.2) as resp:
                return 200 <= resp.status < 500
        except Exception:
            return False

    def _snapshot_posix_processes_and_ports(self) -> Dict[str, Any]:
        port_map: Dict[int, List[int]] = {}
        try:
            if IS_LINUX and shutil.which("ss"):
                proc = subprocess.run(["ss", "-tulnp"], capture_output=True, text=True, timeout=6)
                for line in proc.stdout.splitlines()[1:]:
                    if "LISTEN" not in line:
                        continue
                    parts = line.split()
                    if len(parts) < 5:
                        continue
                    local = parts[4]
                    if ":" not in local:
                        continue
                    port_str = local.rsplit(":", 1)[1]
                    if not port_str.isdigit():
                        continue
                    port = int(port_str)
                    for m in re.finditer(r"pid=(\d+)", line):
                        pid = int(m.group(1))
                        port_map.setdefault(pid, [])
                        if port not in port_map[pid]:
                            port_map[pid].append(port)
            elif shutil.which("lsof"):
                proc = subprocess.run(
                    ["lsof", "-iTCP", "-sTCP:LISTEN", "-n", "-P"],
                    capture_output=True,
                    text=True,
                    timeout=6,
                )
                for line in proc.stdout.splitlines()[1:]:
                    parts = line.split()
                    if len(parts) < 9 or not parts[1].isdigit():
                        continue
                    pid = int(parts[1])
                    addr = parts[8]
                    if ":" in addr:
                        pstr = addr.rsplit(":", 1)[1]
                        if pstr.isdigit():
                            port = int(pstr)
                            port_map.setdefault(pid, [])
                            if port not in port_map[pid]:
                                port_map[pid].append(port)
        except Exception:
            pass

        rows: List[Dict[str, Any]] = []
        try:
            proc = subprocess.run(["ps", "-eo", "pid=,comm=,args="], capture_output=True, text=True, timeout=6)
            for line in proc.stdout.splitlines():
                parts = line.strip().split(None, 2)
                if len(parts) < 2 or not parts[0].isdigit():
                    continue
                pid = int(parts[0])
                comm = Path(parts[1]).name
                args = parts[2] if len(parts) > 2 else parts[1]
                rows.append({
                    "id": pid,
                    "name": comm,
                    "path": args.split()[0] if args else comm,
                    "ports": port_map.get(pid, []),
                })
        except Exception:
            pass
        return {"procs": rows}

    def _snapshot_processes_and_ports(self) -> Dict[str, Any]:
        """Single fast query for all running processes + listening ports (Windows/macOS/Linux)."""
        if not IS_WINDOWS:
            return self._snapshot_posix_processes_and_ports()
        ps = r"""
$procs = Get-Process -ErrorAction SilentlyContinue | Select-Object Id, Name, Path
$conns = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Select-Object OwningProcess, LocalPort
$portMap = @{}
foreach ($c in $conns) {
    $k = [string]$c.OwningProcess
    if (-not $portMap.ContainsKey($k)) { $portMap[$k] = @() }
    if ($portMap[$k] -notcontains $c.LocalPort) { $portMap[$k] += $c.LocalPort }
}
$out = @()
foreach ($p in $procs) {
    $k = [string]$p.Id
    $out += [PSCustomObject]@{
        id = $p.Id
        name = $p.Name
        path = if($p.Path){$p.Path}else{''}
        ports = if($portMap.ContainsKey($k)){$portMap[$k]}else{@()}
    }
}
ConvertTo-Json -InputObject $out -Compress -Depth 3
"""
        raw = _run_ps(ps, timeout=12)
        if not raw:
            return {"procs": []}
        try:
            rows = json.loads(raw)
            if isinstance(rows, dict):
                rows = [rows]
            return {"procs": rows}
        except Exception:
            return {"procs": []}

    def _evaluate_service(self, svc: Dict[str, Any], proc_rows: List[Dict[str, Any]]) -> Dict[str, Any]:
        exe = self._resolve_exe(svc)
        pm = (svc.get("process_match") or (exe.stem if exe else svc.get("name", ""))).lower().strip()
        exe_dir_low = str(exe.parent).lower() if exe else ""

        matched_pids: List[int] = []
        matched_ports: List[int] = []
        for pr in proc_rows:
            pname = str(pr.get("name", "")).lower()
            ppath = str(pr.get("path", "")).lower()
            is_match = False
            if pm and (pname == pm or pm in pname):
                is_match = True
            elif exe_dir_low and ppath and is_same_or_subpath(ppath, str(exe.parent)):
                is_match = True
            if is_match:
                matched_pids.append(int(pr["id"]))
                raw_ports = pr.get("ports")
                if isinstance(raw_ports, int):
                    raw_ports = [raw_ports]
                elif not isinstance(raw_ports, list):
                    raw_ports = []
                for port in raw_ports:
                    if int(port) not in matched_ports:
                        matched_ports.append(int(port))

        matched_ports.sort()
        running = len(matched_pids) > 0
        configured_url = (svc.get("web_url") or "").rstrip("/")

        # Pick best live Web UI URL (prefer reachable detected local port or configured URL)
        web_url = configured_url
        web_reachable = False
        probe_candidates: List[str] = []
        if running:
            for port in matched_ports:
                probe_candidates.append(f"http://127.0.0.1:{port}")
        if configured_url and configured_url not in probe_candidates:
            probe_candidates.append(configured_url)

        for cand in probe_candidates:
            if self._probe_http(cand):
                web_url = cand
                web_reachable = True
                break

        # If not detected by process name (e.g. Windows Service like Jellyfin Server), HTTP reachability still means running!
        if not running and web_reachable:
            running = True

        allowlisted = bool(
            (exe and self.intel.is_allowlisted(path=str(exe), name=svc.get("name", "")))
            or self.intel.is_allowlisted(name=svc.get("name", ""))
        )

        return {
            "id": svc["id"],
            "name": svc["name"],
            "category": svc.get("category", "streaming"),
            "builtin": bool(svc.get("builtin", False)),
            "installed": (exe is not None) or web_reachable,
            "exe_path": str(exe) if exe else svc.get("exe_path", ""),
            "install_dir": str(exe.parent) if exe else "",
            "process_match": svc.get("process_match", ""),
            "running": running,
            "pids": matched_pids,
            "ports": matched_ports,
            "web_url": web_url,
            "configured_web_url": configured_url,
            "web_reachable": web_reachable,
            "allowlisted": allowlisted,
        }

    def get_library_readiness(self) -> List[Dict[str, Any]]:
        rows: List[Dict[str, Any]] = []
        for key, lib in self.config.get("media_libraries", {}).items():
            p = Path(expand_path(lib.get("path", "")))
            exists = p.exists() and p.is_dir()
            item_count = 0
            if exists:
                try:
                    item_count = sum(1 for x in p.iterdir() if not x.name.startswith(("00_lg_canary_", ".00_lg_canary_")))
                except Exception:
                    item_count = 0
            rows.append({
                "key": key,
                "media_type": {
                    "movies": "Movies",
                    "tv": "TV Shows",
                    "anime": "TV Shows / Anime",
                    "music": "Music",
                    "games": "Retro Games",
                }.get(key, key.title()),
                "label": lib.get("label", key.title()),
                "path": str(p),
                "exists": exists,
                "top_level_items": item_count,
            })

        if "music" not in self.config.get("media_libraries", {}):
            music_dir = Path.home() / "Music"
            if music_dir.exists():
                cnt = sum(1 for x in music_dir.iterdir() if not x.name.startswith(("00_lg_canary_", ".00_lg_canary_")) and x.name.lower() != "desktop.ini")
                rows.append({
                    "key": "music",
                    "media_type": "Music",
                    "label": f"Music ({music_dir})",
                    "path": str(music_dir),
                    "exists": True,
                    "top_level_items": cnt,
                })
        return rows

    def get_all_status(self) -> Dict[str, Any]:
        snap = self._snapshot_processes_and_ports()
        evaluated = [self._evaluate_service(s, snap["procs"]) for s in self.config["services"]]
        active_id = self.config.get("active_service")
        active = next((s for s in evaluated if s["id"] == active_id), evaluated[0] if evaluated else None)
        return {
            "active_id": active["id"] if active else "",
            "active": active,
            "services": evaluated,
            "libraries": self.get_library_readiness(),
        }

    def select_active(self, service_id: str) -> Dict[str, Any]:
        if not any(s["id"] == service_id for s in self.config["services"]):
            return {"ok": False, "error": f"Unknown service: {service_id}"}
        self.config["active_service"] = service_id
        self._save_config()
        return {"ok": True, "active_id": service_id, "state": self.get_all_status()}

    def add_service(
        self,
        name: str,
        web_url: str = "",
        exe_path: str = "",
        process_match: str = "",
        category: str = "streaming",
    ) -> Dict[str, Any]:
        clean_name = name.strip()
        if not clean_name:
            return {"ok": False, "error": "Service name is required."}
        sid = _slugify(clean_name)
        existing_ids = {s["id"] for s in self.config["services"]}
        base_sid = sid
        n = 2
        while sid in existing_ids:
            sid = f"{base_sid}-{n}"
            n += 1

        entry = {
            "id": sid,
            "name": clean_name,
            "category": category or "streaming",
            "exe_path": exe_path.strip().strip('"'),
            "process_match": (process_match.strip() or clean_name.lower().split()[0]),
            "web_url": web_url.strip(),
            "builtin": False,
        }
        self.config["services"].append(entry)
        self.config["active_service"] = sid
        self._save_config()
        return {"ok": True, "service": entry, "state": self.get_all_status()}

    def remove_service(self, service_id: str) -> Dict[str, Any]:
        before = len(self.config["services"])
        self.config["services"] = [s for s in self.config["services"] if s["id"] != service_id]
        if len(self.config["services"]) == before:
            return {"ok": False, "error": "Service not found."}
        if not self.config["services"]:
            self.config["services"] = [dict(s) for s in DEFAULT_SERVICES]
        if self.config.get("active_service") == service_id:
            self.config["active_service"] = self.config["services"][0]["id"]
        self._save_config()
        return {"ok": True, "state": self.get_all_status()}

    def launch_service(self, service_id: Optional[str] = None) -> Dict[str, Any]:
        sid = service_id or self.config.get("active_service")
        svc = next((s for s in self.config["services"] if s["id"] == sid), None)
        if not svc:
            return {"ok": False, "error": "Service not found."}
        exe = self._resolve_exe(svc)
        if not exe:
            return {"ok": False, "error": f"Executable not found for {svc['name']} ({svc.get('exe_path', 'none set')})."}
        ok, msg = launch_executable(exe)
        if ok:
            return {"ok": True, "message": f"Launched {svc['name']}", "exe_path": str(exe)}
        return {"ok": False, "error": msg}

    def allowlist_service(self, service_id: Optional[str] = None) -> Dict[str, Any]:
        sid = service_id or self.config.get("active_service")
        svc = next((s for s in self.config["services"] if s["id"] == sid), None)
        if not svc:
            return {"ok": False, "error": "Service not found."}
        exe = self._resolve_exe(svc)
        if exe:
            self.intel.add_allowlist(str(exe.parent), kind="path", note=f"{svc['name']} installation folder")
        self.intel.add_allowlist(svc["name"], kind="name", note=f"{svc['name']} media service")
        return {"ok": True, "name": svc["name"], "allowlisted_path": str(exe.parent) if exe else svc["name"]}

    def allowlist_installed_builtins(self) -> None:
        for svc in self.config["services"]:
            if svc.get("builtin") and self._resolve_exe(svc):
                self.allowlist_service(svc["id"])

    def generate_channel_ideas(self, theme: str = "", service_name: str = "Ampchor") -> Dict[str, Any]:
        samples: Dict[str, List[str]] = {}
        for key, lib in self.config.get("media_libraries", {}).items():
            p = Path(expand_path(lib.get("path", "")))
            if not p.exists():
                continue
            names = sorted(
                x.name for x in p.iterdir()
                if not x.name.startswith(("00_lg_canary_", ".00_lg_canary_")) and x.name not in ("_Subtitles Archive",)
            )
            samples[key] = names[:45]

        theme_line = f"Focus especially on this theme/mood: {theme}\n" if theme else ""
        prompt = (
            f"You are helping design custom 24/7 channels / curated playlists inside {service_name} "
            "using ONLY titles from the user's real local library below.\n"
            f"{theme_line}"
            f"User's Local Media Library:\n{json.dumps(samples, indent=2)}\n\n"
            "Create 5 fun, distinct channel/playlist lineups (give each a catchy Name, vibe/schedule idea, "
            "and 4-8 exact titles from the list above that belong on it). Keep it concise and well-formatted."
        )
        res = self.ai.chat(prompt)
        return {
            "ok": res.get("ok", False),
            "model": self.ai.model,
            "channels_plan": res.get("reply", ""),
        }
