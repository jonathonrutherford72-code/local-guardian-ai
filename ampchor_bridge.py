"""
Local Guardian AI — Ampchor Media Hub Integration Bridge.

Connects Local Guardian AI with a local Ampchor installation:
  - Auto-detects Ampchor.exe install path, running status, and active local web port
  - Launches Ampchor cleanly from the Local Guardian AI dashboard
  - Auto-allowlists Ampchor's installation folder in Local Guardian Shield so
    Electron/FFmpeg/Whisper/emulator components never trigger false positives
  - Summarizes Guardian-verified libraries ready to attach inside Ampchor
  - Generates custom 24/7 AmpTV channel lineup suggestions using your local Ollama AI
    based on the real Movies, TV, and Anime on your drives
"""

import json
import os
import subprocess
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional


def _run_ps(script: str, timeout: int = 12) -> str:
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", script],
            capture_output=True,
            text=True,
            timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return proc.stdout.strip()
    except Exception:
        return ""


class AmpchorBridge:
    def __init__(self, config: Dict[str, Any], ai_engine: Any, threat_intel: Any):
        self.config = config
        self.ai = ai_engine
        self.intel = threat_intel
        self.amp_cfg = config.get("ampchor", {})

    def find_executable(self) -> Optional[Path]:
        configured = self.amp_cfg.get("exe_path", "")
        candidates = []
        if configured:
            candidates.append(Path(os.path.expandvars(configured)))
        local_app = os.environ.get("LOCALAPPDATA", "")
        prog_files = os.environ.get("ProgramFiles", r"C:\Program Files")
        if local_app:
            candidates.append(Path(local_app) / "Programs" / "Ampchor" / "Ampchor.exe")
        candidates.append(Path(prog_files) / "Ampchor" / "Ampchor.exe")
        for c in candidates:
            if c.exists() and c.is_file():
                return c
        return None

    def get_running_info(self) -> Dict[str, Any]:
        """Detects running Ampchor processes and any local TCP port they are listening on."""
        ps = r"""
$procs = Get-Process -ErrorAction SilentlyContinue | Where-Object {
    $_.Name -match '(?i)^ampchor' -or ($_.Path -and $_.Path -like '*\Ampchor\*')
}
$pids = @($procs | Select-Object -ExpandProperty Id)
$ports = @()
if ($pids.Count -gt 0) {
    $conns = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $pids -contains $_.OwningProcess }
    $ports = @($conns | Select-Object -ExpandProperty LocalPort -Unique | Sort-Object)
}
[PSCustomObject]@{
    running = ($pids.Count -gt 0)
    pids = $pids
    ports = $ports
} | ConvertTo-Json -Compress
"""
        raw = _run_ps(ps, timeout=10)
        if raw:
            try:
                data = json.loads(raw)
                pids = data.get("pids") or []
                ports = data.get("ports") or []
                if isinstance(pids, int):
                    pids = [pids]
                if isinstance(ports, int):
                    ports = [ports]
                return {"running": bool(data.get("running")), "pids": pids, "ports": ports}
            except Exception:
                pass
        return {"running": False, "pids": [], "ports": []}

    def _probe_http(self, url: str) -> bool:
        try:
            req = urllib.request.Request(url, method="GET")
            with urllib.request.urlopen(req, timeout=1.5) as resp:
                return 200 <= resp.status < 500
        except Exception:
            return False

    def detect_web_url(self, ports: List[int]) -> Optional[str]:
        configured_url = self.amp_cfg.get("web_url", "").rstrip("/")
        candidates: List[str] = []
        for p in ports:
            candidates.append(f"http://127.0.0.1:{p}")
        if configured_url and configured_url not in candidates:
            candidates.append(configured_url)
        for default_port in (3000, 3001, 8081):
            u = f"http://127.0.0.1:{default_port}"
            if u not in candidates:
                candidates.append(u)

        for url in candidates:
            if self._probe_http(url):
                return url
        return configured_url or "http://127.0.0.1:3000"

    def ensure_allowlisted(self) -> Dict[str, Any]:
        exe = self.find_executable()
        if not exe:
            return {"ok": False, "error": "Ampchor installation not found yet."}
        install_dir = str(exe.parent)
        self.intel.add_allowlist(install_dir, kind="path", note="Ampchor Media Hub installation folder")
        self.intel.add_allowlist("Ampchor", kind="name", note="Ampchor Media Hub application")
        return {"ok": True, "allowlisted_path": install_dir}

    def launch_app(self) -> Dict[str, Any]:
        exe = self.find_executable()
        if not exe:
            return {"ok": False, "error": "Ampchor.exe not found. Please finish installing Ampchor first."}
        try:
            subprocess.Popen(
                ["explorer.exe", str(exe)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return {"ok": True, "message": f"Launched {exe.name}", "exe_path": str(exe)}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def get_library_readiness(self) -> List[Dict[str, Any]]:
        rows: List[Dict[str, Any]] = []
        for key, lib in self.config.get("media_libraries", {}).items():
            p = Path(lib.get("path", ""))
            exists = p.exists() and p.is_dir()
            item_count = 0
            if exists:
                try:
                    item_count = sum(1 for x in p.iterdir() if not x.name.startswith("00_lg_canary_"))
                except Exception:
                    item_count = 0
            rows.append({
                "key": key,
                "ampchor_type": {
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

        # Also surface standard Windows Music folder if not already in config
        if "music" not in self.config.get("media_libraries", {}):
            music_dir = Path.home() / "Music"
            if music_dir.exists():
                cnt = sum(1 for x in music_dir.iterdir() if not x.name.startswith("00_lg_canary_") and x.name.lower() != "desktop.ini")
                rows.append({
                    "key": "music",
                    "ampchor_type": "Music",
                    "label": f"Music ({music_dir})",
                    "path": str(music_dir),
                    "exists": True,
                    "top_level_items": cnt,
                })
        return rows

    def get_status(self) -> Dict[str, Any]:
        exe = self.find_executable()
        proc_info = self.get_running_info()
        web_url = self.detect_web_url(proc_info["ports"]) if proc_info["running"] else (self.amp_cfg.get("web_url") or "http://127.0.0.1:3000")
        web_reachable = self._probe_http(web_url) if proc_info["running"] else False
        allowlisted = bool(exe and self.intel.is_allowlisted(path=str(exe), name="Ampchor"))
        return {
            "installed": exe is not None,
            "exe_path": str(exe) if exe else "",
            "install_dir": str(exe.parent) if exe else "",
            "running": proc_info["running"],
            "pids": proc_info["pids"],
            "ports": proc_info["ports"],
            "web_url": web_url,
            "web_reachable": web_reachable,
            "allowlisted": allowlisted,
            "libraries": self.get_library_readiness(),
        }

    def generate_amptv_channels(self, theme: str = "") -> Dict[str, Any]:
        """Uses local Ollama AI to build custom 24/7 AmpTV channel ideas from your real libraries."""
        samples: Dict[str, List[str]] = {}
        for key, lib in self.config.get("media_libraries", {}).items():
            p = Path(lib.get("path", ""))
            if not p.exists():
                continue
            names = sorted(
                x.name for x in p.iterdir()
                if not x.name.startswith("00_lg_canary_") and x.name not in ("_Subtitles Archive",)
            )
            samples[key] = names[:45]

        theme_line = f"Focus especially on this theme/mood: {theme}\n" if theme else ""
        prompt = (
            "You are helping design custom 24/7 AmpTV channels inside the Ampchor media server "
            "using ONLY titles from the user's real local library below.\n"
            f"{theme_line}"
            f"User's Local Media Library:\n{json.dumps(samples, indent=2)}\n\n"
            "Create 5 fun, distinct AmpTV channel lineups (give each a catchy Channel Name, vibe/schedule idea, "
            "and 4-8 exact titles from the list above that belong on that channel). Keep it concise and well-formatted."
        )
        res = self.ai.chat(prompt)
        return {
            "ok": res.get("ok", False),
            "model": self.ai.model,
            "channels_plan": res.get("reply", ""),
        }
