"""
Local Guardian AI — Local Web Dashboard & API Server.
Runs strictly on 127.0.0.1:8765 using Python standard library only.
"""

import json
import os
import shutil
import sys
import threading
import uuid
import webbrowser
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import urlparse

BASE_DIR = Path(__file__).resolve().parent
CONFIG_PATH = BASE_DIR / "config.json"
EXAMPLE_CONFIG_PATH = BASE_DIR / "config.example.json"
STATIC_DIR = BASE_DIR / "static"

sys.path.insert(0, str(BASE_DIR))
from ai_engine import LocalAIEngine
from media_compressor import MediaCompressor
from media_organizer import MediaOrganizer
from platform_utils import IS_LINUX, IS_MACOS, IS_WINDOWS, OS_DISPLAY_NAME, get_storage_stats
from ransomware_canary import (
    RansomwareCanary,
    resume_process_pid,
    suspend_process_pid,
    terminate_process_pid,
)
from realtime_shield import RealTimeShield
from scan_file_cli import install_context_menu, is_context_menu_installed, uninstall_context_menu
from security_scanner import SecurityScanner
from services_manager import ServicesManager
from threat_intel import ThreatIntelDB


def _build_posix_default_config(template: Dict[str, Any]) -> Dict[str, Any]:
    """Adapts config.example.json defaults cleanly for macOS & Linux on first launch."""
    home = Path.home()
    movies_dir = home / "Movies" if IS_MACOS else (home / "Videos" / "Movies")
    tv_dir = home / "Movies" / "TV" if IS_MACOS else (home / "Videos" / "TV")
    anime_dir = home / "Movies" / "Anime" if IS_MACOS else (home / "Videos" / "Anime")
    manga_dir = home / "Documents" / "Manga"
    dl_dir = home / "Downloads"
    cfg = dict(template)
    cfg["ffprobe_path"] = "ffprobe"
    cfg["ffmpeg_path"] = "ffmpeg"
    cfg["mpcmdrun_path"] = ""
    cfg["drive_labels"] = {"/": f"{OS_DISPLAY_NAME} System"}
    cfg["security_scan_paths"] = [str(dl_dir), str(movies_dir), str(tv_dir), str(anime_dir)]
    cfg["media_libraries"] = {
        "movies": {
            "path": str(movies_dir),
            "label": "Movies",
            "collections_subdir": "Collections",
            "subtitle_archive_path": str(movies_dir / "_Subtitles Archive"),
        },
        "tv": {"path": str(tv_dir), "label": "TV Shows"},
        "anime": {"path": str(anime_dir), "label": "Anime", "manga_target": str(manga_dir)},
    }
    return cfg


def load_config() -> Dict[str, Any]:
    if not CONFIG_PATH.exists() and EXAMPLE_CONFIG_PATH.exists():
        tpl = json.loads(EXAMPLE_CONFIG_PATH.read_text(encoding="utf-8"))
        if not IS_WINDOWS:
            tpl = _build_posix_default_config(tpl)
        CONFIG_PATH.write_text(json.dumps(tpl, indent=2), encoding="utf-8")
    cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    for key, default_rel in (("quarantine_dir", "quarantine"), ("reports_dir", "reports")):
        raw = cfg.get(key, default_rel)
        p = Path(raw)
        if not p.is_absolute():
            cfg[key] = str(BASE_DIR / p)
    return cfg


def get_drive_stats(config: Dict[str, Any]) -> List[Dict[str, Any]]:
    return get_storage_stats(config)


class JobManager:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.jobs: Dict[str, Dict[str, Any]] = {}

    def start_job(self, kind: str, target_fn, *args, **kwargs) -> str:
        job_id = f"job-{uuid.uuid4().hex[:8]}"
        with self._lock:
            self.jobs[job_id] = {
                "id": job_id,
                "kind": kind,
                "status": "running",
                "started_at": datetime.now().strftime("%H:%M:%S"),
                "logs": [f"[{datetime.now().strftime('%H:%M:%S')}] Started {kind}..."],
                "result": None,
                "error": None,
            }

        def log_cb(msg: str) -> None:
            with self._lock:
                if job_id in self.jobs:
                    self.jobs[job_id]["logs"].append(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}")
                    self.jobs[job_id]["logs"] = self.jobs[job_id]["logs"][-120:]

        def worker() -> None:
            try:
                res = target_fn(*args, log_cb=log_cb, **kwargs)
                with self._lock:
                    self.jobs[job_id]["status"] = "done"
                    self.jobs[job_id]["result"] = res
                    self.jobs[job_id]["logs"].append(f"[{datetime.now().strftime('%H:%M:%S')}] Completed.")
            except Exception as exc:
                with self._lock:
                    self.jobs[job_id]["status"] = "error"
                    self.jobs[job_id]["error"] = str(exc)
                    self.jobs[job_id]["logs"].append(f"[{datetime.now().strftime('%H:%M:%S')}] ERROR: {exc}")

        threading.Thread(target=worker, daemon=True).start()
        return job_id

    def get_job(self, job_id: str) -> Dict[str, Any]:
        with self._lock:
            return self.jobs.get(job_id, {"id": job_id, "status": "not_found"})

    def get_running_jobs(self) -> List[Dict[str, Any]]:
        with self._lock:
            active = []
            for j in self.jobs.values():
                if j.get("status") == "running":
                    last_log = j["logs"][-1] if j.get("logs") else ""
                    active.append({
                        "id": j["id"],
                        "kind": j["kind"],
                        "started_at": j["started_at"],
                        "last_log": last_log,
                    })
            return active


CONFIG = load_config()
AI = LocalAIEngine(CONFIG)
INTEL = ThreatIntelDB(CONFIG)
SECURITY = SecurityScanner(CONFIG, AI, threat_intel=INTEL)
CANARY = RansomwareCanary(CONFIG)
SHIELD = RealTimeShield(CONFIG, SECURITY, canary=CANARY)
SERVICES = ServicesManager(CONFIG, CONFIG_PATH, AI, INTEL)
MEDIA = MediaOrganizer(CONFIG, AI)
COMPRESSOR = MediaCompressor(CONFIG, MEDIA)
JOBS = JobManager()


class DashboardHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        # Keep console quiet unless error
        pass

    def _send_json(self, data: Any, status: int = 200) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _send_file(self, path: Path, content_type: str) -> None:
        if not path.exists():
            self.send_error(404)
            return
        data = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _read_json_body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        try:
            return json.loads(raw)
        except Exception:
            return {}

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/" or path == "/index.html":
            self._send_file(STATIC_DIR / "index.html", "text/html; charset=utf-8")
            return

        if path == "/favicon.ico" or path == "/static/favicon.ico":
            self._send_file(STATIC_DIR / "favicon.ico", "image/x-icon")
            return

        if path == "/static/logo.png":
            self._send_file(STATIC_DIR / "logo.png", "image/png")
            return

        if path == "/api/activity":
            ai_act = AI.get_activity()
            running_jobs = JOBS.get_running_jobs()
            cmp_q = COMPRESSOR.get_status().get("queue", {})
            sh_st = SHIELD.get_status()
            self._send_json({
                "ai": ai_act,
                "running_jobs": running_jobs,
                "compressor": {
                    "running": bool(cmp_q.get("running")),
                    "current_file": cmp_q.get("current_file", ""),
                    "current_pct": cmp_q.get("current_pct", 0.0),
                    "current_speed": cmp_q.get("current_speed", ""),
                    "completed_files": cmp_q.get("completed_files", 0),
                    "total_files": cmp_q.get("total_files", 0),
                    "total_saved_human": cmp_q.get("total_saved_human", "0 B"),
                },
                "shield": {
                    "running": sh_st.get("running", False),
                    "files_inspected": sh_st.get("files_inspected", 0),
                    "open_alerts": sh_st.get("open_alerts", 0),
                    "last_sweep_at": sh_st.get("last_sweep_at", ""),
                },
                "canary_healthy": len(CANARY.deployed_canaries) - len(CANARY.triggered_ids),
                "canary_total": len(CANARY.deployed_canaries),
            })
            return

        if path == "/api/status":
            reports_dir = Path(CONFIG["reports_dir"])
            recent_reports = []
            if reports_dir.exists():
                for rf in sorted(reports_dir.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:10]:
                    if rf.name == "media_history.json":
                        continue
                    recent_reports.append({
                        "id": rf.stem,
                        "name": rf.name,
                        "modified": datetime.fromtimestamp(rf.stat().st_mtime).strftime("%Y-%m-%d %H:%M"),
                    })
            qbit_on, qbit_active = MEDIA.get_active_qbittorrent_paths()
            svc_state = SERVICES.get_all_status()
            self._send_json({
                "app_name": CONFIG.get("app_name", "Local Guardian AI"),
                "platform": {
                    "os_name": OS_DISPLAY_NAME,
                    "is_windows": IS_WINDOWS,
                    "is_macos": IS_MACOS,
                    "is_linux": IS_LINUX,
                },
                "ai": AI.get_status(),
                "defender": SECURITY.get_defender_status(),
                "policies": INTEL.get_policy_summary(),
                "shield": SHIELD.get_status(),
                "canary": CANARY.get_status(),
                "services_state": svc_state,
                "ampchor": next((s for s in svc_state["services"] if s["id"] == "ampchor"), svc_state["active"]),
                "context_menu_installed": is_context_menu_installed(),
                "drives": get_drive_stats(CONFIG),
                "media_libraries": CONFIG.get("media_libraries", {}),
                "qbittorrent": {
                    "online": qbit_on,
                    "active_downloads": len(qbit_active),
                    "api_url": CONFIG.get("qbittorrent_api", "http://127.0.0.1:8080/api/v2/torrents/info"),
                    "web_url": CONFIG.get("qbittorrent_api", "http://127.0.0.1:8080").split("/api/")[0],
                },
                "quarantine_count": sum(1 for q in SECURITY.list_quarantine() if q.get("status") == "quarantined"),
                "recent_reports": recent_reports,
            })
            return

        if path == "/api/policies":
            self._send_json({
                "summary": INTEL.get_policy_summary(),
                "behavioral_rules": INTEL.rules_data.get("behavioral_rules", []),
                "custom": INTEL.list_custom_policies(),
            })
            return

        if path == "/api/services":
            self._send_json(SERVICES.get_all_status())
            return

        if path == "/api/compress/status":
            self._send_json(COMPRESSOR.get_status())
            return

        if path == "/api/ampchor/status":
            st = SERVICES.get_all_status()
            amp = next((s for s in st["services"] if s["id"] == "ampchor"), st["active"])
            self._send_json({**(amp or {}), "libraries": st["libraries"]})
            return

        if path == "/api/shield/alerts":
            self._send_json({
                "status": SHIELD.get_status(),
                "canary": CANARY.get_status(),
                "alerts": SHIELD.list_alerts(),
            })
            return

        if path.startswith("/api/jobs/"):
            job_id = path.split("/")[-1]
            self._send_json(JOBS.get_job(job_id))
            return

        if path == "/api/quarantine":
            self._send_json({"items": SECURITY.list_quarantine()})
            return

        if path == "/api/media/history":
            self._send_json({"batches": MEDIA.list_move_history()})
            return

        if path.startswith("/api/reports/"):
            rep_id = path.split("/")[-1]
            if not rep_id.replace("-", "").replace("_", "").isalnum():
                self._send_json({"error": "Invalid report ID"}, 400)
                return
            rp = Path(CONFIG["reports_dir"]) / f"{rep_id}.json"
            if not rp.exists():
                self._send_json({"error": "Report not found"}, 404)
                return
            self._send_json(json.loads(rp.read_text(encoding="utf-8")))
            return

        self.send_error(404)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        body = self._read_json_body()

        if path == "/api/ai/start":
            ok = AI.ensure_ollama_running()
            self._send_json({"ok": ok, "status": AI.get_status()})
            return

        if path == "/api/ai/model":
            model_name = str(body.get("model", "")).strip()
            if not model_name:
                self._send_json({"ok": False, "error": "Model name is required"}, 400)
                return
            AI.set_model(model_name)
            CONFIG["ollama_model"] = model_name
            CONFIG_PATH.write_text(json.dumps(CONFIG, indent=2), encoding="utf-8")
            self._send_json({"ok": True, "model": model_name, "status": AI.get_status()})
            return

        if path == "/api/ai/chat":
            msg = str(body.get("message", "")).strip()
            if not msg:
                self._send_json({"ok": False, "reply": "Please enter a question."}, 400)
                return
            drives = get_drive_stats(CONFIG)
            drive_txt = ", ".join(f"{d['drive']} {d['label']} ({d['free_gb']} GB free)" for d in drives)
            libs_txt = ", ".join(
                f"{k.title()}: {v.get('path', '')}" for k, v in CONFIG.get("media_libraries", {}).items()
            )
            svc_st = SERVICES.get_all_status()
            svc_summary = ", ".join(
                f"{s['name']} ({'Running' if s['running'] else ('Installed' if s['installed'] else 'Not installed')})"
                for s in svc_st.get("services", [])
            )
            ctx = f"Drives: {drive_txt}. Libraries: {libs_txt}. Services: {svc_summary}."
            self._send_json(AI.chat(msg, context_summary=ctx))
            return

        if path == "/api/security/update-defender":
            eng = SECURITY._av_engine_name()
            job_id = JOBS.start_job(f"{eng} Signature Update", lambda log_cb=None: SECURITY.update_defender_definitions())
            self._send_json({"job_id": job_id})
            return

        if path == "/api/policies/update":
            force = bool(body.get("force", True))
            job_id = JOBS.start_job(
                "Threat Policy & Signature Update",
                INTEL.update_all_policies,
                force=force,
            )
            self._send_json({"job_id": job_id})
            return

        if path == "/api/policies/allowlist":
            action = body.get("action", "add")
            if action == "remove":
                self._send_json(INTEL.remove_allowlist(str(body.get("value", ""))))
            else:
                self._send_json(
                    INTEL.add_allowlist(
                        str(body.get("value", "")),
                        kind=str(body.get("kind", "path")),
                        note=str(body.get("note", "User trusted")),
                    )
                )
            return

        if path == "/api/policies/blocklist":
            action = body.get("action", "add")
            if action == "remove":
                self._send_json(INTEL.remove_blocklist(str(body.get("value", ""))))
            else:
                self._send_json(
                    INTEL.add_blocklist(
                        str(body.get("value", "")),
                        kind=str(body.get("kind", "sha256")),
                        note=str(body.get("note", "User blocked")),
                    )
                )
            return

        if path == "/api/shield/toggle":
            enable = bool(body.get("enable", True))
            status = SHIELD.start() if enable else SHIELD.stop()
            self._send_json({"ok": True, "status": status})
            return

        if path == "/api/shield/alert-action":
            alert_id = str(body.get("id", ""))
            action = str(body.get("action", "dismiss"))
            alerts = SHIELD.list_alerts()
            target = next((a for a in alerts if a.get("id") == alert_id), None)
            if not target:
                self._send_json({"ok": False, "error": "Alert not found"}, 404)
                return
            if action == "quarantine":
                res = SECURITY.quarantine_file(target.get("path", ""), reason=target.get("verdict", "Real-Time Shield alert"))
                if res.get("ok"):
                    SHIELD.dismiss_alert(alert_id, new_status="quarantined")
                self._send_json(res)
            elif action == "allowlist":
                val = target.get("sha256") or target.get("path", "")
                kind = "sha256" if target.get("sha256") else "path"
                res = INTEL.add_allowlist(val, kind=kind, note=f"Trusted from Shield: {target.get('name')}")
                SHIELD.dismiss_alert(alert_id, new_status="allowlisted")
                self._send_json(res)
            else:
                self._send_json(SHIELD.dismiss_alert(alert_id, new_status="dismissed"))
            return

        if path == "/api/security/scan-file":
            file_path = str(body.get("path", "")).strip().strip('"')
            if not file_path:
                self._send_json({"ok": False, "error": "Please enter a file path."}, 400)
                return
            job_id = JOBS.start_job(
                f"Single-File Scan ({Path(file_path).name})",
                SECURITY.scan_single_file,
                file_path=file_path,
                auto_update_policies=bool(body.get("auto_update_policies", True)),
                use_ai=bool(body.get("use_ai", True)),
                run_defender=True,
            )
            self._send_json({"job_id": job_id})
            return

        if path == "/api/canary/deploy":
            self._send_json({**CANARY.deploy_canaries(), "canary": CANARY.get_status()})
            return

        if path == "/api/canary/remove":
            self._send_json({**CANARY.remove_canaries(), "canary": CANARY.get_status()})
            return

        if path == "/api/canary/auto-suspend":
            res = CANARY.set_auto_suspend(bool(body.get("enabled", False)))
            self._send_json({**res, "canary": CANARY.get_status()})
            return

        if path == "/api/canary/drill":
            res = CANARY.run_safe_drill()
            if res.get("ok") and res.get("event"):
                SHIELD.record_alert(res["event"], notify=True)
            self._send_json({**res, "canary": CANARY.get_status()})
            return

        if path == "/api/canary/process-action":
            pid = int(body.get("pid", 0))
            action = str(body.get("action", "suspend"))
            if action == "suspend":
                self._send_json(suspend_process_pid(pid))
            elif action == "resume":
                self._send_json(resume_process_pid(pid))
            elif action == "terminate":
                self._send_json(terminate_process_pid(pid))
            else:
                self._send_json({"ok": False, "error": f"Unknown process action: {action}"}, 400)
            return

        if path == "/api/services/select":
            self._send_json(SERVICES.select_active(str(body.get("id", ""))))
            return

        if path == "/api/services/add":
            self._send_json(
                SERVICES.add_service(
                    name=str(body.get("name", "")),
                    web_url=str(body.get("web_url", "")),
                    exe_path=str(body.get("exe_path", "")),
                    process_match=str(body.get("process_match", "")),
                    category=str(body.get("category", "streaming")),
                )
            )
            return

        if path == "/api/services/remove":
            self._send_json(SERVICES.remove_service(str(body.get("id", ""))))
            return

        if path == "/api/services/launch":
            self._send_json(SERVICES.launch_service(body.get("id")))
            return

        if path == "/api/services/allowlist":
            self._send_json(SERVICES.allowlist_service(body.get("id")))
            return

        if path == "/api/services/channel-ideas" or path == "/api/ampchor/amptv-ideas":
            theme = str(body.get("theme", "")).strip()
            svc_name = str(body.get("service_name", "")).strip()
            if not svc_name:
                st = SERVICES.get_all_status()
                svc_name = (st.get("active") or {}).get("name", "Ampchor")
            job_id = JOBS.start_job(
                f"AI Channel Builder ({svc_name})",
                lambda log_cb=None: SERVICES.generate_channel_ideas(theme=theme, service_name=svc_name),
            )
            self._send_json({"job_id": job_id})
            return

        if path == "/api/ampchor/launch":
            self._send_json(SERVICES.launch_service("ampchor"))
            return

        if path == "/api/ampchor/allowlist":
            self._send_json(SERVICES.allowlist_service("ampchor"))
            return

        if path == "/api/system/context-menu":
            enable = bool(body.get("enable", True))
            res = install_context_menu() if enable else uninstall_context_menu()
            self._send_json(res)
            return

        if path == "/api/security/scan":
            mode = body.get("mode", "quick_ai")
            use_ai = bool(body.get("use_ai", True))
            auto_update = bool(body.get("auto_update_policies", True))
            job_id = JOBS.start_job(
                f"Security Scan ({mode})",
                SECURITY.run_full_security_audit,
                mode=mode,
                use_ai=use_ai,
                auto_update_policies=auto_update,
            )
            self._send_json({"job_id": job_id})
            return

        if path == "/api/security/action":
            items = body.get("items", [])
            results = []
            for item in items:
                act_type = item.get("action_type", "quarantine_file")
                if act_type == "quarantine_file":
                    res = SECURITY.quarantine_file(item.get("path", ""), reason=item.get("verdict", "Approved quarantine"))
                elif act_type == "disable_registry_run":
                    res = SECURITY.disable_registry_startup(
                        item.get("path", ""), item.get("name", ""), reason=item.get("verdict", "Disabled startup")
                    )
                elif act_type == "disable_scheduled_task":
                    res = SECURITY.disable_scheduled_task(item.get("name", ""))
                elif act_type == "defender_remediate":
                    res = SECURITY.run_defender_scan("quick")
                else:
                    res = {"ok": False, "error": f"Unknown action type: {act_type}"}
                results.append({"id": item.get("id"), "name": item.get("name"), **res})
            self._send_json({"ok": True, "results": results})
            return

        if path == "/api/quarantine/restore":
            self._send_json(SECURITY.restore_quarantine_item(str(body.get("id", ""))))
            return

        if path == "/api/quarantine/delete":
            self._send_json(SECURITY.delete_quarantine_item(str(body.get("id", ""))))
            return

        if path == "/api/media/preview":
            libraries = body.get("libraries", ["movies", "tv", "anime"])
            deep_ffprobe = bool(body.get("deep_ffprobe", False))
            use_ai = bool(body.get("use_ai", True))
            find_duplicates = bool(body.get("find_duplicates", True))
            clean_junk = bool(body.get("clean_junk", True))
            organize_folders = bool(body.get("organize_folders", True))
            job_id = JOBS.start_job(
                "Media Library Preview",
                MEDIA.build_preview_plan,
                libraries=libraries,
                deep_ffprobe=deep_ffprobe,
                use_ai=use_ai,
                find_duplicates=find_duplicates,
                clean_junk=clean_junk,
                organize_folders=organize_folders,
            )
            self._send_json({"job_id": job_id})
            return

        if path == "/api/media/apply":
            plan_id = str(body.get("plan_id", ""))
            action_ids = body.get("action_ids", [])
            res = MEDIA.apply_plan_actions(plan_id, action_ids)
            self._send_json(res)
            return

        if path == "/api/media/undo":
            batch_id = str(body.get("batch_id", ""))
            res = MEDIA.undo_move_batch(batch_id)
            self._send_json(res)
            return

        if path == "/api/compress/scan":
            libraries = body.get("libraries", ["movies", "tv", "anime"])
            preset_id = str(body.get("preset_id", "hevc_amf_balanced"))
            min_size_mb = int(body.get("min_size_mb", 300))
            hevc_over_mbps = float(body.get("hevc_over_mbps", 8.0))
            job_id = JOBS.start_job(
                "Media Compression Scan",
                COMPRESSOR.scan_candidates,
                libraries=libraries,
                preset_id=preset_id,
                min_size_mb=min_size_mb,
                hevc_over_mbps=hevc_over_mbps,
            )
            self._send_json({"job_id": job_id})
            return

        if path == "/api/compress/start":
            files = body.get("files", [])
            preset_id = str(body.get("preset_id", "hevc_amf_balanced"))
            replace_mode = str(body.get("replace_mode", "recycle"))
            self._send_json(COMPRESSOR.start_compression_queue(files, preset_id=preset_id, replace_mode=replace_mode))
            return

        if path == "/api/compress/stop":
            self._send_json(COMPRESSOR.stop_queue())
            return

        self.send_error(404)


def start_embedded_server() -> tuple:
    """Starts the Local Guardian AI backend in a background thread for the native desktop GUI.
    Returns (httpd_or_None, url, owns_server)."""
    host = CONFIG.get("dashboard_host", "127.0.0.1")
    port = int(CONFIG.get("dashboard_port", 8765))
    url = f"http://{host}:{port}"

    # Check if an instance is already serving on this port
    try:
        import urllib.request
        with urllib.request.urlopen(f"{url}/api/status", timeout=1.2) as resp:
            if resp.status == 200:
                return None, url, False
    except Exception:
        pass

    threading.Thread(target=AI.ensure_ollama_running, daemon=True).start()
    SERVICES.allowlist_installed_builtins()
    SHIELD.start()

    httpd = ThreadingHTTPServer((host, port), DashboardHandler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd, url, True


def stop_embedded_server(httpd: Any) -> None:
    try:
        SHIELD.stop()
    except Exception:
        pass
    if httpd is not None:
        try:
            httpd.shutdown()
            httpd.server_close()
        except Exception:
            pass


def main() -> None:
    host = CONFIG.get("dashboard_host", "127.0.0.1")
    port = int(CONFIG.get("dashboard_port", 8765))
    open_browser = "--no-browser" not in sys.argv

    # Ensure Ollama is awake, installed built-in media hubs are allowlisted, & Real-Time Folder Shield is running
    threading.Thread(target=AI.ensure_ollama_running, daemon=True).start()
    SERVICES.allowlist_installed_builtins()
    SHIELD.start()

    server = ThreadingHTTPServer((host, port), DashboardHandler)
    url = f"http://{host}:{port}"
    print(f"Local Guardian AI Dashboard running at {url}")
    print("Press Ctrl+C to stop.")

    if open_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down Local Guardian AI.")
        server.server_close()


if __name__ == "__main__":
    main()
