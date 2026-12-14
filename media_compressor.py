"""
Local Guardian AI — Hardware-Accelerated Media Compressor Engine.

Shrinks bulky video libraries safely to reclaim maximum disk space while
preserving ALL audio tracks (Dual Audio), embedded subtitles, fonts, and chapters:
  - Auto-detects FFmpeg (Ampchor bundle, Jellyfin, config.json, or system PATH)
    and available GPU/CPU encoders (hevc_amf, hevc_nvenc, hevc_qsv, libx265, libsvtav1)
  - Parallel ffprobe candidate scanner finds bloated H.264 / AVI / high-bitrate files
    and estimates GB savings before touching anything
  - Encodes to a temporary `.lg_compressing.mkv` file first, verifies video stream &
    duration with ffprobe, and enforces a >=10% size-savings guard (keeps original if
    not meaningfully smaller)
  - Supports instant Cancel/Stop (cleanly removes partial temp file) and choice between
    sending verified originals to Windows Recycle Bin or deleting immediately
"""

import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from platform_utils import (
    IS_LINUX,
    IS_MACOS,
    IS_WINDOWS,
    expand_path,
    find_binary,
    popen_no_window_kwargs,
    send_to_trash,
)

BASE_DIR = Path(__file__).resolve().parent


def _now_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _format_size(num_bytes: int) -> str:
    sign = "-" if num_bytes < 0 else ""
    n = abs(num_bytes)
    if n >= 1024 ** 3:
        return f"{sign}{n / (1024 ** 3):.2f} GB"
    if n >= 1024 ** 2:
        return f"{sign}{n / (1024 ** 2):.1f} MB"
    if n >= 1024:
        return f"{sign}{n / 1024:.1f} KB"
    return f"{sign}{n} B"


def send_to_recycle_bin(file_path: Path) -> Tuple[bool, str]:
    """Moves a file safely to the OS Recycle Bin / Trash."""
    return send_to_trash(file_path)


PRESET_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "id": "hevc_amf_balanced",
        "name": "AMD GPU HEVC — Balanced (Fast & Crisp)",
        "encoder": "hevc_amf",
        "codec": "hevc",
        "est_ratio": 0.55,
        "description": "Hardware-accelerated on AMD GPU (5x-10x faster than CPU). Saves ~35%-55% space with crisp quality across Ampchor, Jellyfin, VLC & TVs.",
        "v_args": ["-c:v", "hevc_amf", "-quality", "balanced", "-rc", "cqp", "-qp_i", "24", "-qp_p", "26", "-pix_fmt", "yuv420p"],
    },
    {
        "id": "hevc_amf_max",
        "name": "AMD GPU HEVC — High Compression (More Space Saved)",
        "encoder": "hevc_amf",
        "codec": "hevc",
        "est_ratio": 0.44,
        "description": "Hardware-accelerated on AMD GPU tuned for smaller file sizes (~45%-60% savings). Great for large TV & anime seasons.",
        "v_args": ["-c:v", "hevc_amf", "-quality", "quality", "-rc", "cqp", "-qp_i", "27", "-qp_p", "29", "-pix_fmt", "yuv420p"],
    },
    {
        "id": "hevc_videotoolbox_balanced",
        "name": "Apple Silicon / macOS GPU HEVC (VideoToolbox)",
        "encoder": "hevc_videotoolbox",
        "codec": "hevc",
        "est_ratio": 0.52,
        "description": "Hardware-accelerated on macOS via Apple VideoToolbox. Fast and power-efficient (~40%-55% space saved).",
        "v_args": ["-c:v", "hevc_videotoolbox", "-q:v", "65", "-tag:v", "hvc1", "-pix_fmt", "yuv420p"],
    },
    {
        "id": "hevc_nvenc_balanced",
        "name": "NVIDIA GPU HEVC — Balanced (NVENC)",
        "encoder": "hevc_nvenc",
        "codec": "hevc",
        "est_ratio": 0.52,
        "description": "Hardware-accelerated on NVIDIA GPU. Saves ~40%-55% space.",
        "v_args": ["-c:v", "hevc_nvenc", "-preset", "p5", "-cq", "26", "-pix_fmt", "yuv420p"],
    },
    {
        "id": "hevc_qsv_balanced",
        "name": "Intel GPU HEVC — Balanced (QuickSync)",
        "encoder": "hevc_qsv",
        "codec": "hevc",
        "est_ratio": 0.54,
        "description": "Hardware-accelerated on Intel QuickSync GPU. Saves ~35%-55% space.",
        "v_args": ["-c:v", "hevc_qsv", "-global_quality", "25", "-pix_fmt", "yuv420p"],
    },
    {
        "id": "hevc_vaapi_balanced",
        "name": "Linux GPU HEVC — Balanced (VA-API)",
        "encoder": "hevc_vaapi",
        "codec": "hevc",
        "est_ratio": 0.54,
        "description": "Hardware-accelerated on Linux AMD/Intel GPUs via VA-API. Saves ~35%-55% space.",
        "v_args": ["-vaapi_device", "/dev/dri/renderD128", "-vf", "format=nv12,hwupload", "-c:v", "hevc_vaapi", "-qp", "25"],
    },
    {
        "id": "libx265_balanced",
        "name": "CPU HEVC (x265) — High Efficiency",
        "encoder": "libx265",
        "codec": "hevc",
        "est_ratio": 0.45,
        "description": "Software HEVC encoding with excellent quality-per-MB (~45%-60% savings).",
        "v_args": ["-c:v", "libx265", "-preset", "medium", "-crf", "24"],
    },
    {
        "id": "av1_max",
        "name": "Max Savings AV1 (SVT-AV1 CPU — Smallest Files)",
        "encoder": "libsvtav1",
        "codec": "av1",
        "est_ratio": 0.38,
        "description": "Maximum compression (~50%-70% smaller!). Slower on CPU (great for overnight queues); supported natively in Ampchor, Jellyfin & VLC.",
        "v_args": ["-c:v", "libsvtav1", "-preset", "6", "-crf", "32", "-pix_fmt", "yuv420p"],
    },
]


class MediaCompressor:
    def __init__(self, config: Dict[str, Any], media_organizer: Any):
        self.config = config
        self.media = media_organizer
        self.ffprobe = Path(config.get("ffprobe_path", r"C:\Program Files\Jellyfin\Server\ffprobe.exe"))
        self.video_exts = {e.lower() for e in config.get("video_exts", [".mkv", ".mp4", ".avi", ".m4v", ".mov", ".wmv"])}
        raw_r = config.get("reports_dir", "reports")
        self.reports_dir = Path(raw_r) if Path(raw_r).is_absolute() else (BASE_DIR / raw_r)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.history_path = self.reports_dir / "compression_history.json"

        self.ffmpeg_path: Optional[Path] = self._detect_ffmpeg()
        self.ffprobe: Path = self._detect_ffprobe()
        self.available_encoders: List[str] = self._detect_encoders()

        self._lock = threading.Lock()
        self._cancel_event = threading.Event()
        self._current_proc: Optional[subprocess.Popen] = None
        self._queue_state: Dict[str, Any] = {
            "running": False,
            "job_id": "",
            "preset": "",
            "replace_mode": "recycle",
            "total_files": 0,
            "completed_files": 0,
            "skipped_files": 0,
            "failed_files": 0,
            "current_file": "",
            "current_pct": 0.0,
            "current_speed": "",
            "total_saved_bytes": 0,
            "total_saved_human": "0 B",
            "logs": [],
            "results": [],
        }

    def _detect_ffmpeg(self) -> Optional[Path]:
        candidates: List[str] = []
        cfg_ff = self.config.get("ffmpeg_path", "").strip()
        if cfg_ff:
            candidates.append(cfg_ff)
        if IS_WINDOWS:
            local_app = os.environ.get("LOCALAPPDATA", "")
            if local_app:
                candidates.append(str(Path(local_app) / "Programs" / "Ampchor" / "resources" / "ffmpeg-libs" / "win32" / "bin" / "ffmpeg.exe"))
            candidates.append(r"C:\Program Files\Jellyfin\Server\ffmpeg.exe")
        elif IS_MACOS:
            candidates.extend([
                "/Applications/Ampchor.app/Contents/Resources/ffmpeg-libs/darwin/bin/ffmpeg",
                "/opt/homebrew/bin/ffmpeg",
                "/usr/local/bin/ffmpeg",
            ])
        else:
            candidates.extend([
                "/usr/lib/jellyfin-ffmpeg/ffmpeg",
                "/usr/bin/ffmpeg",
                "/usr/local/bin/ffmpeg",
            ])
        return find_binary(candidates, cli_name="ffmpeg")

    def _detect_ffprobe(self) -> Path:
        candidates: List[str] = []
        cfg_fp = self.config.get("ffprobe_path", "").strip()
        if cfg_fp:
            candidates.append(cfg_fp)
        if self.ffmpeg_path:
            probe_name = "ffprobe.exe" if IS_WINDOWS else "ffprobe"
            candidates.append(str(self.ffmpeg_path.parent / probe_name))
        if IS_WINDOWS:
            local_app = os.environ.get("LOCALAPPDATA", "")
            if local_app:
                candidates.append(str(Path(local_app) / "Programs" / "Ampchor" / "resources" / "ffmpeg-libs" / "win32" / "bin" / "ffprobe.exe"))
            candidates.append(r"C:\Program Files\Jellyfin\Server\ffprobe.exe")
        elif IS_MACOS:
            candidates.extend([
                "/Applications/Ampchor.app/Contents/Resources/ffmpeg-libs/darwin/bin/ffprobe",
                "/opt/homebrew/bin/ffprobe",
                "/usr/local/bin/ffprobe",
            ])
        else:
            candidates.extend([
                "/usr/lib/jellyfin-ffmpeg/ffprobe",
                "/usr/bin/ffprobe",
                "/usr/local/bin/ffprobe",
            ])
        found = find_binary(candidates, cli_name="ffprobe")
        if found:
            return found
        return Path(expand_path(cfg_fp or ("C:\\Program Files\\Jellyfin\\Server\\ffprobe.exe" if IS_WINDOWS else "ffprobe")))

    def _detect_encoders(self) -> List[str]:
        if not self.ffmpeg_path:
            return []
        try:
            proc = subprocess.run(
                [str(self.ffmpeg_path), "-hide_banner", "-encoders"],
                capture_output=True,
                text=True,
                timeout=10,
                **popen_no_window_kwargs(),
            )
            out = proc.stdout + "\n" + proc.stderr
            wanted = ["hevc_amf", "hevc_videotoolbox", "hevc_nvenc", "hevc_qsv", "hevc_vaapi", "libx265", "libsvtav1"]
            available = [enc for enc in wanted if re.search(rf"\b{enc}\b", out)]
            if not IS_MACOS and "hevc_videotoolbox" in available:
                available.remove("hevc_videotoolbox")
            if IS_MACOS and "hevc_amf" in available:
                available.remove("hevc_amf")
            if (not IS_LINUX or not Path("/dev/dri/renderD128").exists()) and "hevc_vaapi" in available:
                available.remove("hevc_vaapi")
            return available
        except Exception:
            return []

    def get_available_presets(self) -> List[Dict[str, Any]]:
        return [p for p in PRESET_DEFINITIONS if p["encoder"] in self.available_encoders]

    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            q = dict(self._queue_state)
            q["logs"] = list(self._queue_state["logs"][-60:])
            q["results"] = list(self._queue_state["results"][-50:])
        return {
            "available": self.ffmpeg_path is not None and len(self.available_encoders) > 0,
            "ffmpeg_path": str(self.ffmpeg_path) if self.ffmpeg_path else "",
            "ffprobe_available": self.ffprobe.exists(),
            "encoders": self.available_encoders,
            "presets": self.get_available_presets(),
            "queue": q,
            "history": self.list_history()[:20],
        }

    def list_history(self) -> List[Dict[str, Any]]:
        if not self.history_path.exists():
            return []
        try:
            return json.loads(self.history_path.read_text(encoding="utf-8"))
        except Exception:
            return []

    def _append_history(self, entry: Dict[str, Any]) -> None:
        hist = self.list_history()
        hist.insert(0, entry)
        self.history_path.write_text(json.dumps(hist[:100], indent=2), encoding="utf-8")

    # ------------------------------------------------------------------
    # Fast Parallel Video Metadata Probe & Candidate Scanner
    # ------------------------------------------------------------------
    def _probe_video(self, path: Path) -> Optional[Dict[str, Any]]:
        if not self.ffprobe.exists():
            return None
        try:
            size = path.stat().st_size
            proc = subprocess.run(
                [
                    str(self.ffprobe),
                    "-v", "error",
                    "-select_streams", "v:0",
                    "-show_entries", "stream=codec_name,width,height:format=duration,bit_rate",
                    "-of", "json",
                    str(path),
                ],
                capture_output=True,
                text=True,
                timeout=15,
                **popen_no_window_kwargs(),
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                return None
            data = json.loads(proc.stdout)
            streams = data.get("streams") or []
            fmt = data.get("format") or {}
            if not streams:
                return None
            st = streams[0]
            duration = float(fmt.get("duration") or 0)
            bit_rate = int(fmt.get("bit_rate") or 0)
            if bit_rate <= 0 and duration > 0:
                bit_rate = int((size * 8) / duration)
            mbps = round(bit_rate / 1_000_000, 2) if bit_rate else 0.0
            return {
                "path": str(path),
                "name": path.name,
                "size_bytes": size,
                "size_human": _format_size(size),
                "codec": str(st.get("codec_name", "unknown")).lower(),
                "width": int(st.get("width") or 0),
                "height": int(st.get("height") or 0),
                "duration": round(duration, 1),
                "mbps": mbps,
            }
        except Exception:
            return None

    def scan_candidates(
        self,
        libraries: Optional[List[str]] = None,
        preset_id: str = "hevc_amf_balanced",
        min_size_mb: int = 300,
        hevc_over_mbps: float = 8.0,
        max_results: int = 120,
        log_cb: Optional[Callable[[str], None]] = None,
    ) -> Dict[str, Any]:
        selected = libraries or ["movies", "tv", "anime"]
        preset = next((p for p in self.get_available_presets() if p["id"] == preset_id), None)
        est_ratio = float(preset["est_ratio"]) if preset else 0.52
        min_bytes = max(50, int(min_size_mb)) * 1024 * 1024
        _, active_paths = self.media.get_active_qbittorrent_paths()

        video_files: List[Tuple[str, Path]] = []
        for lib_key in selected:
            lib_cfg = self.config.get("media_libraries", {}).get(lib_key)
            if not lib_cfg:
                continue
            root = Path(expand_path(lib_cfg["path"]))
            if not root.exists():
                continue
            for dirpath, dirnames, filenames in os.walk(root):
                dp = Path(dirpath)
                dirnames[:] = [d for d in dirnames if d != "_Subtitles Archive" and not d.endswith(".trickplay")]
                if self.media._is_active_download(dp, active_paths):
                    dirnames[:] = []
                    continue
                for fn in filenames:
                    if fn.startswith(("00_lg_canary_", ".00_lg_canary_")) or ".lg_compressing." in fn:
                        continue
                    fp = dp / fn
                    if fp.suffix.lower() not in self.video_exts:
                        continue
                    try:
                        if fp.stat().st_size < min_bytes:
                            continue
                    except Exception:
                        continue
                    if self.media._is_active_download(fp, active_paths):
                        continue
                    video_files.append((lib_key, fp))

        if log_cb:
            log_cb(f"Found {len(video_files)} video file(s) >= {min_size_mb} MB. Inspecting codecs & bitrates with ffprobe...")

        candidates: List[Dict[str, Any]] = []
        already_compact = 0

        def _worker(pair: Tuple[str, Path]) -> Optional[Tuple[str, Dict[str, Any]]]:
            lk, fp = pair
            info = self._probe_video(fp)
            return (lk, info) if info else None

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            done = 0
            for res in pool.map(_worker, video_files):
                done += 1
                if log_cb and done % 100 == 0:
                    log_cb(f"Probed {done} / {len(video_files)} files...")
                if not res:
                    continue
                lk, info = res
                codec = info["codec"]
                mbps = info["mbps"]
                is_modern = codec in ("hevc", "h265", "av1")

                reason = ""
                ratio = est_ratio
                if not is_modern:
                    reason = f"Legacy {codec.upper()} ({mbps} Mbps) -> shrinks cleanly to {(preset['codec'].upper() if preset else 'HEVC')}"
                elif codec in ("hevc", "h265") and mbps >= hevc_over_mbps:
                    reason = f"High-bitrate HEVC ({mbps} Mbps >= {hevc_over_mbps} Mbps)"
                    ratio = min(0.68, est_ratio + 0.14)
                else:
                    already_compact += 1
                    continue

                est_new = int(info["size_bytes"] * ratio)
                est_save = max(0, info["size_bytes"] - est_new)
                candidates.append({
                    **info,
                    "id": f"cmp-{uuid.uuid4().hex[:8]}",
                    "library": lk,
                    "resolution": f"{info['width']}x{info['height']}" if info["height"] else "?",
                    "est_new_bytes": est_new,
                    "est_save_bytes": est_save,
                    "est_save_human": _format_size(est_save),
                    "reason": reason,
                })

        candidates.sort(key=lambda x: x["est_save_bytes"], reverse=True)
        total_est_save = sum(c["est_save_bytes"] for c in candidates)
        top = candidates[:max_results]

        report = {
            "id": f"compress-scan-{datetime.now().strftime('%Y%m%d-%H%M%S')}",
            "scanned_at": _now_iso(),
            "preset_id": preset_id,
            "libraries": selected,
            "total_probed": len(video_files),
            "already_compact": already_compact,
            "total_candidates": len(candidates),
            "shown_candidates": len(top),
            "total_est_save_bytes": total_est_save,
            "total_est_save_human": _format_size(total_est_save),
            "candidates": top,
        }
        (self.reports_dir / f"{report['id']}.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        return report

    # ------------------------------------------------------------------
    # Safe Compression Queue Execution
    # ------------------------------------------------------------------
    def start_compression_queue(
        self,
        file_paths: List[str],
        preset_id: str = "hevc_amf_balanced",
        replace_mode: str = "recycle",
    ) -> Dict[str, Any]:
        if not self.ffmpeg_path:
            return {"ok": False, "error": "FFmpeg executable not found."}
        preset = next((p for p in self.get_available_presets() if p["id"] == preset_id), None)
        if not preset:
            return {"ok": False, "error": f"Preset not available on this hardware: {preset_id}"}
        if not file_paths:
            return {"ok": False, "error": "No files selected to compress."}

        with self._lock:
            if self._queue_state["running"]:
                return {"ok": False, "error": "A compression queue is already running. Stop it first."}
            self._cancel_event.clear()
            jid = f"cmpq-{datetime.now().strftime('%H%M%S')}"
            self._queue_state = {
                "running": True,
                "job_id": jid,
                "preset": preset["name"],
                "replace_mode": replace_mode,
                "total_files": len(file_paths),
                "completed_files": 0,
                "skipped_files": 0,
                "failed_files": 0,
                "current_file": "",
                "current_pct": 0.0,
                "current_speed": "",
                "total_saved_bytes": 0,
                "total_saved_human": "0 B",
                "logs": [f"[{datetime.now().strftime('%H:%M:%S')}] Starting compression queue ({len(file_paths)} file(s), preset: {preset['name']})..."],
                "results": [],
            }

        threading.Thread(
            target=self._run_queue_worker,
            args=(list(file_paths), preset, replace_mode),
            daemon=True,
        ).start()
        return {"ok": True, "job_id": jid}

    def stop_queue(self) -> Dict[str, Any]:
        self._cancel_event.set()
        proc = self._current_proc
        if proc and proc.poll() is None:
            try:
                proc.terminate()
            except Exception:
                pass
        self._log("Stop requested — cancelling current encode and cleaning temporary file...")
        return {"ok": True, "message": "Stopping compression queue..."}

    def _log(self, msg: str) -> None:
        with self._lock:
            self._queue_state["logs"].append(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}")
            self._queue_state["logs"] = self._queue_state["logs"][-120:]

    def _encode_single(self, src: Path, tmp_out: Path, preset: Dict[str, Any], duration: float, map_all: bool = True) -> Tuple[bool, str]:
        map_args = ["-map", "0"] if map_all else ["-map", "0:v:0", "-map", "0:a?", "-map", "0:s?", "-map", "0:t?"]
        cmd = [
            str(self.ffmpeg_path),
            "-y",
            "-hide_banner",
            "-loglevel", "error",
            "-i", str(src),
            *map_args,
            *preset["v_args"],
            "-c:a", "copy",
            "-c:s", "copy",
            "-c:t", "copy",
            "-max_muxing_queue_size", "4096",
            "-progress", "pipe:1",
            str(tmp_out),
        ]
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                **popen_no_window_kwargs(),
            )
            self._current_proc = proc
            if proc.stdout:
                for line in proc.stdout:
                    if self._cancel_event.is_set():
                        proc.terminate()
                        break
                    line = line.strip()
                    if line.startswith("out_time_us=") and duration > 0:
                        try:
                            us = int(line.split("=", 1)[1])
                            pct = min(99.9, max(0.0, (us / 1_000_000.0) / duration * 100.0))
                            with self._lock:
                                self._queue_state["current_pct"] = round(pct, 1)
                        except Exception:
                            pass
                    elif line.startswith("speed="):
                        with self._lock:
                            self._queue_state["current_speed"] = line.split("=", 1)[1].strip()
            _, stderr_text = proc.communicate(timeout=30)
            self._current_proc = None
            if self._cancel_event.is_set():
                return False, "Cancelled by user"
            if proc.returncode != 0:
                return False, (stderr_text or f"FFmpeg exited with code {proc.returncode}").strip()[:300]
            return True, "OK"
        except Exception as exc:
            self._current_proc = None
            return False, str(exc)

    def _run_queue_worker(self, file_paths: List[str], preset: Dict[str, Any], replace_mode: str) -> None:
        _, active_paths = self.media.get_active_qbittorrent_paths()

        for fp_str in file_paths:
            if self._cancel_event.is_set():
                break
            src = Path(fp_str)
            with self._lock:
                self._queue_state["current_file"] = src.name
                self._queue_state["current_pct"] = 0.0
                self._queue_state["current_speed"] = ""

            if not src.exists():
                self._record_result(src.name, "failed", 0, "File no longer exists")
                continue
            if self.media._is_active_download(src, active_paths):
                self._record_result(src.name, "skipped", 0, "Skipped active qBittorrent download")
                continue

            orig_info = self._probe_video(src)
            if not orig_info:
                self._record_result(src.name, "failed", 0, "ffprobe could not read source video")
                continue

            orig_bytes = orig_info["size_bytes"]
            duration = orig_info["duration"]
            tmp_out = src.parent / f"{src.stem}.lg_compressing.mkv"
            final_out = src.parent / f"{src.stem}.mkv"

            self._log(f"Compressing {src.name} ({_format_size(orig_bytes)}, {orig_info['codec'].upper()} {orig_info['mbps']} Mbps)...")
            t0 = time.time()
            ok, err = self._encode_single(src, tmp_out, preset, duration, map_all=True)
            if not ok and not self._cancel_event.is_set():
                # Retry cleanly mapping only video/audio/subtitles/attachments (handles rare AVI/MP4 data tracks)
                self._log(f"  Retrying {src.name} with clean stream map (preserving video, all audio, subtitles & fonts)...")
                tmp_out.unlink(missing_ok=True)
                ok, err = self._encode_single(src, tmp_out, preset, duration, map_all=False)

            if self._cancel_event.is_set():
                tmp_out.unlink(missing_ok=True)
                self._log("Queue stopped cleanly; partial temp file removed.")
                break

            if not ok or not tmp_out.exists():
                tmp_out.unlink(missing_ok=True)
                self._record_result(src.name, "failed", 0, f"Encode failed: {err}")
                continue

            # Verify compressed output with ffprobe!
            new_info = self._probe_video(tmp_out)
            if not new_info:
                tmp_out.unlink(missing_ok=True)
                self._record_result(src.name, "failed", 0, "Safety discard: ffprobe verification failed on compressed output")
                continue

            if duration > 30 and abs(new_info["duration"] - duration) > max(10.0, duration * 0.05):
                tmp_out.unlink(missing_ok=True)
                self._record_result(
                    src.name, "failed", 0,
                    f"Safety discard: duration mismatch (orig {duration}s vs new {new_info['duration']}s)",
                )
                continue

            new_bytes = new_info["size_bytes"]
            saved = orig_bytes - new_bytes
            pct_saved = (saved / orig_bytes * 100.0) if orig_bytes else 0.0

            # >=10% size savings guard
            if pct_saved < 10.0:
                tmp_out.unlink(missing_ok=True)
                self._record_result(
                    src.name, "skipped", 0,
                    f"Kept original (would only save {pct_saved:.1f}%; threshold is 10%)",
                )
                continue

            # Safe replacement
            try:
                if replace_mode == "recycle":
                    rec_ok, rec_msg = send_to_recycle_bin(src)
                    if not rec_ok:
                        tmp_out.unlink(missing_ok=True)
                        self._record_result(src.name, "failed", 0, f"Could not recycle original: {rec_msg}")
                        continue
                else:
                    src.unlink()

                shutil.move(str(tmp_out), str(final_out))
                elapsed = round(time.time() - t0, 1)
                msg = (
                    f"{_format_size(orig_bytes)} -> {_format_size(new_bytes)} "
                    f"(saved {_format_size(saved)} / {pct_saved:.1f}% in {elapsed}s)"
                )
                self._record_result(final_out.name, "completed", saved, msg)
                self._append_history({
                    "compressed_at": _now_iso(),
                    "file": str(final_out),
                    "preset": preset["id"],
                    "orig_bytes": orig_bytes,
                    "new_bytes": new_bytes,
                    "saved_bytes": saved,
                    "saved_human": _format_size(saved),
                    "pct_saved": round(pct_saved, 1),
                    "replace_mode": replace_mode,
                })
            except Exception as exc:
                self._record_result(src.name, "failed", 0, f"Swap error: {exc}")

        with self._lock:
            self._queue_state["running"] = False
            self._queue_state["current_file"] = ""
            self._queue_state["current_pct"] = 100.0 if not self._cancel_event.is_set() else 0.0
            self._queue_state["current_speed"] = ""
        self._log(f"Compression queue finished. Total space saved: {self._queue_state['total_saved_human']}.")

    def _record_result(self, name: str, status: str, saved_bytes: int, message: str) -> None:
        with self._lock:
            if status == "completed":
                self._queue_state["completed_files"] += 1
                self._queue_state["total_saved_bytes"] += saved_bytes
                self._queue_state["total_saved_human"] = _format_size(self._queue_state["total_saved_bytes"])
            elif status == "skipped":
                self._queue_state["skipped_files"] += 1
            else:
                self._queue_state["failed_files"] += 1
            self._queue_state["results"].insert(0, {
                "name": name,
                "status": status,
                "saved_human": _format_size(saved_bytes),
                "message": message,
                "time": datetime.now().strftime("%H:%M:%S"),
            })
        self._log(f"[{status.upper()}] {name}: {message}")
