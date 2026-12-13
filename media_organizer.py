"""
Media Library Cleaner & Organizer for Local Guardian AI.

Designed for local media hub maintenance and playability verification:
  - Checks qBittorrent for active/incomplete transfers and automatically skips them
  - Verifies video playability via 16-byte null-header check + ffprobe.exe
  - Strictly safeguards all subtitles (.srt/.ass/.sub/...), external audio (.mka/.flac/...),
    and font (.ttf/.otf) files — never deletes them (archives if parent folder is cleaned)
  - Relocates misplaced manga/comics (.cbz/.cbr/.epub) out of Anime into a dedicated Manga folder
  - Uses local Ollama LLM (with regex fallback) to organize Jellyfin/VLC libraries:
      * Movies: <MoviesRoot>\\<Movie (Year)> or <MoviesRoot>\\Collections\\<Franchise> Collection
      * TV:     <TVRoot>\\<Show Name (Year)>\\Season 01 / Season 02 / Specials
      * Anime:  <AnimeRoot>\\<Anime Name (Year)>\\Season 01 / Season 02 / Specials
  - Preview-first: builds a detailed Dry-Run Plan; only executes user-approved actions
  - Undo support: logs every move batch to reports/media_history.json for 1-click rollback
"""

import json
import os
import re
import shutil
import subprocess
import urllib.request
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

RELEASE_NOISE_RE = re.compile(
    r"(?i)(\b(2160p|1080p|720p|480p|4k|uhd|bluray|bdrip|brrip|web-?dl|webrip|dvdrip|hdtv|remux|"
    r"x264|x265|h\.?264|h\.?265|hevc|av1|10bit|10-bit|aac|ac3|eac3|ddp?5\.?1|ddp?2\.?0|dts|atmos|"
    r"truehd|flac|opus|dual[\s._-]?audio|multi[\s._-]?subs?|complete|repack|proper|extended|uncensored|"
    r"yts|tgx|galaxytv|neonoir|ember|judas|asakura|bone|flux|psa|rmteam|subsplus|trix|yameii)\b|"
    r"^\[[^\]]+\])"
)

CLEAN_SERIES_DIR_RE = re.compile(r"^[^\[\]]+\(\d{4}\)$")
SEASON_DIR_RE = re.compile(r"(?i)^(season\s*\d+|specials|extras|featurettes|ovas?)$")
SEASON_NUM_RE = re.compile(r"(?i)(?:\bS(\d{1,2})(?:E\d{1,3})?\b|\bSeason\s*(\d{1,2})\b|\b(\d)(?:st|nd|rd|th)\s+Season\b)")
YEAR_RE = re.compile(r"(?:^|[\s._(\[])((?:19|20)\d{2})(?:$|[\s._)\]])")
ILLEGAL_WIN_CHARS_RE = re.compile(r'[<>:"/\\|?*]')

JUNK_TEXT_PATTERNS = (
    re.compile(r"(?i)^read\s*me\.txt$"),
    re.compile(r"(?i)downloaded\s+from.*\.txt$"),
    re.compile(r"(?i)^\[tgx\].*\.txt$"),
    re.compile(r"(?i)^yts.*\.txt$"),
    re.compile(r"(?i)^torrent.*\.txt$"),
)


def _now_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _sanitize_win_name(name: str) -> str:
    cleaned = ILLEGAL_WIN_CHARS_RE.sub("", name or "")
    cleaned = re.sub(r"\s+", " ", cleaned).strip(" .")
    return cleaned


def _format_size(num_bytes: int) -> str:
    if num_bytes >= 1024 ** 3:
        return f"{num_bytes / (1024 ** 3):.2f} GB"
    if num_bytes >= 1024 ** 2:
        return f"{num_bytes / (1024 ** 2):.1f} MB"
    if num_bytes >= 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes} B"


def _dir_size(path: Path) -> int:
    total = 0
    if path.is_file():
        try:
            return path.stat().st_size
        except Exception:
            return 0
    for root, _, files in os.walk(path):
        for f in files:
            try:
                total += (Path(root) / f).stat().st_size
            except Exception:
                pass
    return total


class MediaOrganizer:
    def __init__(self, config: Dict[str, Any], ai_engine: Any):
        self.config = config
        self.ai = ai_engine
        self.ffprobe = self._detect_ffprobe(config)
        self.qbit_api = config.get("qbittorrent_api", "http://127.0.0.1:8080/api/v2/torrents/info")
        self.sub_exts: Set[str] = {e.lower() for e in config.get("protected_subtitle_exts", [])}
        self.audio_exts: Set[str] = {e.lower() for e in config.get("protected_audio_exts", [])}
        self.font_exts: Set[str] = {e.lower() for e in config.get("protected_font_exts", [])}
        self.protected_exts: Set[str] = self.sub_exts | self.audio_exts | self.font_exts
        self.video_exts: Set[str] = {e.lower() for e in config.get("video_exts", [])}
        self.manga_exts: Set[str] = {e.lower() for e in config.get("manga_exts", [])}
        self.artwork_exts: Set[str] = {e.lower() for e in config.get("artwork_exts", [])}
        self.reports_dir = Path(config["reports_dir"])
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.history_path = self.reports_dir / "media_history.json"
        movies_root = config.get("media_libraries", {}).get("movies", {}).get("path", "")
        default_sub_archive = str(Path(movies_root) / "_Subtitles Archive") if movies_root else str(self.reports_dir / "_Subtitles Archive")
        self.subtitle_archive = Path(
            config.get("media_libraries", {}).get("movies", {}).get("subtitle_archive_path", default_sub_archive)
        )

    def _detect_ffprobe(self, config: Dict[str, Any]) -> Path:
        candidates = []
        cfg_fp = config.get("ffprobe_path", "").strip()
        if cfg_fp:
            candidates.append(Path(os.path.expandvars(cfg_fp)))
        local_app = os.environ.get("LOCALAPPDATA", "")
        if local_app:
            candidates.append(Path(local_app) / "Programs" / "Ampchor" / "resources" / "ffmpeg-libs" / "win32" / "bin" / "ffprobe.exe")
        candidates.append(Path(r"C:\Program Files\Jellyfin\Server\ffprobe.exe"))
        which_fp = shutil.which("ffprobe")
        if which_fp:
            candidates.append(Path(which_fp))
        for c in candidates:
            if c.exists() and c.is_file():
                return c
        return Path(os.path.expandvars(cfg_fp or r"C:\Program Files\Jellyfin\Server\ffprobe.exe"))

    # ------------------------------------------------------------------
    # Safety Checks: qBittorrent, Playability (Null-Header + ffprobe)
    # ------------------------------------------------------------------
    def get_active_qbittorrent_paths(self) -> Tuple[bool, List[str]]:
        """Returns (qbit_reachable, list_of_normalized_active_download_paths).
        Only protects each active torrent's specific content_path (never an entire library root)."""
        try:
            req = urllib.request.Request(self.qbit_api, method="GET")
            with urllib.request.urlopen(req, timeout=2) as resp:
                torrents = json.loads(resp.read().decode("utf-8", errors="replace"))
            library_roots = {
                os.path.normcase(os.path.abspath(lib.get("path", "")))
                for lib in self.config.get("media_libraries", {}).values()
                if lib.get("path")
            }
            active: List[str] = []
            for t in torrents:
                if float(t.get("progress", 1.0)) < 1.0:
                    val = t.get("content_path") or ""
                    if not val and t.get("save_path") and t.get("name"):
                        val = os.path.join(t["save_path"], t["name"])
                    if val:
                        norm = os.path.normcase(os.path.abspath(val))
                        # Never block an entire top-level library root
                        if norm not in library_roots and len(norm) > 3:
                            active.append(norm)
            return True, active
        except Exception:
            return False, []

    def _is_active_download(self, path: Path, active_paths: List[str]) -> bool:
        if not active_paths:
            return False
        norm = os.path.normcase(os.path.abspath(str(path)))
        return any(norm == ap or norm.startswith(ap + "\\") for ap in active_paths)

    def check_video_playable(self, video_path: Path, run_ffprobe: bool = True) -> Tuple[bool, str]:
        """Fast 16-byte null-header check followed by Jellyfin ffprobe verification.
        Safety rule: NEVER flag a locked or permission-denied file as corrupt."""
        try:
            size = video_path.stat().st_size
            if size < 1024:
                return False, f"Tiny/empty file ({size} bytes)"
            with open(video_path, "rb") as f:
                header = f.read(16)
            if len(header) < 16 or all(b == 0 for b in header):
                return False, "Null-header corrupt file (first 16 bytes are 0x00)"
        except PermissionError:
            return True, "Skipped (file in use or permission restricted)"
        except OSError as exc:
            return True, f"Skipped (temporarily unreadable: {exc})"
        except Exception as exc:
            return True, f"Skipped (check error: {exc})"

        if not run_ffprobe or not self.ffprobe.exists():
            return True, "Header OK"

        try:
            proc = subprocess.run(
                [
                    str(self.ffprobe),
                    "-v", "error",
                    "-select_streams", "v:0",
                    "-show_entries", "stream=codec_name",
                    "-of", "csv=p=0",
                    str(video_path),
                ],
                capture_output=True,
                text=True,
                timeout=20,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            stderr_low = (proc.stderr or "").lower()
            if "permission denied" in stderr_low or "access is denied" in stderr_low:
                return True, "Skipped (ffprobe permission restricted)"
            if proc.returncode != 0 or not proc.stdout.strip():
                return False, "ffprobe failed to decode a valid video stream"
            return True, f"Playable ({proc.stdout.strip().splitlines()[0]})"
        except subprocess.TimeoutExpired:
            return True, "ffprobe timed out (kept safely)"
        except Exception as exc:
            return True, f"ffprobe check skipped ({exc})"

    # ------------------------------------------------------------------
    # Heuristic + Local AI Naming
    # ------------------------------------------------------------------
    def _heuristic_clean_title(self, raw_name: str) -> Tuple[str, str]:
        name = Path(raw_name).stem if Path(raw_name).suffix.lower() in self.video_exts else raw_name
        # Strip leading release group tags like [Judas] or [EMBER]
        name = re.sub(r"^\[[^\]]+\]\s*", "", name)
        # Extract year if present
        ym = YEAR_RE.search(name)
        year = ym.group(1) if ym else ""
        # Cut off at release noise or season markers
        cut = re.split(
            r"(?i)(?:\bS\d{1,2}(?:E\d{1,3})?\b|\bSeason\s*\d+|\b2160p\b|\b1080p\b|\b720p\b|\bWEB-?DL\b|\bWEBRip\b|\bBluRay\b|\bBDRip\b|\bCOMPLETE\b|\bDVDRip\b)",
            name,
            maxsplit=1,
        )[0]
        cut = re.sub(r"[\._]+", " ", cut)
        cut = re.sub(r"\[[^\]]*\]", "", cut)
        cut = re.sub(r"\(\d{4}\)", "", cut)
        if year:
            cut = re.sub(rf"\b{year}\b", "", cut)
        cut = _sanitize_win_name(cut).strip(" -_")
        return (cut or _sanitize_win_name(raw_name)), year

    def _heuristic_season_folder(self, raw_name: str, sample_files: List[str]) -> str:
        # Check folder name first, then sample files
        for text in [raw_name] + sample_files[:4]:
            if re.search(r"(?i)\b(ova|specials?|ncop|nced|movie)\b", text) and not re.search(r"(?i)\bS0?[1-9]", text):
                return "Specials"
            m = SEASON_NUM_RE.search(text)
            if m:
                num = next((g for g in m.groups() if g), None)
                if num:
                    return f"Season {int(num):02d}"
        return "Season 01"

    def _needs_organization_series(self, item: Path) -> bool:
        if item.is_file():
            return item.suffix.lower() in self.video_exts
        name = item.name
        if name.startswith("_"):
            return False
        # Already matches "Show Name (2024)" and has clean Season/Specials subfolders?
        if CLEAN_SERIES_DIR_RE.match(name) and not RELEASE_NOISE_RE.search(name):
            children = list(item.iterdir())
            loose_vids = [c for c in children if c.is_file() and c.suffix.lower() in self.video_exts]
            if not loose_vids:
                return False
        return True

    def _needs_organization_movie(self, item: Path, existing_collections: List[str]) -> bool:
        if item.name in ("Collections", "_Subtitles Archive"):
            return False
        if item.name.endswith(".trickplay"):
            return False
        if item.is_file():
            return item.suffix.lower() in self.video_exts
        # Folder with release noise or matching a franchise prefix
        if RELEASE_NOISE_RE.search(item.name):
            return True
        lower = item.name.lower()
        for col in existing_collections:
            base = re.sub(r"(?i)\s*collection$", "", col).strip().lower()
            if len(base) >= 4 and base in lower:
                return True
        return False

    def _collect_associated_loose_files(self, video_file: Path) -> List[Path]:
        """Finds matching artwork, subtitles, audio, and trickplay folder for a loose movie file."""
        stem = video_file.stem
        parent = video_file.parent
        matches = [video_file]
        for sibling in parent.iterdir():
            if sibling == video_file:
                continue
            sname = sibling.name
            if sname == f"{stem}.trickplay" or (sname.startswith(stem) and sibling.suffix.lower() in (self.protected_exts | self.artwork_exts)):
                matches.append(sibling)
        return matches

    # ------------------------------------------------------------------
    # Build Dry-Run Preview Plan (100% Read-Only!)
    # ------------------------------------------------------------------
    def build_preview_plan(
        self,
        libraries: Optional[List[str]] = None,
        deep_ffprobe: bool = False,
        use_ai: bool = True,
        log_cb: Optional[Callable[[str], None]] = None,
    ) -> Dict[str, Any]:
        selected = libraries or ["movies", "tv", "anime"]
        started = _now_iso()
        qbit_online, active_paths = self.get_active_qbittorrent_paths()
        ai_online = use_ai and self.ai.get_status().get("model_installed", False)

        if log_cb:
            q_msg = f"{len(active_paths)} active download path(s) protected" if qbit_online else "qBittorrent not running"
            log_cb(f"Starting read-only media preview ({', '.join(selected)}) | {q_msg} | Local AI: {self.ai.model if ai_online else 'Heuristic'}")

        actions: List[Dict[str, Any]] = []
        stats = {
            "videos_checked": 0,
            "videos_playable": 0,
            "corrupt_found": 0,
            "junk_found": 0,
            "moves_proposed": 0,
            "manga_relocations": 0,
            "protected_subtitles_count": 0,
            "protected_audio_count": 0,
            "skipped_active_downloads": 0,
            "estimated_reclaim_bytes": 0,
        }

        for lib_key in selected:
            lib_cfg = self.config["media_libraries"].get(lib_key)
            if not lib_cfg:
                continue
            root = Path(lib_cfg["path"])
            if not root.exists():
                continue

            if log_cb:
                log_cb(f"Scanning {lib_cfg['label']}...")

            # 1. Walk for protected counts, junk, .part, empty .trickplay, and playability
            for dirpath, dirnames, filenames in os.walk(root):
                dp = Path(dirpath)
                if dp.name == "_Subtitles Archive":
                    dirnames[:] = []
                    continue
                if self._is_active_download(dp, active_paths):
                    stats["skipped_active_downloads"] += 1
                    dirnames[:] = []
                    continue

                # Check empty .trickplay directories
                for d in list(dirnames):
                    sub = dp / d
                    if d.endswith(".trickplay"):
                        try:
                            if not any(sub.iterdir()):
                                stats["junk_found"] += 1
                                actions.append({
                                    "id": f"act-{uuid.uuid4().hex[:8]}",
                                    "library": lib_key,
                                    "type": "DELETE_JUNK",
                                    "source": str(sub),
                                    "destination": "",
                                    "size_bytes": 0,
                                    "size_human": "0 B",
                                    "reason": "Empty Jellyfin .trickplay folder",
                                    "ai_used": False,
                                    "checked_default": True,
                                })
                        except Exception:
                            pass

                for fname in filenames:
                    if fname.startswith("00_lg_canary_"):
                        continue
                    fpath = dp / fname
                    ext = fpath.suffix.lower()

                    if ext in self.sub_exts:
                        stats["protected_subtitles_count"] += 1
                        continue
                    if ext in self.audio_exts:
                        stats["protected_audio_count"] += 1
                        continue
                    if ext in self.font_exts:
                        continue

                    if self._is_active_download(fpath, active_paths):
                        stats["skipped_active_downloads"] += 1
                        continue

                    # Abandoned .part / .!qB downloads
                    if ext in {".part", ".!qb"} or fname.lower().endswith(".mp4.part") or fname.lower().endswith(".mkv.part"):
                        sz = _dir_size(fpath)
                        stats["junk_found"] += 1
                        stats["estimated_reclaim_bytes"] += sz
                        actions.append({
                            "id": f"act-{uuid.uuid4().hex[:8]}",
                            "library": lib_key,
                            "type": "DELETE_JUNK",
                            "source": str(fpath),
                            "destination": "",
                            "size_bytes": sz,
                            "size_human": _format_size(sz),
                            "reason": "Incomplete/abandoned download (.part/.!qB) — unplayable in VLC & Jellyfin",
                            "ai_used": False,
                            "checked_default": True,
                        })
                        continue

                    # Torrent junk text / URL / NFO files
                    if ext in {".url", ".nfo"} or any(p.search(fname) for p in JUNK_TEXT_PATTERNS):
                        sz = _dir_size(fpath)
                        stats["junk_found"] += 1
                        stats["estimated_reclaim_bytes"] += sz
                        actions.append({
                            "id": f"act-{uuid.uuid4().hex[:8]}",
                            "library": lib_key,
                            "type": "DELETE_JUNK",
                            "source": str(fpath),
                            "destination": "",
                            "size_bytes": sz,
                            "size_human": _format_size(sz),
                            "reason": f"Torrent spam/metadata junk ({ext})",
                            "ai_used": False,
                            "checked_default": True,
                        })
                        continue

                    # Video playability check
                    if ext in self.video_exts:
                        stats["videos_checked"] += 1
                        # Always run fast 16-byte null-header check; run ffprobe if deep_ffprobe OR suspiciously small (<10MB)
                        sz = _dir_size(fpath)
                        need_probe = deep_ffprobe or (sz < 10 * 1024 * 1024)
                        playable, detail = self.check_video_playable(fpath, run_ffprobe=need_probe)
                        if not playable:
                            # Double confirm with ffprobe if not yet run
                            if not need_probe:
                                playable, detail = self.check_video_playable(fpath, run_ffprobe=True)
                            if not playable:
                                stats["corrupt_found"] += 1
                                stats["estimated_reclaim_bytes"] += sz
                                actions.append({
                                    "id": f"act-{uuid.uuid4().hex[:8]}",
                                    "library": lib_key,
                                    "type": "DELETE_CORRUPT",
                                    "source": str(fpath),
                                    "destination": "",
                                    "size_bytes": sz,
                                    "size_human": _format_size(sz),
                                    "reason": f"Unplayable/corrupt video: {detail}",
                                    "ai_used": False,
                                    "checked_default": True,
                                })
                                continue
                        stats["videos_playable"] += 1

            # 2. Organization proposals (Top-level items in library)
            self._plan_library_organization(
                lib_key=lib_key,
                root=root,
                lib_cfg=lib_cfg,
                active_paths=active_paths,
                ai_online=ai_online,
                actions=actions,
                stats=stats,
                log_cb=log_cb,
            )

        plan = {
            "id": f"media-{datetime.now().strftime('%Y%m%d-%H%M%S')}",
            "started_at": started,
            "finished_at": _now_iso(),
            "libraries": selected,
            "deep_ffprobe": deep_ffprobe,
            "ai_used": ai_online,
            "qbittorrent_active_protected": len(active_paths),
            "stats": {
                **stats,
                "estimated_reclaim_human": _format_size(stats["estimated_reclaim_bytes"]),
            },
            "actions": actions,
        }
        plan_path = self.reports_dir / f"{plan['id']}.json"
        plan_path.write_text(json.dumps(plan, indent=2), encoding="utf-8")
        return plan

    def _plan_library_organization(
        self,
        lib_key: str,
        root: Path,
        lib_cfg: Dict[str, Any],
        active_paths: List[str],
        ai_online: bool,
        actions: List[Dict[str, Any]],
        stats: Dict[str, Any],
        log_cb: Optional[Callable[[str], None]] = None,
    ) -> None:
        top_items = sorted(root.iterdir(), key=lambda p: p.name.lower())

        if lib_key == "movies":
            col_dir = Path(lib_cfg.get("collections_path", str(root / "Collections")))
            existing_collections = sorted([d.name for d in col_dir.iterdir() if d.is_dir()]) if col_dir.exists() else []
            existing_folders = [d.name for d in top_items if d.is_dir() and d.name not in ("Collections", "_Subtitles Archive")]

            ai_calls = 0
            for item in top_items:
                if self._is_active_download(item, active_paths):
                    continue
                if not self._needs_organization_movie(item, existing_collections):
                    continue

                sample_files = [item.name] if item.is_file() else [f.name for f in list(item.iterdir())[:5]]
                clean_title, year = self._heuristic_clean_title(item.name)
                collection = None
                used_ai = False
                reason = "Clean movie naming / folder organization"

                if ai_online and ai_calls < 20:
                    ai_calls += 1
                    if log_cb:
                        log_cb(f"{self.ai.model} classifying movie: {item.name}")
                    ai_res = self.ai.classify_media_item(
                        item_name=item.name,
                        library_type="movies",
                        sample_files=sample_files,
                        existing_folders=existing_folders,
                        existing_collections=existing_collections,
                    )
                    if ai_res and ai_res.get("clean_title"):
                        clean_title = _sanitize_win_name(str(ai_res["clean_title"]))
                        year = str(ai_res.get("year") or year).strip()
                        col_val = ai_res.get("collection")
                        if col_val and str(col_val).lower() not in ("null", "none", ""):
                            collection = _sanitize_win_name(str(col_val))
                            if not collection.lower().endswith("collection"):
                                collection += " Collection"
                        reason = str(ai_res.get("reason") or reason)
                        used_ai = True

                folder_label = f"{clean_title} ({year})" if year else clean_title
                if collection:
                    target_dir = col_dir / collection / folder_label
                    reason = f"Group into {collection}: {reason}"
                else:
                    target_dir = root / folder_label

                if os.path.normcase(str(target_dir)) == os.path.normcase(str(item)):
                    continue

                if item.is_file():
                    assoc = self._collect_associated_loose_files(item)
                    sz = sum(_dir_size(a) for a in assoc)
                    stats["moves_proposed"] += 1
                    actions.append({
                        "id": f"act-{uuid.uuid4().hex[:8]}",
                        "library": lib_key,
                        "type": "MOVE_LOOSE_GROUP",
                        "source": str(item),
                        "extra_sources": [str(a) for a in assoc if a != item],
                        "destination": str(target_dir),
                        "size_bytes": sz,
                        "size_human": _format_size(sz),
                        "reason": f"{reason} (+{len(assoc)-1} matching artwork/subtitle file(s) kept together)",
                        "ai_used": used_ai,
                        "checked_default": True,
                    })
                else:
                    sz = _dir_size(item)
                    stats["moves_proposed"] += 1
                    actions.append({
                        "id": f"act-{uuid.uuid4().hex[:8]}",
                        "library": lib_key,
                        "type": "MOVE_FOLDER",
                        "source": str(item),
                        "destination": str(target_dir),
                        "size_bytes": sz,
                        "size_human": _format_size(sz),
                        "reason": reason,
                        "ai_used": used_ai,
                        "checked_default": True,
                    })
        else:
            # TV or Anime series library
            existing_folders = [d.name for d in top_items if d.is_dir() and CLEAN_SERIES_DIR_RE.match(d.name)]
            manga_dir = Path(lib_cfg.get("manga_path", str(root.parent / "Manga")))
            ai_calls = 0

            # Group loose video files by cleaned series prefix so they move cleanly together
            loose_videos = [p for p in top_items if p.is_file() and p.suffix.lower() in self.video_exts and not self._is_active_download(p, active_paths)]
            loose_groups: Dict[str, List[Path]] = {}
            for lv in loose_videos:
                base_title, _ = self._heuristic_clean_title(lv.name)
                loose_groups.setdefault(base_title.lower(), []).append(lv)

            for _, files in loose_groups.items():
                rep = files[0]
                clean_title, year = self._heuristic_clean_title(rep.name)
                season = self._heuristic_season_folder(rep.name, [f.name for f in files])
                used_ai = False
                reason = f"Group {len(files)} loose episode(s) into Jellyfin season folder"

                if ai_online and ai_calls < 20:
                    ai_calls += 1
                    if log_cb:
                        log_cb(f"{self.ai.model} classifying loose {lib_key} episodes: {rep.name}")
                    ai_res = self.ai.classify_media_item(
                        item_name=rep.name,
                        library_type=lib_key,
                        sample_files=[f.name for f in files[:6]],
                        existing_folders=existing_folders,
                    )
                    if ai_res and ai_res.get("clean_series_name"):
                        clean_title = _sanitize_win_name(str(ai_res["clean_series_name"]))
                        year = str(ai_res.get("year") or year).strip()
                        sf = str(ai_res.get("season_folder") or season).strip()
                        if sf.upper() != "MULTI":
                            season = _sanitize_win_name(sf)
                        reason = str(ai_res.get("reason") or reason)
                        used_ai = True

                # Match existing organized series folder if same title
                matched_existing = next(
                    (ef for ef in existing_folders if ef.lower().startswith(clean_title.lower() + " (") or ef.lower() == clean_title.lower()),
                    None,
                )
                series_folder = matched_existing or (f"{clean_title} ({year})" if year else clean_title)
                target_dir = root / series_folder / season

                all_files: List[Path] = []
                for f in files:
                    all_files.extend(self._collect_associated_loose_files(f))
                uniq_files = list(dict.fromkeys(all_files))
                sz = sum(_dir_size(f) for f in uniq_files)
                stats["moves_proposed"] += 1
                actions.append({
                    "id": f"act-{uuid.uuid4().hex[:8]}",
                    "library": lib_key,
                    "type": "MOVE_LOOSE_GROUP",
                    "source": str(rep),
                    "extra_sources": [str(f) for f in uniq_files if f != rep],
                    "destination": str(target_dir),
                    "size_bytes": sz,
                    "size_human": _format_size(sz),
                    "reason": f"{reason} ({len(uniq_files)} file(s))",
                    "ai_used": used_ai,
                    "checked_default": True,
                })

            # Now inspect directories
            for item in top_items:
                if not item.is_dir() or self._is_active_download(item, active_paths):
                    continue
                if not self._needs_organization_series(item):
                    continue

                all_inner = [p for p in item.rglob("*") if p.is_file()]
                if not all_inner:
                    stats["junk_found"] += 1
                    actions.append({
                        "id": f"act-{uuid.uuid4().hex[:8]}",
                        "library": lib_key,
                        "type": "DELETE_JUNK",
                        "source": str(item),
                        "destination": "",
                        "size_bytes": 0,
                        "size_human": "0 B",
                        "reason": "Empty folder",
                        "ai_used": False,
                        "checked_default": True,
                    })
                    continue

                vid_files = [p for p in all_inner if p.suffix.lower() in self.video_exts]
                manga_files = [p for p in all_inner if p.suffix.lower() in self.manga_exts]

                # Relocate misplaced manga/comics (.cbz/.cbr/.epub) out of Anime library
                if lib_key == "anime" and manga_files and not vid_files:
                    sz = _dir_size(item)
                    stats["manga_relocations"] += 1
                    actions.append({
                        "id": f"act-{uuid.uuid4().hex[:8]}",
                        "library": lib_key,
                        "type": "RELOCATE_MANGA",
                        "source": str(item),
                        "destination": str(manga_dir / item.name),
                        "size_bytes": sz,
                        "size_human": _format_size(sz),
                        "reason": f"Digital manga ({len(manga_files)} archive file(s)) misplaced in Anime — relocate to {manga_dir}",
                        "ai_used": False,
                        "checked_default": True,
                    })
                    continue

                if not vid_files:
                    continue

                # Check if already has Season subfolders inside
                sub_dirs = [d for d in item.iterdir() if d.is_dir()]
                has_season_subdirs = any(SEASON_DIR_RE.match(d.name) for d in sub_dirs)

                clean_title, year = self._heuristic_clean_title(item.name)
                season = "MULTI" if has_season_subdirs else self._heuristic_season_folder(item.name, [v.name for v in vid_files])
                used_ai = False
                reason = "Organize into clean Jellyfin Show (Year)\\Season folder"

                if ai_online and ai_calls < 20:
                    ai_calls += 1
                    if log_cb:
                        log_cb(f"{self.ai.model} classifying {lib_key} folder: {item.name}")
                    ai_res = self.ai.classify_media_item(
                        item_name=item.name,
                        library_type=lib_key,
                        sample_files=[v.name for v in vid_files[:6]],
                        existing_folders=existing_folders,
                    )
                    if ai_res and ai_res.get("clean_series_name"):
                        clean_title = _sanitize_win_name(str(ai_res["clean_series_name"]))
                        year = str(ai_res.get("year") or year).strip()
                        if not has_season_subdirs:
                            sf = str(ai_res.get("season_folder") or season).strip()
                            if sf.upper() != "MULTI":
                                season = _sanitize_win_name(sf)
                        reason = str(ai_res.get("reason") or reason)
                        used_ai = True

                matched_existing = next(
                    (ef for ef in existing_folders if ef.lower().startswith(clean_title.lower() + " (") or ef.lower() == clean_title.lower()),
                    None,
                )
                series_folder = matched_existing or (f"{clean_title} ({year})" if year else clean_title)
                target_dir = (root / series_folder) if season == "MULTI" else (root / series_folder / season)

                if os.path.normcase(str(target_dir)) == os.path.normcase(str(item)):
                    continue

                sz = _dir_size(item)
                stats["moves_proposed"] += 1
                actions.append({
                    "id": f"act-{uuid.uuid4().hex[:8]}",
                    "library": lib_key,
                    "type": "MOVE_FOLDER",
                    "source": str(item),
                    "destination": str(target_dir),
                    "size_bytes": sz,
                    "size_human": _format_size(sz),
                    "reason": f"{reason} ({len(vid_files)} playable video(s))",
                    "ai_used": used_ai,
                    "checked_default": True,
                })

    # ------------------------------------------------------------------
    # Execute Approved Actions + Subtitle/Audio Safeguards + Undo Log
    # ------------------------------------------------------------------
    def _backup_protected_files_before_delete(self, target: Path) -> int:
        saved = 0
        if target.is_file():
            if target.suffix.lower() in self.protected_exts:
                raise PermissionError(f"SAFEGUARD BLOCKED deleting protected subtitle/audio/font file: {target}")
            return 0
        for p in target.rglob("*"):
            if p.is_file() and p.suffix.lower() in self.protected_exts:
                self.subtitle_archive.mkdir(parents=True, exist_ok=True)
                dest = self.subtitle_archive / p.name
                shutil.copy2(str(p), str(dest))
                saved += 1
        return saved

    def _merge_move_directory(self, src_dir: Path, dst_dir: Path, undo_records: List[Dict[str, str]]) -> None:
        dst_dir.mkdir(parents=True, exist_ok=True)
        for item in list(src_dir.iterdir()):
            target = dst_dir / item.name
            if item.is_dir():
                if target.exists():
                    self._merge_move_directory(item, target, undo_records)
                else:
                    shutil.move(str(item), str(target))
                    undo_records.append({"from": str(target), "to": str(item)})
            else:
                if not target.exists():
                    shutil.move(str(item), str(target))
                    undo_records.append({"from": str(target), "to": str(item)})
        # Remove empty source dir
        try:
            if src_dir.exists() and not any(src_dir.iterdir()):
                src_dir.rmdir()
        except Exception:
            pass

    def apply_plan_actions(self, plan_id: str, approved_action_ids: List[str]) -> Dict[str, Any]:
        plan_path = self.reports_dir / f"{plan_id}.json"
        if not plan_path.exists():
            return {"ok": False, "error": f"Preview plan not found: {plan_id}"}

        plan = json.loads(plan_path.read_text(encoding="utf-8"))
        approved_set = set(approved_action_ids)
        _, active_paths = self.get_active_qbittorrent_paths()

        results: List[Dict[str, Any]] = []
        undo_records: List[Dict[str, str]] = []
        reclaimed_bytes = 0
        subtitles_archived = 0

        for act in plan.get("actions", []):
            if act["id"] not in approved_set:
                continue
            src = Path(act["source"])
            act_type = act["type"]

            if not src.exists():
                results.append({"id": act["id"], "ok": False, "message": f"Source no longer exists: {src}"})
                continue
            if self._is_active_download(src, active_paths):
                results.append({"id": act["id"], "ok": False, "message": f"Skipped active qBittorrent transfer: {src}"})
                continue

            try:
                if act_type in ("DELETE_JUNK", "DELETE_CORRUPT"):
                    subtitles_archived += self._backup_protected_files_before_delete(src)
                    sz = _dir_size(src)
                    if src.is_dir():
                        shutil.rmtree(str(src))
                    else:
                        src.unlink()
                    reclaimed_bytes += sz
                    results.append({"id": act["id"], "ok": True, "message": f"Removed {src.name} ({_format_size(sz)})"})

                elif act_type == "MOVE_LOOSE_GROUP":
                    dst_dir = Path(act["destination"])
                    dst_dir.mkdir(parents=True, exist_ok=True)
                    sources = [src] + [Path(p) for p in act.get("extra_sources", [])]
                    moved_count = 0
                    for s in sources:
                        if not s.exists():
                            continue
                        dest_item = dst_dir / s.name
                        if not dest_item.exists():
                            shutil.move(str(s), str(dest_item))
                            undo_records.append({"from": str(dest_item), "to": str(s)})
                            moved_count += 1
                    results.append({"id": act["id"], "ok": True, "message": f"Moved {moved_count} file(s) -> {dst_dir}"})

                elif act_type in ("MOVE_FOLDER", "RELOCATE_MANGA"):
                    dst_dir = Path(act["destination"])
                    norm_src = os.path.normcase(os.path.abspath(str(src)))
                    norm_dst = os.path.normcase(os.path.abspath(str(dst_dir)))

                    if norm_dst.startswith(norm_src + "\\"):
                        # Moving loose files from a show folder into a Season subfolder inside itself
                        dst_dir.mkdir(parents=True, exist_ok=True)
                        moved_count = 0
                        for child in list(src.iterdir()):
                            if os.path.normcase(os.path.abspath(str(child))) == norm_dst:
                                continue
                            if child.is_dir() and SEASON_DIR_RE.match(child.name):
                                continue
                            target = dst_dir / child.name
                            if not target.exists():
                                shutil.move(str(child), str(target))
                                undo_records.append({"from": str(target), "to": str(child)})
                                moved_count += 1
                        results.append({"id": act["id"], "ok": True, "message": f"Moved {moved_count} item(s) -> {dst_dir}"})
                    elif not dst_dir.exists():
                        dst_dir.parent.mkdir(parents=True, exist_ok=True)
                        shutil.move(str(src), str(dst_dir))
                        undo_records.append({"from": str(dst_dir), "to": str(src)})
                        results.append({"id": act["id"], "ok": True, "message": f"Organized -> {dst_dir}"})
                    else:
                        self._merge_move_directory(src, dst_dir, undo_records)
                        results.append({"id": act["id"], "ok": True, "message": f"Merged into -> {dst_dir}"})

            except Exception as exc:
                results.append({"id": act["id"], "ok": False, "message": str(exc)})

        batch_id = f"batch-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
        if undo_records:
            history = json.loads(self.history_path.read_text(encoding="utf-8")) if self.history_path.exists() else []
            history.insert(0, {
                "batch_id": batch_id,
                "plan_id": plan_id,
                "applied_at": _now_iso(),
                "moves": undo_records,
                "undone": False,
            })
            self.history_path.write_text(json.dumps(history[:30], indent=2), encoding="utf-8")

        return {
            "ok": True,
            "batch_id": batch_id,
            "applied_count": sum(1 for r in results if r["ok"]),
            "failed_count": sum(1 for r in results if not r["ok"]),
            "reclaimed_human": _format_size(reclaimed_bytes),
            "subtitles_archived": subtitles_archived,
            "undoable_moves": len(undo_records),
            "results": results,
        }

    def list_move_history(self) -> List[Dict[str, Any]]:
        if not self.history_path.exists():
            return []
        try:
            return json.loads(self.history_path.read_text(encoding="utf-8"))
        except Exception:
            return []

    def undo_move_batch(self, batch_id: str) -> Dict[str, Any]:
        history = self.list_move_history()
        for batch in history:
            if batch.get("batch_id") != batch_id:
                continue
            if batch.get("undone"):
                return {"ok": False, "error": "This batch has already been undone."}
            restored = 0
            errors = []
            for rec in reversed(batch.get("moves", [])):
                cur = Path(rec["from"])
                orig = Path(rec["to"])
                if not cur.exists():
                    errors.append(f"Missing: {cur}")
                    continue
                try:
                    orig.parent.mkdir(parents=True, exist_ok=True)
                    shutil.move(str(cur), str(orig))
                    restored += 1
                    # Clean up empty parent folder created during move
                    try:
                        if cur.parent.exists() and not any(cur.parent.iterdir()):
                            cur.parent.rmdir()
                    except Exception:
                        pass
                except Exception as exc:
                    errors.append(str(exc))
            batch["undone"] = True
            batch["undone_at"] = _now_iso()
            self.history_path.write_text(json.dumps(history, indent=2), encoding="utf-8")
            return {"ok": True, "restored": restored, "errors": errors}
        return {"ok": False, "error": f"Move batch not found: {batch_id}"}
