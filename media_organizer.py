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

import concurrent.futures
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

from platform_utils import (
    IS_MACOS,
    IS_WINDOWS,
    expand_path,
    find_binary,
    is_same_or_subpath,
    popen_no_window_kwargs,
)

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

JUNK_EXTS = {
    ".txt", ".nfo", ".url", ".lnk", ".sfv", ".md5", ".sha1", ".nzb",
    ".torrent", ".diz", ".htm", ".html", ".db", ".ini", ".exe", ".bat", ".scr",
}

JUNK_DIR_NAMES = {"sample", "samples", "proof", "screens", "screenshots"}

PROMO_IMAGE_RE = re.compile(r"(?i)^(www\.|yts|rarbg|torrent|tgx|etrg|galaxy|psa|kickass|1337x)")
SAMPLE_VIDEO_RE = re.compile(r"(?i)(?:^|[\s._\-\(\[])(sample|rarbg\.com|etrg)(?:$|[\s._\-\)\]])")
MULTI_EP_RE = re.compile(r"(?i)S\d{1,2}\s*E\d{1,3}(?:-\s*E?\d{1,3}|\s*[-~]\s*E\d{1,3})")
EPISODE_SE_RE = re.compile(r"(?i)(?:\bS(\d{1,2})\s*E(\d{1,3})(?![\d.])|\b(\d{1,2})x(\d{2,3})(?![\d.]))")
EPISODE_NUM_ONLY_RE = re.compile(r"(?i)(?:(?:\s-\s|\bE|\bEP\.?\s*|\bEpisode\s+)(\d{1,3})(?![\d.])(?:\b|[\s._\-\[\(]))")
SPECIAL_TAG_RE = re.compile(r"(?i)(\bS00\b|\bOVA\b|\bSpecials?\b|\bExtras?\b|\bFeaturettes?\b|\bNCOP\b|\bNCED\b|\bSP\b|\bE\d+\.\d+\b|\b\d+\.5\b)")
DUP_COPY_SUFFIX_RE = re.compile(r"\s*\(\d+\)\s*$")
TRAILING_INDEX_RE = re.compile(r"\s*-\s*0\d{2}$")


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
        movies_root = expand_path(config.get("media_libraries", {}).get("movies", {}).get("path", ""))
        default_sub_archive = str(Path(movies_root) / "_Subtitles Archive") if movies_root else str(self.reports_dir / "_Subtitles Archive")
        self.subtitle_archive = Path(
            expand_path(config.get("media_libraries", {}).get("movies", {}).get("subtitle_archive_path", default_sub_archive))
        )

    def _detect_ffprobe(self, config: Dict[str, Any]) -> Path:
        candidates: List[str] = []
        cfg_fp = config.get("ffprobe_path", "").strip()
        if cfg_fp:
            candidates.append(cfg_fp)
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
        s_path = str(path)
        return any(is_same_or_subpath(s_path, ap) for ap in active_paths)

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
                **popen_no_window_kwargs(),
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
    # Smart Duplicate Detection & Quality Ranking (ffprobe-powered)
    # ------------------------------------------------------------------
    def _is_sample_video(self, fpath: Path, size_bytes: int) -> Tuple[bool, str]:
        parent_low = fpath.parent.name.lower()
        in_sample_dir = parent_low in ("sample", "samples")
        name_is_sample = bool(SAMPLE_VIDEO_RE.search(fpath.stem))
        if not in_sample_dir and not name_is_sample:
            return False, ""
        # Safety check: never treat a large full-length movie/episode (> 180 MB) as a sample
        if size_bytes > 180 * 1024 * 1024:
            return False, ""
        # Double-confirm duration via ffprobe if available (< 4 minutes)
        if self.ffprobe.exists():
            try:
                proc = subprocess.run(
                    [str(self.ffprobe), "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", str(fpath)],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    **popen_no_window_kwargs(),
                )
                dur = float((proc.stdout or "").strip().splitlines()[0]) if proc.stdout.strip() else 0.0
                if dur > 240.0:
                    return False, ""
                return True, f"Sample clip ({int(dur)}s, {_format_size(size_bytes)})"
            except Exception:
                pass
        return True, f"Sample clip ({_format_size(size_bytes)})"

    def _normalize_title_key(self, raw: str) -> str:
        cleaned = TRAILING_INDEX_RE.sub("", raw)
        title, _ = self._heuristic_clean_title(cleaned)
        # Keep alphanumerics so sequel numbers (1, 2, 3, ii, iii) stay distinct
        norm = re.sub(r"[^a-z0-9]+", " ", title.lower()).strip()
        norm = re.sub(r"^(the|a|an)\s+", "", norm).strip()
        return norm

    def _movie_dup_key(self, fpath: Path, root: Path) -> Optional[Tuple[str, str]]:
        # Use video stem unless stem is generic, then parent folder
        raw = fpath.stem
        if len(raw) < 4 and fpath.parent != root:
            raw = fpath.parent.name
        key = self._normalize_title_key(raw)
        if len(key) < 3:
            return None
        ym = YEAR_RE.search(fpath.stem) or (YEAR_RE.search(fpath.parent.name) if fpath.parent != root else None)
        year = ym.group(1) if ym else ""
        return (key, year)

    def _episode_dup_key(self, fpath: Path, root: Path) -> Optional[Tuple[str, int, int]]:
        if SPECIAL_TAG_RE.search(fpath.name) or SPECIAL_TAG_RE.search(fpath.parent.name):
            return None
        # Skip multi-episode combined files (e.g., S11E23-E24) so they never collide with single episodes
        if MULTI_EP_RE.search(fpath.name):
            return None
        # Determine top-level show folder under root
        try:
            rel = fpath.relative_to(root)
            top_name = rel.parts[0] if len(rel.parts) > 1 else fpath.stem
        except Exception:
            top_name = fpath.parent.name
        show_key = self._normalize_title_key(top_name)
        if len(show_key) < 2:
            return None

        m = EPISODE_SE_RE.search(fpath.name)
        if m:
            s_num = int(m.group(1) or m.group(3))
            e_num = int(m.group(2) or m.group(4))
            if s_num == 0:
                return None
            return (show_key, s_num, e_num)

        # Never fall back to loose number matching if filename already has an S##E## pattern
        if re.search(r"(?i)\bS\d{1,2}\s*E\d{1,3}", fpath.name):
            return None

        # Fallback: Season folder + episode number in filename
        sm = SEASON_NUM_RE.search(fpath.parent.name) or SEASON_NUM_RE.search(top_name)
        em = EPISODE_NUM_ONLY_RE.search(fpath.stem)
        if sm and em:
            s_str = next((g for g in sm.groups() if g), None)
            if s_str:
                s_num = int(s_str)
                e_num = int(em.group(1))
                if s_num > 0 and 0 < e_num < 500:
                    return (show_key, s_num, e_num)
        return None

    def _score_video_quality(self, fpath: Path, lib_key: str) -> Dict[str, Any]:
        """Probes video/audio/subtitle streams and computes a transparent quality score."""
        size = _dir_size(fpath)
        height = 0
        vcodec = ""
        pix_fmt = ""
        audio_langs: Set[str] = set()
        max_channels = 0
        audio_codecs: Set[str] = set()
        sub_count = 0

        if self.ffprobe.exists():
            try:
                proc = subprocess.run(
                    [
                        str(self.ffprobe),
                        "-v", "error",
                        "-show_entries", "stream=codec_type,codec_name,height,pix_fmt,channels:stream_tags=language",
                        "-of", "json",
                        str(fpath),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    **popen_no_window_kwargs(),
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    data = json.loads(proc.stdout)
                    for st in data.get("streams") or []:
                        ctype = st.get("codec_type", "")
                        cname = str(st.get("codec_name", "")).lower()
                        lang = str((st.get("tags") or {}).get("language", "")).lower()
                        if ctype == "video" and not vcodec:
                            vcodec = cname
                            height = int(st.get("height") or 0)
                            pix_fmt = str(st.get("pix_fmt", "")).lower()
                        elif ctype == "audio":
                            if lang:
                                audio_langs.add(lang)
                            ch = int(st.get("channels") or 0)
                            if ch > max_channels:
                                max_channels = ch
                            if cname:
                                audio_codecs.add(cname)
                        elif ctype == "subtitle":
                            sub_count += 1
            except Exception:
                pass

        # Check matching external subtitles
        ext_subs = 0
        try:
            for sib in fpath.parent.iterdir():
                if sib.is_file() and sib.suffix.lower() in self.sub_exts and sib.stem.startswith(fpath.stem):
                    ext_subs += 1
        except Exception:
            pass
        total_subs = sub_count + ext_subs

        score = 0
        tags: List[str] = []

        # 1. Resolution
        if height >= 2000:
            score += 420
            tags.append("2160p 4K")
        elif height >= 1000:
            score += 320
            tags.append("1080p")
        elif height >= 680:
            score += 210
            tags.append("720p")
        elif height > 0:
            score += 100
            tags.append(f"{height}p")

        # 2. Codec & bit depth
        if vcodec in ("hevc", "h265", "av1"):
            score += 35
            tags.append(vcodec.upper() + (" 10-bit" if "10" in pix_fmt else ""))
        elif vcodec == "h264":
            score += 25
            tags.append("H.264")
        elif vcodec:
            score -= 15
            tags.append(vcodec.upper())

        # 3. Audio languages & Dual Audio (huge priority for Anime!)
        has_eng = any(l.startswith("en") for l in audio_langs)
        has_jpn = any(l.startswith("jp") or l.startswith("ja") for l in audio_langs)
        full_text = f"{fpath.parent.name} {fpath.name}".lower()
        is_dual = (has_eng and has_jpn) or ("dual" in full_text and "audio" in full_text)
        if is_dual and lib_key == "anime":
            score += 130
            tags.append("Dual Audio")
        elif has_eng:
            score += 75
            tags.append("ENG Audio")
        elif len(audio_langs) > 1:
            score += 50
            tags.append("Multi-Audio")

        if max_channels >= 6:
            score += 35
            tags.append("5.1+" if max_channels == 6 else "7.1")

        # 4. Subtitles
        if total_subs > 0:
            score += 40
            tags.append(f"{total_subs} sub(s)")

        # 5. Source & edition cues
        if "uncensored" in full_text:
            score += 120
            tags.append("Uncensored")
        if any(k in full_text for k in ("remux", "bluray", "blu-ray", "bdrip")):
            score += 50
            tags.append("BluRay")
        elif any(k in full_text for k in ("web-dl", "webdl", "webrip")):
            score += 35
            tags.append("WEB")
        elif any(k in full_text for k in ("dvdscr", "hdcam", "camrip", "telesync", "tsrip", "line")):
            score -= 160
            tags.append("Low-Source CAM/Line")

        # 6. Already cleanly organized & clean filename tie-breakers
        if SEASON_DIR_RE.match(fpath.parent.name) or "collections" in str(fpath.parent).lower():
            score += 15
        if not DUP_COPY_SUFFIX_RE.search(fpath.stem):
            score += 8

        # 7. Healthy file size tie-breaker (bounded 0-40 points so bloated 480p never beats crisp 1080p HEVC)
        score += min(40, int(size / (250 * 1024 * 1024)))
        tags.append(_format_size(size))

        return {
            "path": fpath,
            "size": size,
            "score": score,
            "summary": " | ".join(tags),
        }

    def _find_duplicates_in_library(
        self,
        lib_key: str,
        root: Path,
        playable_videos: List[Path],
        actions: List[Dict[str, Any]],
        stats: Dict[str, Any],
        log_cb: Optional[Callable[[str], None]] = None,
    ) -> Set[str]:
        """Groups duplicate movies or TV/anime episodes, ranks quality via ffprobe, and proposes deleting inferior copies."""
        groups: Dict[Any, List[Path]] = {}
        if lib_key == "movies":
            by_title_only: Dict[str, List[Tuple[str, Path]]] = {}
            for vp in playable_videos:
                mk = self._movie_dup_key(vp, root)
                if not mk:
                    continue
                title_k, yr = mk
                by_title_only.setdefault(title_k, []).append((yr, vp))

            for title_k, entries in by_title_only.items():
                if len(entries) < 2:
                    continue
                # Distinct non-empty years (e.g. Dune 1984 vs Dune 2021) stay separate;
                # yearless copy merges with the single known year if only 1 distinct year exists.
                distinct_years = {y for y, _ in entries if y}
                if len(distinct_years) <= 1:
                    groups[(title_k, next(iter(distinct_years), ""))] = [p for _, p in entries]
                else:
                    for y, p in entries:
                        if y:
                            groups.setdefault((title_k, y), []).append(p)
        else:
            for vp in playable_videos:
                ek = self._episode_dup_key(vp, root)
                if ek:
                    groups.setdefault(ek, []).append(vp)

        dup_groups = {k: v for k, v in groups.items() if len(v) > 1}
        flagged_paths: Set[str] = set()
        if not dup_groups:
            return flagged_paths

        if log_cb:
            log_cb(f"Comparing {len(dup_groups)} duplicate group(s) in {lib_key} with parallel ffprobe to keep the best quality copy...")

        # Parallelize ffprobe scoring across all duplicate candidates for ~5x speed
        all_dup_paths = [p for paths in dup_groups.values() for p in paths]
        score_map: Dict[Path, Dict[str, Any]] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            for item in pool.map(lambda p: self._score_video_quality(p, lib_key), all_dup_paths):
                score_map[item["path"]] = item

        for gkey, paths in dup_groups.items():
            scored = [score_map[p] for p in paths if p in score_map]
            scored.sort(key=lambda x: (x["score"], x["size"]), reverse=True)
            winner = scored[0]
            losers = scored[1:]

            for loser in losers:
                lp: Path = loser["path"]
                sz = loser["size"]
                stats["duplicates_found"] += 1
                stats["estimated_reclaim_bytes"] += sz
                flagged_paths.add(os.path.normcase(str(lp)))
                actions.append({
                    "id": f"act-{uuid.uuid4().hex[:8]}",
                    "library": lib_key,
                    "type": "DELETE_DUPLICATE",
                    "source": str(lp),
                    "destination": "",
                    "keep_winner": str(winner["path"]),
                    "size_bytes": sz,
                    "size_human": _format_size(sz),
                    "reason": (
                        f"Inferior duplicate ({loser['summary']}) — "
                        f"KEEPING BETTER COPY: {winner['path'].name} ({winner['summary']})"
                    ),
                    "ai_used": False,
                    "checked_default": True,
                })
        return flagged_paths

    # ------------------------------------------------------------------
    # Build Dry-Run Preview Plan (100% Read-Only!)
    # ------------------------------------------------------------------
    def build_preview_plan(
        self,
        libraries: Optional[List[str]] = None,
        deep_ffprobe: bool = False,
        use_ai: bool = True,
        find_duplicates: bool = True,
        clean_junk: bool = True,
        organize_folders: bool = True,
        log_cb: Optional[Callable[[str], None]] = None,
    ) -> Dict[str, Any]:
        selected = libraries or ["movies", "tv", "anime"]
        started = _now_iso()
        qbit_online, active_paths = self.get_active_qbittorrent_paths()
        ai_online = use_ai and self.ai.get_status().get("model_installed", False)

        if log_cb:
            q_msg = f"{len(active_paths)} active download path(s) protected" if qbit_online else "qBittorrent not running"
            opts = [
                lbl for flag, lbl in [
                    (find_duplicates, "Duplicates"),
                    (clean_junk, "Samples & Trash"),
                    (organize_folders, "Organize"),
                    (deep_ffprobe, "Deep ffprobe"),
                ] if flag
            ]
            log_cb(f"Starting read-only preview ({', '.join(selected)}) | Modes: {', '.join(opts)} | {q_msg} | AI: {self.ai.model if ai_online else 'Heuristic'}")

        actions: List[Dict[str, Any]] = []
        stats = {
            "videos_checked": 0,
            "videos_playable": 0,
            "corrupt_found": 0,
            "duplicates_found": 0,
            "samples_found": 0,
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

            playable_videos: List[Path] = []

            # 1. Walk for protected counts, samples, extra .txt/junk, .part, empty dirs, and playability
            for dirpath, dirnames, filenames in os.walk(root):
                dp = Path(dirpath)
                if dp.name == "_Subtitles Archive":
                    dirnames[:] = []
                    continue
                if self._is_active_download(dp, active_paths):
                    stats["skipped_active_downloads"] += 1
                    dirnames[:] = []
                    continue

                # Check empty .trickplay / Sample / Proof / Screens trash folders
                if clean_junk:
                    for d in list(dirnames):
                        sub = dp / d
                        dlow = d.lower()
                        if dlow in JUNK_DIR_NAMES:
                            sz = _dir_size(sub)
                            # Only flag entire folder if it doesn't contain a full-size video (>180MB)
                            has_real_vid = any(
                                p.is_file() and p.suffix.lower() in self.video_exts and _dir_size(p) > 180 * 1024 * 1024
                                for p in sub.rglob("*")
                            )
                            if not has_real_vid:
                                stats["samples_found"] += 1
                                stats["estimated_reclaim_bytes"] += sz
                                actions.append({
                                    "id": f"act-{uuid.uuid4().hex[:8]}",
                                    "library": lib_key,
                                    "type": "DELETE_SAMPLE",
                                    "source": str(sub),
                                    "destination": "",
                                    "size_bytes": sz,
                                    "size_human": _format_size(sz),
                                    "reason": f"Sample/extra trash folder ('{d}')",
                                    "ai_used": False,
                                    "checked_default": True,
                                })
                                dirnames.remove(d)
                                continue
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
                    if fname.startswith(("00_lg_canary_", ".00_lg_canary_")) or ".lg_compressing." in fname:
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
                    if clean_junk and (ext in {".part", ".!qb"} or fname.lower().endswith(".mp4.part") or fname.lower().endswith(".mkv.part")):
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

                    # ALL extra .txt, .nfo, .url, .torrent, .sfv, .db, .ini, promo tracker images, etc.
                    if clean_junk and (
                        ext in JUNK_EXTS
                        or (ext in self.artwork_exts and PROMO_IMAGE_RE.search(fname))
                    ):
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
                            "reason": f"Extra non-media trash ({ext})",
                            "ai_used": False,
                            "checked_default": True,
                        })
                        continue

                    # Video playability & sample check
                    if ext in self.video_exts:
                        stats["videos_checked"] += 1
                        sz = _dir_size(fpath)

                        if clean_junk:
                            is_samp, samp_reason = self._is_sample_video(fpath, sz)
                            if is_samp:
                                stats["samples_found"] += 1
                                stats["estimated_reclaim_bytes"] += sz
                                actions.append({
                                    "id": f"act-{uuid.uuid4().hex[:8]}",
                                    "library": lib_key,
                                    "type": "DELETE_SAMPLE",
                                    "source": str(fpath),
                                    "destination": "",
                                    "size_bytes": sz,
                                    "size_human": _format_size(sz),
                                    "reason": samp_reason,
                                    "ai_used": False,
                                    "checked_default": True,
                                })
                                continue

                        need_probe = deep_ffprobe or (sz < 10 * 1024 * 1024)
                        playable, detail = self.check_video_playable(fpath, run_ffprobe=need_probe)
                        if not playable:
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
                        playable_videos.append(fpath)

            # 2. Smart Duplicate Detection & Best-Quality Selection
            if find_duplicates and playable_videos:
                self._find_duplicates_in_library(
                    lib_key=lib_key,
                    root=root,
                    playable_videos=playable_videos,
                    actions=actions,
                    stats=stats,
                    log_cb=log_cb,
                )

            # 3. Organization proposals (Top-level items in library)
            if organize_folders:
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
                if act_type in ("DELETE_JUNK", "DELETE_CORRUPT", "DELETE_SAMPLE", "DELETE_DUPLICATE"):
                    # Extra safety check for duplicates: confirm the winning better copy still exists!
                    if act_type == "DELETE_DUPLICATE":
                        winner = act.get("keep_winner", "")
                        if not winner or not Path(winner).exists():
                            results.append({
                                "id": act["id"],
                                "ok": False,
                                "message": f"Safety stop: kept winner no longer exists ({winner})",
                            })
                            continue

                    subtitles_archived += self._backup_protected_files_before_delete(src)
                    sz = _dir_size(src)
                    parent_dir = src.parent
                    if src.is_dir():
                        shutil.rmtree(str(src))
                    else:
                        src.unlink()
                    reclaimed_bytes += sz

                    # Clean up orphaned empty folder left behind after removing duplicate/sample/corrupt
                    try:
                        lib_roots = {
                            os.path.normcase(os.path.abspath(lib.get("path", "")))
                            for lib in self.config.get("media_libraries", {}).values()
                            if lib.get("path")
                        }
                        if parent_dir.exists() and os.path.normcase(os.path.abspath(str(parent_dir))) not in lib_roots:
                            rem = [x for x in parent_dir.iterdir() if not x.name.startswith(("00_lg_canary_", ".00_lg_canary_"))]
                            if not rem:
                                parent_dir.rmdir()
                    except Exception:
                        pass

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

                    if norm_dst != norm_src and is_same_or_subpath(str(dst_dir), str(src)):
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
