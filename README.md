# Local Guardian AI — Media Hub Maintenance, Verification & Security Suite

**Local Guardian AI** is a **100% offline cross-platform utility (Windows, macOS & Linux) and local web dashboard** built specifically for **media hub maintenance, video playability verification, duplicate/trash cleanup, FFmpeg compression, library organization (Ampchor / Jellyfin / VLC), and security auditing** — powered by **Ollama** (local LLMs), **Microsoft Defender / ClamAV**, and **`ffmpeg` / `ffprobe`**, with zero third-party Python dependencies.

---

## Purpose

Running a self-hosted home media hub (such as **Jellyfin**, **Plex**, or **VLC** libraries across multi-terabyte drives) creates two recurring maintenance challenges:

1. **Media Integrity & Organization**: Incomplete `.part` downloads, zero-filled/corrupt video files that refuse to play, inconsistent folder naming, ungrouped movie franchises, misplaced non-video archives (like `.cbz` comics/manga), and risk of accidentally deleting external subtitle or audio tracks during cleanup.
2. **Media Hub Security**: Verifying that incoming folders and media drives stay free of disguised executables (such as double-extension `.mkv.exe` files), hidden scripts, or unwanted Windows startup persistence entries.

**Local Guardian AI** solves both locally on `127.0.0.1` using a strict **Preview & 1-Click Approve** workflow — nothing is deleted, moved, or quarantined until you review and confirm it.

---

## Key Features

### 1. Media Hub Maintenance & Playability Verification (`media_organizer.py`)
- **Video Playability Verification**: Runs fast 16-byte null-header detection plus **`ffprobe`** video-stream verification to identify genuinely corrupt/unplayable files (safely skipping locked/in-use files so healthy media is never misflagged).
- **Active Transfer Protection**: Queries local qBittorrent WebUI (if running) and automatically skips active/incomplete transfers.
- **Strict Subtitle, Audio & Font Safeguards**: Hard-blocks deletion of subtitle files (`.srt`, `.ass`, `.ssa`, `.sub`, `.idx`, `.vtt`, `.sup`, `.mks`), external audio tracks (`.mka`, `.flac`, `.aac`, `.ac3`, `.dts`, `.opus`, etc.), and embedded fonts (`.ttf`, `.otf`), archiving them automatically if a parent junk folder is cleaned.
- **Jellyfin-Ready Organization & Collections**:
  - **Movies**: Organizes loose files and messy folders into `<Movie Title (Year)>` or `Collections\<Franchise> Collection` while keeping matching artwork (`.jpg`/`.png`) and `.trickplay` assets together.
  - **TV & Anime**: Groups seasons into `<Series Name (Year)>\Season 01`, `Season 02`, `Specials`, and relocates misplaced `.cbz`/`.cbr`/`.epub` manga/comic archives into a dedicated reading folder.
- **Junk Cleanup**: Detects abandoned `.part`/`.!qB` files, empty `.trickplay` directories, and stray `.nfo`/`.url`/`Read Me.txt` spam.
- **1-Click Undo History**: Logs every approved move batch to `reports/media_history.json` so any organization batch can be rolled back with one click.

### 1B. Hardware-Accelerated Media Compressor (`media_compressor.py`)
- **Auto-Detects FFmpeg & Hardware Encoders**: Automatically finds FFmpeg/FFprobe (Ampchor, Jellyfin, Homebrew, or `PATH`) and enables GPU/CPU presets (`hevc_amf` for AMD, `hevc_videotoolbox` for Apple Silicon/macOS, `hevc_nvenc` for NVIDIA, `hevc_qsv` for Intel, `hevc_vaapi` for Linux, `libx265`, and `libsvtav1` for max-savings AV1).
- **Smart Space-Hog Scanner**: Parallel `ffprobe` scan identifies bloated H.264, AVI, MPEG-4, and high-bitrate files sorted by largest estimated GB savings (skipping already-compact HEVC/AV1 files and active qBittorrent transfers).
- **Lossless Stream Preservation**: Copies **all** audio tracks (Dual Audio), embedded subtitles, fonts, and chapters untouched (`-map 0 -c:a copy -c:s copy -c:t copy`).
- **Safe Verification & Savings Guard**: Encodes to a temporary `.lg_compressing.mkv` first, verifies playability and duration with `ffprobe`, discards the encode if <10% space was saved, and lets you choose between moving verified originals to your OS Recycle Bin / Trash or deleting immediately.

### 2. Local Guardian Shield & Auto-Updating Threat Policies (`threat_intel.py`, `security_scanner.py`, `realtime_shield.py`, `scan_file_cli.py`)
- **Pre-Scan Threat Policy Auto-Updater**: Automatically refreshes a local SQLite Threat Intelligence Database (`threat_db/policies.sqlite`) before every scan from live open-source feeds:
  - **50,000+ Malware SHA-256 hashes** (`romainmarcoux/malicious-hash`)
  - **16,000+ High-Confidence Malicious & Botnet C2 IPs** (`IPsum Level 3+` & `Abuse.ch Feodo Tracker`)
  - **2,000+ Active Online Malware Domains** (`Malware-Filter URLhaus Online`)
  - **Behavioral Policy Rules** (`policies/detection_rules.json` — Encoded PowerShell, LOLBins, Defender tampering, ransomware shadow-copy deletion, credential dumping)
  - **Custom Allowlist & Blocklist** management directly from the dashboard
- **Real-Time Folder Shield & Ransomware Canary Tripwire** (`realtime_shield.py`, `ransomware_canary.py`):
  - Places hidden, Jellyfin-safe decoy files (`00_lg_canary_*`) across Downloads, Documents, Desktop, and configured media libraries and checks their SHA-256 integrity every **1.5 seconds**.
  - If ransomware modifies, encrypts, or renames any canary (e.g. `.locked`), immediately fires a **Critical Windows notification**, snapshots unsigned running suspect processes with **1-Click Freeze/Kill** controls, supports an optional **Auto-Suspend Emergency Brake** (`NtSuspendProcess`), includes a **Safe Ransomware Drill** button, and displays Windows **Controlled Folder Access** status.
  - Continuously monitors watched folders for newly dropped suspicious executables/scripts in **Alert & Hold** mode.
- **File Explorer Right-Click Integration**: Adds `"Scan with Local Guardian AI"` (`HKCU` user-scope, no Admin required) so you can scan any file on demand with policy matching, Microsoft Defender, and local AI triage.
- **Live Network C2 Connection Audit**: Checks active outbound TCP connections against the freshly updated malicious/botnet C2 IP blocklist.
- **Microsoft Defender Integration**: Updates Defender signatures and triggers Quick, Full, or Single-File Defender scans via `MpCmdRun.exe`.
- **Safe Quarantine Vault**: Never modifies protected Windows system directories. Approved threats are moved into `quarantine/` with a `.quarantined` suffix (neutralized) and full **1-Click Restore** (including backed-up startup registry keys) or permanent delete.

### 3. Unified Status Dropdowns & Extensible Media Hub Services (`services_manager.py`)
- **Unified Header Status Dropdowns**: Every top-bar status pill (Local AI model switcher, Streaming Service, Guardian Shield, Microsoft Defender, and qBittorrent) combines a live colored status dot with a clickable action & selector dropdown.
- **Built-In & Custom Services**: Auto-detects **Ampchor** and **Jellyfin** out of the box (live running state, active local ports, Web UI reachability, auto-allowlisting in Guardian Shield), and lets any user add custom services (Plex, Emby, Kodi, Navidrome, Sonarr, etc.) via **+ Add Custom Service** right from the header dropdown or **Media Hub Services** tab.
- Provides 1-click **Launch**, **Open Web UI**, copy-ready Guardian-verified library paths, and an offline **AI Channel & Playlist Builder** using your real Movies, TV, and Anime collections.

### 4. 100% Offline Local AI Engine (`ai_engine.py`)
- Connects strictly to your local **Ollama** instance (`http://127.0.0.1:11434`) — zero cloud APIs or external data uploads.
- Supports **Qwen 3 / Qwen 3.8 / Qwen 2.5** models (default: `huihui_ai/qwen3-abliterated:8b`) with fast non-thinking JSON mode (`think: false`) for structured file classification and plain-English security triage.
- Includes a live **Model Switcher** dropdown in the dashboard header and an offline **Ask Local AI** chat tab.

---

## Requirements

- **Windows 10/11**, **macOS**, or **Linux**
- **Python 3.10+**
- **`pywebview`** (`pip install -r requirements.txt`) for the **standalone native desktop GUI window** (zero Chrome/Edge browser chrome & zero visible CLI window — uses WebView2 on Windows, WKWebView on macOS, WebKit on Linux; falls back cleanly to browser mode if omitted)
- **Ollama** installed locally with at least one model pulled (e.g., `ollama pull huihui_ai/qwen3-abliterated:8b` or `ollama pull qwen2.5:7b`)
- **`ffmpeg` & `ffprobe`** *(included with Ampchor, Jellyfin, Homebrew `brew install ffmpeg`, or Linux `apt install ffmpeg`)* for playability verification, duplicate quality ranking, and video compression
- **Native AV Engine**: **Microsoft Defender** *(built into Windows)* or optional **ClamAV** (`brew install clamav` / `apt install clamav`) on macOS & Linux

---

## Quick Start

1. **Clone the repository**
   ```bash
   git clone https://github.com/jonathonrutherford72-code/local-guardian-ai.git
   cd local-guardian-ai
   ```

2. **Install the native desktop GUI runtime**
   ```bash
   pip install -r requirements.txt
   ```

3. **Pull a local Ollama model**
   ```bash
   ollama pull huihui_ai/qwen3-abliterated:8b
   ```

4. **Launch the standalone Desktop App** *(automatically creates an OS-native `config.json` on first run — no browser or terminal window needed)*
   - **Windows**: Double-click `LocalGuardianAI.pyw` or `launch_dashboard.bat` *(runs silently via `pythonw.exe`)*
   - **macOS / Linux**:
     ```bash
     chmod +x launch_dashboard.sh
     ./launch_dashboard.sh
     ```
   *(Pass `--web` to either launcher or run `python server.py` if you prefer opening `http://127.0.0.1:8765` in a browser.)*

---

## Project Structure

```text
├── desktop_app.py        # Standalone native desktop GUI (WebView2 / WKWebView / WebKit, dark title bar, native file picker)
├── LocalGuardianAI.pyw   # Windowless Windows launcher (opens native GUI via pythonw.exe with zero console)
├── requirements.txt      # Native desktop GUI dependency (pywebview>=6.0)
├── platform_utils.py     # Cross-platform OS abstraction (Windows, macOS, Linux notifications, Trash, signals, mounts)
├── ai_engine.py          # Local Ollama HTTP client (JSON triage, naming, offline chat, live AI activity)
├── threat_intel.py       # Auto-updating local SQLite Threat DB (69k+ hashes/IPs/domains + allow/blocklist)
├── security_scanner.py   # Defender / ClamAV CLI integration, threat hunter, persistence & C2 network audit, quarantine
├── realtime_shield.py    # Real-Time Folder Shield (Alert & Hold) + native desktop notifications
├── ransomware_canary.py  # 1.5s hidden Ransomware Canary Tripwire, safe drill, & process freeze/kill
├── scan_file_cli.py      # File Manager right-click scanner CLI (Windows HKCU & Linux .desktop)
├── media_organizer.py    # Playability check, smart duplicate quality ranker, sample/trash cleaner, organizer & undo
├── media_compressor.py   # FFmpeg GPU/CPU compressor (AMF, VideoToolbox, NVENC, QSV, VA-API, x265, SVT-AV1)
├── services_manager.py   # Extensible Media Hub & companion services manager (Ampchor, Jellyfin, custom apps)
├── server.py             # Stdlib ThreadingHTTPServer REST API + background job runner (127.0.0.1:8765)
├── policies/
│   └── detection_rules.json  # Updatable behavioral detection rules (LG-001 to LG-010)
├── static/
│   ├── index.html        # Dark-mode local web dashboard with unified status dropdowns & pop-out activity bar
│   ├── logo.png          # Custom Local Guardian AI brand emblem
│   └── favicon.ico       # Multi-resolution app, taskbar & browser icon
├── launch_dashboard.bat  # One-click Windows launcher (starts Ollama + dashboard)
├── launch_dashboard.sh   # One-click macOS & Linux launcher (starts Ollama + dashboard)
├── config.example.json   # Portable template config (auto-adapted into gitignored config.json on first run)
├── .gitignore            # Keeps personal config.json, threat_db/, quarantine/, and reports/ out of Git
└── LICENSE               # MIT License
```

---

## Safety & Privacy Design

- **Localhost-Only**: Binds strictly to `127.0.0.1:8765` and talks only to local Ollama (`127.0.0.1:11434`).
- **Preview-First**: Media scans and security audits are read-only until you select items and click **Approve**.
- **Reversible**: Quarantined files/startup entries can be restored from the Quarantine Vault, and media organization batches can be undone with 1 click.
- **No Personal Data Tracked**: `config.json`, `quarantine/`, and `reports/` are excluded via `.gitignore`.
