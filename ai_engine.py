"""
Local AI Engine for Local Guardian AI.
Communicates 100% locally with Ollama (default: huihui_ai/qwen3-abliterated:8b) over 127.0.0.1:11434.
Provides structured JSON analysis for security findings and media organization,
plus free-form local chat and graceful fallback if Ollama is offline.
"""

import json
import os
import re
import subprocess
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from platform_utils import (
    IS_LINUX,
    IS_MACOS,
    IS_WINDOWS,
    OS_DISPLAY_NAME,
    find_binary,
    popen_no_window_kwargs,
)


class LocalAIEngine:
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.base_url = config.get("ollama_url", "http://127.0.0.1:11434").rstrip("/")
        self.model = config.get("ollama_model", "huihui_ai/qwen3-abliterated:8b")
        self._activity_lock = threading.Lock()
        self._busy = False
        self._current_task = ""
        self._task_started_ts: float = 0.0
        self._last_task = "Idle"
        self._last_finished_at = ""
        self._last_duration_sec: float = 0.0
        self._completed_calls = 0

    def get_activity(self) -> Dict[str, Any]:
        with self._activity_lock:
            elapsed = round(time.time() - self._task_started_ts, 1) if self._busy and self._task_started_ts else 0.0
            return {
                "busy": self._busy,
                "model": self.model,
                "current_task": self._current_task if self._busy else "",
                "elapsed_sec": elapsed,
                "last_task": self._last_task,
                "last_finished_at": self._last_finished_at,
                "last_duration_sec": self._last_duration_sec,
                "completed_calls": self._completed_calls,
            }

    def set_model(self, model_name: str) -> None:
        self.model = model_name
        self.config["ollama_model"] = model_name

    def _http_json(self, path: str, payload: Optional[Dict[str, Any]] = None, timeout: int = 60) -> Dict[str, Any]:
        url = f"{self.base_url}{path}"
        headers = {"Content-Type": "application/json"}
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data else "GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw)

    def get_status(self) -> Dict[str, Any]:
        try:
            tags = self._http_json("/api/tags", timeout=3)
            models = [m.get("name", "") for m in tags.get("models", [])]
            has_model = any(
                m == self.model or m.startswith(self.model + ":") or self.model.split(":")[0] == m.split(":")[0]
                for m in models
            )
            return {
                "online": True,
                "model": self.model,
                "model_installed": has_model,
                "available_models": models,
                "url": self.base_url,
            }
        except Exception as exc:
            return {
                "online": False,
                "model": self.model,
                "model_installed": False,
                "available_models": [],
                "url": self.base_url,
                "error": str(exc),
            }

    def ensure_ollama_running(self) -> bool:
        status = self.get_status()
        if status["online"]:
            return True
        if IS_WINDOWS:
            candidates = [
                str(Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Ollama" / "ollama.exe"),
                str(Path(os.environ.get("ProgramFiles", "")) / "Ollama" / "ollama.exe"),
            ]
        elif IS_MACOS:
            candidates = [
                "/Applications/Ollama.app/Contents/Resources/ollama",
                "/opt/homebrew/bin/ollama",
                "/usr/local/bin/ollama",
            ]
        else:
            candidates = [
                "/usr/local/bin/ollama",
                "/usr/bin/ollama",
                "~/.local/bin/ollama",
            ]
        found = find_binary(candidates, cli_name="ollama")
        exe = str(found) if found else "ollama"
        try:
            extra_kw = popen_no_window_kwargs()
            if not IS_WINDOWS:
                extra_kw["start_new_session"] = True
            subprocess.Popen(
                [exe, "serve"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                **extra_kw,
            )
            for _ in range(10):
                time.sleep(0.5)
                if self.get_status()["online"]:
                    return True
        except Exception:
            pass
        return False

    def generate(
        self,
        prompt: str,
        system: str = "",
        json_mode: bool = False,
        temperature: float = 0.1,
        timeout: int = 90,
        task_label: str = "Generating response",
    ) -> Optional[str]:
        payload: Dict[str, Any] = {
            "model": self.model,
            "prompt": prompt,
            "stream": False,
            "options": {
                "temperature": temperature,
                "num_ctx": 4096,
            },
        }
        if system:
            payload["system"] = system
        if json_mode:
            payload["format"] = "json"
            payload["think"] = False
        t0 = time.time()
        with self._activity_lock:
            self._busy = True
            self._current_task = task_label
            self._task_started_ts = t0
        try:
            res = self._http_json("/api/generate", payload=payload, timeout=timeout)
            text = res.get("response", "").strip()
            # Strip any residual <think>...</think> reasoning blocks if a model emits them
            text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()
            return text
        except Exception:
            return None
        finally:
            dur = round(time.time() - t0, 1)
            with self._activity_lock:
                self._busy = False
                self._current_task = ""
                self._task_started_ts = 0.0
                self._last_task = task_label
                self._last_finished_at = datetime.now().strftime("%H:%M:%S")
                self._last_duration_sec = dur
                self._completed_calls += 1

    def _parse_json_safe(self, text: Optional[str]) -> Optional[Dict[str, Any]]:
        if not text:
            return None
        try:
            return json.loads(text)
        except Exception:
            match = re.search(r"\{.*\}", text, re.DOTALL)
            if match:
                try:
                    return json.loads(match.group(0))
                except Exception:
                    return None
        return None

    def analyze_security_finding(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """Use local LLM to explain and rate a security finding in plain English."""
        system_prompt = (
            f"You are a careful local {OS_DISPLAY_NAME} cybersecurity analyst. "
            "Analyze the provided file, process, or startup item metadata and return ONLY valid JSON with keys: "
            "risk_level (one of: Critical, High, Medium, Low, Benign), "
            "verdict (short 3-7 word summary), "
            "explanation (1-2 plain-English sentences explaining why it is suspicious or likely safe), "
            "recommended_action (one of: Quarantine, Defender Remove, Disable Startup, Review Manually, Keep/Ignore). "
            "Be conservative: never tell the user to delete legitimate signed OS or well-known software. "
            "Treat unsigned executables, double-extension fakes (e.g. .mkv.exe or .mkv.sh), obfuscated scripts, or executables "
            "hiding inside Movies/TV/Anime folders as High or Critical."
        )
        compact = {
            "category": finding.get("category"),
            "name": finding.get("name"),
            "path": finding.get("path"),
            "reason": finding.get("reason"),
            "extension": finding.get("extension"),
            "size_bytes": finding.get("size_bytes"),
            "signature_status": finding.get("signature_status"),
            "signer": finding.get("signer"),
            "suspicious_indicators": finding.get("indicators", []),
            "snippet": (finding.get("snippet") or "")[:600],
        }
        raw = self.generate(
            prompt=f"Analyze this security finding:\n{json.dumps(compact, indent=2)}",
            system=system_prompt,
            json_mode=True,
            temperature=0.05,
            timeout=90,
            task_label=f"Security triage: {finding.get('name', 'item')}",
        )
        parsed = self._parse_json_safe(raw)
        if parsed and parsed.get("risk_level") in {"Critical", "High", "Medium", "Low", "Benign"}:
            rec = str(parsed.get("recommended_action", finding.get("default_action", "Review Manually")))
            if finding.get("action_type") == "quarantine_file" and rec == "Disable Startup":
                rec = "Quarantine"
            return {
                "ai_analyzed": True,
                "risk_level": parsed["risk_level"],
                "verdict": str(parsed.get("verdict", finding.get("reason", "Flagged item")))[:120],
                "explanation": str(parsed.get("explanation", ""))[:400],
                "recommended_action": rec,
            }

        # Deterministic fallback if Ollama is offline or unavailable
        return {
            "ai_analyzed": False,
            "risk_level": finding.get("base_risk", "Medium"),
            "verdict": finding.get("reason", "Suspicious item detected"),
            "explanation": finding.get("fallback_explanation", "Flagged by local heuristic security rules."),
            "recommended_action": finding.get("default_action", "Quarantine"),
        }

    def classify_media_item(
        self,
        item_name: str,
        library_type: str,
        sample_files: List[str],
        existing_folders: List[str],
        existing_collections: Optional[List[str]] = None,
    ) -> Optional[Dict[str, Any]]:
        """Use local Qwen 2.5 7B to classify messy movie/TV/anime release names into Jellyfin folders."""
        if library_type == "movies":
            system_prompt = (
                "You are a Jellyfin media library organizer. Given a messy movie folder or filename and a list of "
                "existing movie franchise Collections, return ONLY valid JSON with keys: "
                "clean_title (string, no illegal Windows filename chars like : * ? \" < > | / \\), "
                "year (4-digit string or empty string), "
                "collection (exact matching collection name from existing_collections if it clearly belongs to one, "
                "or a new '<Franchise> Collection' ONLY if clearly part of a multi-movie franchise, else null), "
                "confidence (float 0.0 to 1.0), "
                "reason (short string)."
            )
            payload = {
                "item_name": item_name,
                "sample_files": sample_files[:5],
                "existing_collections": (existing_collections or [])[:60],
            }
        else:
            system_prompt = (
                "You are a Jellyfin TV & Anime media library organizer. Given a messy folder or loose video filename, "
                "sample filenames inside it, and existing series folders, return ONLY valid JSON with keys: "
                "clean_series_name (string, English title if well-known, matching an existing_folders entry if same show, "
                "no illegal Windows chars : * ? \" < > | / \\), "
                "year (4-digit premiere year string or empty string), "
                "season_folder (string like 'Season 01', 'Season 02', 'Specials', or 'MULTI' if folder already contains multiple season subfolders), "
                "confidence (float 0.0 to 1.0), "
                "reason (short string). "
                "Keep spin-offs separate from the main series."
            )
            payload = {
                "library_type": library_type,
                "item_name": item_name,
                "sample_files": sample_files[:6],
                "existing_folders": existing_folders[:80],
            }

        raw = self.generate(
            prompt=f"Classify this media item for Jellyfin:\n{json.dumps(payload, indent=2)}",
            system=system_prompt,
            json_mode=True,
            temperature=0.05,
            timeout=90,
            task_label=f"Classifying {library_type}: {item_name[:48]}",
        )
        return self._parse_json_safe(raw)

    def chat(self, user_message: str, context_summary: str = "") -> Dict[str, Any]:
        system_prompt = (
            f"You are Local Guardian AI, a helpful, honest local {OS_DISPLAY_NAME} security and media library assistant "
            f"running completely offline on the user's computer via Ollama ({self.model}). "
            "Give concise, accurate, practical answers. Never recommend deleting critical OS system files. "
            "Remind the user that subtitles (.srt/.ass/.sub) and audio tracks are always protected."
        )
        prompt = user_message
        if context_summary:
            prompt = f"Current PC & Library Snapshot:\n{context_summary}\n\nUser question:\n{user_message}"
        reply = self.generate(
            prompt=prompt,
            system=system_prompt,
            json_mode=False,
            temperature=0.3,
            timeout=120,
            task_label="Answering Local AI chat",
        )
        if reply is None:
            return {
                "ok": False,
                "reply": "Local Ollama AI is currently offline. Click 'Start Local AI' or verify Ollama is running on port 11434.",
            }
        return {"ok": True, "reply": reply}
