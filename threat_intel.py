"""
Local Guardian Shield — Threat Intelligence & Auto-Updating Policy Database.

Maintains a local SQLite Threat Intelligence Database (threat_db/policies.sqlite)
and behavioral detection rules (policies/detection_rules.json).

Automatically updates free, open-source threat feeds before scans:
  1. Abuse.ch MalwareBazaar (recent verified malware SHA-256 hashes)
  2. Abuse.ch Feodo Tracker (active botnet C2 IP blocklist)
  3. Abuse.ch URLhaus (active online malware distribution hosts/URLs)
  4. User Allowlist & Custom Blocklist overrides

Works gracefully offline using the most recent cached SQLite database.
"""

import json
import os
import re
import sqlite3
import urllib.request
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from platform_utils import is_same_or_subpath

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_RULES_PATH = BASE_DIR / "policies" / "detection_rules.json"

THREAT_FEEDS = {
    "malicious_hash_sha256": {
        "name": "Malicious-Hash Aggregated Malware SHA-256",
        "url": "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-aa.txt",
        "kind": "sha256",
    },
    "ipsum_malicious_ips": {
        "name": "IPsum High-Confidence Malicious IPs (Level 3+)",
        "url": "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt",
        "kind": "ip",
    },
    "feodotracker_c2": {
        "name": "Abuse.ch Feodo Tracker (Botnet C2 IPs)",
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
        "kind": "ip",
    },
    "urlhaus_filter_domains": {
        "name": "Malware-Filter URLhaus Online Malicious Domains",
        "url": "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains-online.txt",
        "kind": "host",
    },
}

SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
URL_EXTRACT_RE = re.compile(r"https?://[^\s'\"<>)\]]+", re.IGNORECASE)


def _now_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


class ThreatIntelDB:
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        raw_db_dir = config.get("threat_db_dir", "threat_db")
        db_dir = Path(raw_db_dir) if Path(raw_db_dir).is_absolute() else (BASE_DIR / raw_db_dir)
        db_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = db_dir / "policies.sqlite"
        self.rules_path = Path(config.get("policy_rules_path", str(DEFAULT_RULES_PATH)))
        if not self.rules_path.is_absolute():
            self.rules_path = BASE_DIR / self.rules_path
        self._init_db()
        self.rules_data = self._load_rules()

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.db_path), timeout=15)
        con.execute("PRAGMA journal_mode=WAL;")
        return con

    def _init_db(self) -> None:
        with self._connect() as con:
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT
                );
                CREATE TABLE IF NOT EXISTS malware_hashes (
                    sha256 TEXT PRIMARY KEY,
                    source TEXT,
                    label TEXT,
                    added_at TEXT
                );
                CREATE TABLE IF NOT EXISTS malicious_ips (
                    ip TEXT PRIMARY KEY,
                    source TEXT,
                    label TEXT,
                    added_at TEXT
                );
                CREATE TABLE IF NOT EXISTS malicious_hosts (
                    host TEXT PRIMARY KEY,
                    source TEXT,
                    sample_url TEXT,
                    added_at TEXT
                );
                CREATE TABLE IF NOT EXISTS allowlist (
                    value TEXT PRIMARY KEY,
                    kind TEXT,
                    note TEXT,
                    added_at TEXT
                );
                CREATE TABLE IF NOT EXISTS blocklist (
                    value TEXT PRIMARY KEY,
                    kind TEXT,
                    note TEXT,
                    added_at TEXT
                );
                """
            )

    def _load_rules(self) -> Dict[str, Any]:
        if self.rules_path.exists():
            try:
                return json.loads(self.rules_path.read_text(encoding="utf-8"))
            except Exception:
                pass
        return {
            "policy_version": "fallback",
            "dangerous_extensions": [".exe", ".scr", ".bat", ".cmd", ".vbs", ".js", ".ps1", ".msi", ".hta", ".lnk"],
            "double_extension_decoys": [".mkv", ".mp4", ".avi", ".srt", ".pdf", ".jpg", ".png"],
            "watched_extensions_realtime": [".exe", ".scr", ".bat", ".cmd", ".vbs", ".js", ".ps1", ".msi", ".hta", ".lnk"],
            "behavioral_rules": [],
        }

    def reload_rules(self) -> Dict[str, Any]:
        self.rules_data = self._load_rules()
        return self.rules_data

    def _get_meta(self, key: str, default: str = "") -> str:
        with self._connect() as con:
            row = con.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
            return row[0] if row else default

    def _set_meta(self, key: str, value: str) -> None:
        with self._connect() as con:
            con.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (key, value))

    # ------------------------------------------------------------------
    # Auto-Updating Threat Intelligence Feeds
    # ------------------------------------------------------------------
    def _fetch_text(self, url: str, timeout: int = 20) -> str:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "LocalGuardianAI/1.0 (+https://github.com/jonathonrutherford72-code/local-guardian-ai)"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", errors="ignore")

    def is_stale(self, max_age_minutes: int = 30) -> bool:
        last = self._get_meta("last_updated", "")
        if not last:
            return True
        try:
            dt = datetime.strptime(last, "%Y-%m-%d %H:%M:%S")
            return datetime.now() - dt > timedelta(minutes=max_age_minutes)
        except Exception:
            return True

    def update_all_policies(
        self,
        force: bool = False,
        max_age_minutes: int = 30,
        log_cb: Optional[Callable[[str], None]] = None,
    ) -> Dict[str, Any]:
        self.reload_rules()
        if not force and not self.is_stale(max_age_minutes=max_age_minutes):
            summary = self.get_policy_summary()
            if log_cb:
                log_cb(
                    f"Threat policies are fresh (updated {summary['last_updated']} | "
                    f"{summary['sha256_count']} malware hashes, {summary['ip_count']} C2 IPs, "
                    f"{summary['host_count']} malware hosts)."
                )
            return {"ok": True, "skipped_fresh": True, "summary": summary, "feeds": {}}

        now = _now_iso()
        feed_results: Dict[str, Any] = {}
        any_ok = False

        for fid, fcfg in THREAT_FEEDS.items():
            if log_cb:
                log_cb(f"Updating policy feed: {fcfg['name']}...")
            try:
                raw = self._fetch_text(fcfg["url"], timeout=25)
                lines = [ln.strip() for ln in raw.splitlines() if ln.strip() and not ln.strip().startswith("#")]

                if fcfg["kind"] == "sha256":
                    valid = [(ln.lower(), fid, fcfg["name"], now) for ln in lines[:100000] if SHA256_RE.match(ln)]
                    with self._connect() as con:
                        con.executemany(
                            "INSERT OR IGNORE INTO malware_hashes (sha256, source, label, added_at) VALUES (?, ?, ?, ?)",
                            valid,
                        )
                    feed_results[fid] = {"ok": True, "fetched": len(valid)}
                    any_ok = True

                elif fcfg["kind"] == "ip":
                    valid = []
                    for ln in lines[:50000]:
                        token = ln.split()[0]
                        if IPV4_RE.match(token):
                            valid.append((token, fid, fcfg["name"], now))
                    with self._connect() as con:
                        con.execute("DELETE FROM malicious_ips WHERE source = ?", (fid,))
                        con.executemany(
                            "INSERT OR REPLACE INTO malicious_ips (ip, source, label, added_at) VALUES (?, ?, ?, ?)",
                            valid,
                        )
                    feed_results[fid] = {"ok": True, "fetched": len(valid)}
                    any_ok = True

                elif fcfg["kind"] == "host":
                    host_rows: Dict[str, Tuple[str, str, str, str]] = {}
                    for ln in lines[:100000]:
                        try:
                            if "://" in ln:
                                host = (urlparse(ln).hostname or "").lower().strip(".")
                            else:
                                host = ln.split()[0].lower().strip(".")
                            if host and "." in host and not host.endswith(".local") and host not in ("localhost", "127.0.0.1"):
                                host_rows.setdefault(host, (host, fid, ln[:180], now))
                        except Exception:
                            continue
                    with self._connect() as con:
                        con.execute("DELETE FROM malicious_hosts WHERE source = ?", (fid,))
                        con.executemany(
                            "INSERT OR REPLACE INTO malicious_hosts (host, source, sample_url, added_at) VALUES (?, ?, ?, ?)",
                            list(host_rows.values()),
                        )
                    feed_results[fid] = {"ok": True, "fetched": len(host_rows)}
                    any_ok = True

                if log_cb:
                    log_cb(f"  -> {fcfg['name']}: loaded {feed_results[fid]['fetched']} indicator(s).")
            except Exception as exc:
                feed_results[fid] = {"ok": False, "error": str(exc)}
                if log_cb:
                    log_cb(f"  -> {fcfg['name']} offline/failed ({exc}); keeping cached local indicators.")

        if any_ok:
            self._set_meta("last_updated", now)
        self._set_meta("feed_status_json", json.dumps(feed_results))
        summary = self.get_policy_summary()
        return {"ok": any_ok, "skipped_fresh": False, "summary": summary, "feeds": feed_results}

    # ------------------------------------------------------------------
    # Policy Lookups & Behavioral Matching
    # ------------------------------------------------------------------
    def check_sha256(self, sha256: str) -> Optional[Dict[str, str]]:
        if not sha256 or len(sha256) != 64:
            return None
        low = sha256.lower()
        with self._connect() as con:
            row = con.execute("SELECT value, note FROM blocklist WHERE kind = 'sha256' AND lower(value) = ?", (low,)).fetchone()
            if row:
                return {"source": "custom_blocklist", "label": row[1] or "Custom blocked hash"}
            row = con.execute("SELECT source, label FROM malware_hashes WHERE sha256 = ?", (low,)).fetchone()
            if row:
                return {"source": row[0], "label": row[1]}
        return None

    def check_ip(self, ip: str) -> Optional[Dict[str, str]]:
        if not ip:
            return None
        with self._connect() as con:
            row = con.execute("SELECT value, note FROM blocklist WHERE kind = 'ip' AND value = ?", (ip,)).fetchone()
            if row:
                return {"source": "custom_blocklist", "label": row[1] or "Custom blocked C2 IP"}
            row = con.execute("SELECT source, label FROM malicious_ips WHERE ip = ?", (ip,)).fetchone()
            if row:
                return {"source": row[0], "label": row[1]}
        return None

    def check_text_malicious_urls(self, text: str) -> List[Dict[str, str]]:
        if not text:
            return []
        urls = URL_EXTRACT_RE.findall(text[:16384])
        if not urls:
            return []
        hosts = []
        host_to_url = {}
        for u in urls[:40]:
            try:
                h = (urlparse(u).hostname or "").lower().strip(".")
                if h:
                    hosts.append(h)
                    host_to_url[h] = u[:120]
            except Exception:
                continue
        if not hosts:
            return []
        uniq = list(dict.fromkeys(hosts))
        placeholders = ",".join("?" for _ in uniq)
        hits: List[Dict[str, str]] = []
        with self._connect() as con:
            rows = con.execute(
                f"SELECT host, source FROM malicious_hosts WHERE host IN ({placeholders})",
                uniq,
            ).fetchall()
            for host, src in rows:
                hits.append({"host": host, "source": src, "matched_url": host_to_url.get(host, host)})
        return hits

    def match_behavioral_rules(self, text: str) -> List[Dict[str, str]]:
        if not text:
            return []
        hits: List[Dict[str, str]] = []
        for rule in self.rules_data.get("behavioral_rules", []):
            pat = rule.get("pattern", "")
            if not pat:
                continue
            try:
                if re.search(pat, text):
                    hits.append({
                        "id": rule.get("id", "LG"),
                        "name": rule.get("name", "Policy Rule"),
                        "severity": rule.get("severity", "Medium"),
                        "description": rule.get("description", ""),
                    })
            except re.error:
                continue
        return hits

    # ------------------------------------------------------------------
    # User Allowlist & Custom Blocklist Management
    # ------------------------------------------------------------------
    def is_allowlisted(
        self,
        path: Optional[str] = None,
        sha256: Optional[str] = None,
        name: Optional[str] = None,
    ) -> bool:
        with self._connect() as con:
            rows = con.execute("SELECT value, kind FROM allowlist").fetchall()
        norm_path = os.path.normcase(os.path.abspath(path)) if path and os.path.isabs(path) else (path or "").lower()
        low_sha = (sha256 or "").lower()
        low_name = (name or "").lower()
        for val, kind in rows:
            if kind == "path" and path:
                if os.path.isabs(path) and os.path.isabs(val):
                    if is_same_or_subpath(path, val):
                        return True
                else:
                    nv = val.lower()
                    if norm_path == nv:
                        return True
            elif kind == "sha256" and low_sha and val.lower() == low_sha:
                return True
            elif kind == "name" and low_name and val.lower() == low_name:
                return True
        return False

    def add_allowlist(self, value: str, kind: str = "path", note: str = "") -> Dict[str, Any]:
        val = value.strip()
        if not val:
            return {"ok": False, "error": "Value is required"}
        if kind not in ("path", "sha256", "name"):
            kind = "path"
        with self._connect() as con:
            con.execute(
                "INSERT OR REPLACE INTO allowlist (value, kind, note, added_at) VALUES (?, ?, ?, ?)",
                (val, kind, note or "User trusted", _now_iso()),
            )
        return {"ok": True, "value": val, "kind": kind}

    def remove_allowlist(self, value: str) -> Dict[str, Any]:
        with self._connect() as con:
            con.execute("DELETE FROM allowlist WHERE value = ?", (value,))
        return {"ok": True}

    def add_blocklist(self, value: str, kind: str = "sha256", note: str = "") -> Dict[str, Any]:
        val = value.strip()
        if not val:
            return {"ok": False, "error": "Value is required"}
        if kind not in ("sha256", "ip", "keyword"):
            kind = "sha256"
        with self._connect() as con:
            con.execute(
                "INSERT OR REPLACE INTO blocklist (value, kind, note, added_at) VALUES (?, ?, ?, ?)",
                (val, kind, note or "User blocked", _now_iso()),
            )
        return {"ok": True, "value": val, "kind": kind}

    def remove_blocklist(self, value: str) -> Dict[str, Any]:
        with self._connect() as con:
            con.execute("DELETE FROM blocklist WHERE value = ?", (value,))
        return {"ok": True}

    def list_custom_policies(self) -> Dict[str, List[Dict[str, str]]]:
        with self._connect() as con:
            allow = [
                {"value": r[0], "kind": r[1], "note": r[2], "added_at": r[3]}
                for r in con.execute("SELECT value, kind, note, added_at FROM allowlist ORDER BY added_at DESC").fetchall()
            ]
            block = [
                {"value": r[0], "kind": r[1], "note": r[2], "added_at": r[3]}
                for r in con.execute("SELECT value, kind, note, added_at FROM blocklist ORDER BY added_at DESC").fetchall()
            ]
        return {"allowlist": allow, "blocklist": block}

    def get_policy_summary(self) -> Dict[str, Any]:
        with self._connect() as con:
            sha_cnt = con.execute("SELECT COUNT(*) FROM malware_hashes").fetchone()[0]
            ip_cnt = con.execute("SELECT COUNT(*) FROM malicious_ips").fetchone()[0]
            host_cnt = con.execute("SELECT COUNT(*) FROM malicious_hosts").fetchone()[0]
            allow_cnt = con.execute("SELECT COUNT(*) FROM allowlist").fetchone()[0]
            block_cnt = con.execute("SELECT COUNT(*) FROM blocklist").fetchone()[0]
        feed_status = {}
        raw_fs = self._get_meta("feed_status_json", "")
        if raw_fs:
            try:
                feed_status = json.loads(raw_fs)
            except Exception:
                pass
        return {
            "policy_version": self.rules_data.get("policy_version", "1.0"),
            "last_updated": self._get_meta("last_updated", "Never"),
            "sha256_count": sha_cnt,
            "ip_count": ip_cnt,
            "host_count": host_cnt,
            "behavioral_rules_count": len(self.rules_data.get("behavioral_rules", [])),
            "allowlist_count": allow_cnt,
            "blocklist_count": block_cnt,
            "total_indicators": sha_cnt + ip_cnt + host_cnt + len(self.rules_data.get("behavioral_rules", [])) + block_cnt,
            "feeds": feed_status,
        }
