"""Persistent endpoint policy and deployment profile configuration for Sentinel."""
from __future__ import annotations
import json
import os
import threading
from pathlib import Path
from typing import Any

from src.app_paths import ensure_runtime_dirs, get_state_dir

_LOCK = threading.Lock()


def default_profile() -> str:
    if os.environ.get("SENTINEL_SERVICE") == "1":
        return "server"
    return "desktop"


def config_path() -> Path:
    override = os.environ.get("SENTINEL_CONFIG_PATH", "").strip()
    if override:
        return Path(override).expanduser().resolve()
    return get_state_dir() / "config" / "sentinel_config.json"


def ioc_path() -> Path:
    return get_state_dir() / "config" / "ioc_hashes.json"


def default_config() -> dict[str, Any]:
    dirs = ensure_runtime_dirs()
    return {
        "profile": default_profile(),
        "realtime_protection": True,
        "scan_interval_seconds": 5.0,
        "host_telemetry_interval_seconds": 60.0,
        "nids_rules": {
            "rate_window_seconds": 2.0,
            "flows_per_window": 20,
            "scan_window_seconds": 10.0,
            "distinct_destination_ports": 12,
            "alert_cooldown_seconds": 30.0,
        },
        "auto_quarantine_inbox": True,
        "auto_quarantine_files": False,
        "watched_folders": [
            str(dirs["inbox_auto"]),
            str(dirs["inbox_nids"]),
            str(dirs["inbox_malware"]),
        ],
        "api_token": os.environ.get("SENTINEL_API_KEY", "").strip(),
        "last_host_scan_utc": None,
        "last_inbox_scan_utc": None,
    }


def load_config() -> dict[str, Any]:
    with _LOCK:
        ensure_runtime_dirs()
        cfg_file = config_path()
        defaults = default_config()
        if not cfg_file.exists():
            cfg_file.parent.mkdir(parents=True, exist_ok=True)
            cfg_file.write_text(json.dumps(defaults, indent=2), encoding="utf-8")
            return defaults
        try:
            loaded = json.loads(cfg_file.read_text(encoding="utf-8"))
            if not isinstance(loaded, dict):
                return defaults
            merged = {**defaults, **loaded}
            # Ensure env-supplied API key takes precedence if configured externally
            env_key = os.environ.get("SENTINEL_API_KEY", "").strip()
            if env_key:
                merged["api_token"] = env_key
            return merged
        except Exception:
            return defaults


def save_config(updates: dict[str, Any]) -> dict[str, Any]:
    with _LOCK:
        ensure_runtime_dirs()
        cfg_file = config_path()
        current = default_config()
        if cfg_file.exists():
            try:
                loaded = json.loads(cfg_file.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    current.update(loaded)
            except Exception:
                pass
        current.update(updates)
        cfg_file.parent.mkdir(parents=True, exist_ok=True)
        cfg_file.write_text(json.dumps(current, indent=2), encoding="utf-8")
        return current


def load_ioc_hashes() -> dict[str, str]:
    """Return mapping of lowercase SHA-256 -> threat label."""
    p = ioc_path()
    if not p.exists():
        return {}
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            return {str(k).strip().lower(): str(v) for k, v in raw.items() if str(k).strip()}
    except Exception:
        pass
    return {}


def save_ioc_hashes(hashes: dict[str, str]) -> Path:
    ensure_runtime_dirs()
    p = ioc_path()
    clean = {str(k).strip().lower(): str(v) for k, v in hashes.items() if str(k).strip()}
    p.write_text(json.dumps(clean, indent=2), encoding="utf-8")
    return p
