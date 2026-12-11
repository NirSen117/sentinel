"""Application paths and configuration handling."""
from __future__ import annotations

import json
import os
import sys
from copy import deepcopy
from pathlib import Path
from typing import Any

APP_NAME = "sentinel"
DEFAULT_CONFIG: dict[str, Any] = {
    "capture": {"interface": "", "idle_timeout_seconds": 5.0, "max_flow_seconds": 120.0},
    "modules": {"nids": True, "endpoint_telemetry": False},
    "models": {"nids_dir": "", "endpoint_malware_dir": ""},
    "nids_rules": {
        "rate_window_seconds": 2.0,
        "flows_per_window": 20,
        "scan_window_seconds": 10.0,
        "distinct_destination_ports": 12,
        "alert_cooldown_seconds": 30.0,
    },
    "adaptive": {"enabled": True, "detector": "page_hinkley", "delta": 0.005,
                 "threshold": 8.0, "history_size": 5000},
    "novelty": {"baseline_flows": 64, "z_threshold": 4.5, "source_cooldown_seconds": 60.0},
    "ui": {"refresh_ms": 250, "max_packet_rows": 250},
}


def config_home() -> Path:
    if os.name == "nt":
        return Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming")) / "Sentinel"
    return Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "sentinel"


def data_home() -> Path:
    if os.name == "nt":
        return Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")) / "Sentinel"
    return Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "sentinel"


def runtime_config_path() -> Path:
    # Package service may pin a system-wide config via CYBERGUARD_CONFIG.
    override = os.environ.get("CYBERGUARD_CONFIG")
    return Path(override) if override else config_home() / "config.json"


def _merge(base: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    result = deepcopy(base)
    for key, value in incoming.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _merge(result[key], value)
        else:
            result[key] = value
    return result


def load_config() -> dict[str, Any]:
    path = runtime_config_path()
    if not path.exists():
        return deepcopy(DEFAULT_CONFIG)
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            raise ValueError("Config root must be a JSON object")
        return _merge(DEFAULT_CONFIG, loaded)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        raise RuntimeError(f"Could not read configuration at {path}: {exc}") from exc


def save_config(config: dict[str, Any]) -> Path:
    path = runtime_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(config, indent=2), encoding="utf-8")
    tmp.replace(path)
    return path


def ensure_data_dirs() -> dict[str, Path]:
    root = data_home()
    paths = {
        "root": root,
        "models": root / "models",
        "plugins": root / "plugins",
        "logs": root / "logs",
    }
    for path in paths.values():
        path.mkdir(parents=True, exist_ok=True)
    return paths
