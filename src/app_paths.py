"""Central path resolution for read-only bundled assets vs writable runtime state."""
from __future__ import annotations
import os
import sys
from pathlib import Path


def get_bundle_dir() -> Path:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)
    return Path(__file__).resolve().parents[1]


def get_state_dir() -> Path:
    env_dir = os.environ.get("SENTINEL_DATA_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    if getattr(sys, "frozen", False):
        if os.name == "nt":
            if os.environ.get("SENTINEL_SERVICE") == "1":
                prog_data = os.environ.get("PROGRAMDATA")
                if prog_data:
                    return Path(prog_data) / "Sentinel"
            local_app = os.environ.get("LOCALAPPDATA")
            if local_app:
                return Path(local_app) / "Sentinel"
            return Path.home() / "AppData" / "Local" / "Sentinel"
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            return Path("/var/lib/sentinel")
        xdg = os.environ.get("XDG_DATA_HOME", "").strip()
        if xdg:
            return Path(xdg).expanduser() / "sentinel"
        return Path.home() / ".local" / "share" / "sentinel"
    return get_bundle_dir()


def ensure_runtime_dirs() -> dict[str, Path]:
    state = get_state_dir()
    dirs = {
        "state": state,
        "data": state / "data",
        "inbox_auto": state / "inbox" / "auto",
        "inbox_nids": state / "inbox" / "nids",
        "inbox_malware": state / "inbox" / "malware",
        "scans": state / "scans",
        "archive": state / "archive",
        "quarantine": state / "quarantine",
        "logs": state / "logs",
        "config": state / "config",
        "reports": state / "outputs" / "reports",
        "predictions": state / "outputs" / "predictions",
        "models": state / "outputs" / "models",
    }
    for path in dirs.values():
        path.mkdir(parents=True, exist_ok=True)
    return dirs
