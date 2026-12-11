#!/usr/bin/env python3
"""Sentinel operator CLI (delegates to the unified sentinel_launcher CLI)."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.sentinel_launcher import _run_cli_subcommand

if __name__ == "__main__":
    raise SystemExit(_run_cli_subcommand(sys.argv[1:]))
