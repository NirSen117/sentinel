"""Expose bundled local Python source packages to delayed imports."""
from __future__ import annotations

import sys
from pathlib import Path


if getattr(sys, "_MEIPASS", None):
    bundle_root = Path(sys._MEIPASS)
else:
    bundle_root = Path(__file__).resolve().parent
if str(bundle_root) not in sys.path:
    sys.path.insert(0, str(bundle_root))
