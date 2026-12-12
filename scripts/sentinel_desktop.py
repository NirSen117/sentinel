"""Dedicated native desktop launcher used by the PyInstaller GUI bundle."""
from __future__ import annotations

import importlib
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.main import main


def runtime_self_test() -> int:
    """Exercise the frozen bundle's imports and write a local diagnostic report."""
    modules = (
        "PySide6.QtWidgets", "numpy", "pandas", "scipy", "sklearn", "joblib",
        "lightgbm", "xgboost", "shap", "scapy.all", "psutil",
        "sentinel.engine", "sentinel.novelty", "src.explainability", "src.cic_malmem_2022",
    )
    results = {}
    for name in modules:
        try:
            importlib.import_module(name)
            results[name] = "ok"
        except Exception as exc:
            results[name] = f"error: {type(exc).__name__}: {exc}"
    try:
        from app.window import available_malware_models
        available = available_malware_models("binary")
        results["bundled_malmem_binary_models"] = ", ".join(available) if available else "error: no loadable binary MalMem models"
    except Exception as exc:
        results["bundled_malmem_binary_models"] = f"error: {type(exc).__name__}: {exc}"
    report = {
        "application": "Sentinel",
        "version": "1.2.7",
        "frozen": bool(getattr(sys, "frozen", False)),
        "bundle_directory": str(getattr(sys, "_MEIPASS", ROOT)),
        "modules": results,
        "passed": all(results.get(name) == "ok" for name in modules)
                  and not str(results.get("bundled_malmem_binary_models", "")).startswith("error:"),
    }
    local = Path(os.environ.get("LOCALAPPDATA", Path.home()))
    report_path = local / "Sentinel" / "logs" / "runtime-self-test.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        raise SystemExit(runtime_self_test())
    raise SystemExit(main())
