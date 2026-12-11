"""Native PySide6 entry point for Sentinel. No web server or browser is started."""
from __future__ import annotations

import faulthandler
import logging
import sys
import threading
from pathlib import Path

from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.app_paths import ensure_runtime_dirs
from app.window import SentinelWindow

_CRASH_LOG_STREAM = None


def install_crash_diagnostics(log_path: Path) -> None:
    """Persist fatal interpreter traces and unhandled Python exceptions in GUI builds."""
    global _CRASH_LOG_STREAM
    _CRASH_LOG_STREAM = log_path.open("ab", buffering=0)
    logger = logging.getLogger("sentinel.crash")
    try:
        faulthandler.enable(file=_CRASH_LOG_STREAM, all_threads=True)
    except Exception:
        logger.exception("Could not enable faulthandler output")

    def handle_main_exception(exc_type, exc_value, exc_traceback):
        logger.critical(
            "Unhandled main-thread exception",
            exc_info=(exc_type, exc_value, exc_traceback),
        )
        sys.__excepthook__(exc_type, exc_value, exc_traceback)

    def handle_thread_exception(args):
        logger.critical(
            "Unhandled exception in thread %s",
            getattr(args.thread, "name", "unknown"),
            exc_info=(args.exc_type, args.exc_value, args.exc_traceback),
        )
        threading.__excepthook__(args)

    sys.excepthook = handle_main_exception
    threading.excepthook = handle_thread_exception


def main() -> int:
    dirs = ensure_runtime_dirs()
    logging.basicConfig(
        filename=dirs["logs"] / "sentinel-desktop.log",
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    install_crash_diagnostics(dirs["logs"] / "sentinel-desktop.log")
    application = QApplication(sys.argv)
    application.setApplicationName("Sentinel")
    application.setOrganizationName("Sentinel")
    application.setWindowIcon(QIcon(str(ROOT / "assets" / "sentinel.ico")))
    window = SentinelWindow()
    window.show()
    return application.exec()


if __name__ == "__main__":
    raise SystemExit(main())
