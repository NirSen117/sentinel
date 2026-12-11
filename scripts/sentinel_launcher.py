#!/usr/bin/env python3
"""Unified Desktop App, Server Daemon, System Tray, and Operator CLI entrypoint for Sentinel."""
from __future__ import annotations
import argparse
import json
import logging
import os
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path


def _base_dir() -> Path:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)
    return Path(__file__).resolve().parents[1]


def _ensure_stdio_and_logging(state_dir: Path) -> None:
    log_dir = state_dir / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    console_log = log_dir / "sentinel_console.log"
    if sys.stdout is None:
        sys.stdout = console_log.open("a", encoding="utf-8", buffering=1)
    if sys.stderr is None:
        sys.stderr = console_log.open("a", encoding="utf-8", buffering=1)

    handlers: list[logging.Handler] = [
        logging.FileHandler(log_dir / "sentinel.log", encoding="utf-8"),
    ]
    if sys.stdout is not None:
        handlers.append(logging.StreamHandler(sys.stdout))
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=handlers,
        force=True,
    )


def _start_api(host: str, port: int) -> None:
    import uvicorn
    import api as sentinel_api

    uvicorn.run(sentinel_api.app, host=host, port=port, log_level="info", use_colors=False)


def _is_ui_alive(url: str) -> bool:
    health_url = url.rstrip("/") + "/_stcore/health"
    try:
        with urllib.request.urlopen(health_url, timeout=1.2) as resp:
            return resp.status < 500
    except Exception:
        return False


def _wait_ready(url: str, timeout_s: float = 25.0) -> bool:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if _is_ui_alive(url):
            return True
        time.sleep(0.35)
    return False


def _open_folder_in_os(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        os.startfile(str(path))  # type: ignore[attr-defined]
    elif sys.platform == "darwin":
        subprocess.Popen(["open", str(path)])
    else:
        subprocess.Popen(["xdg-open", str(path)])


def _open_desktop_window(url: str, wait: bool = True) -> None:
    if wait:
        _wait_ready(url)
    browser_candidates = [
        "msedge",
        "chrome",
        "google-chrome",
        "chromium",
        "chromium-browser",
        "brave-browser",
    ]
    if os.name == "nt":
        win_paths = [
            Path(os.environ.get("ProgramFiles(x86)", "")) / "Microsoft/Edge/Application/msedge.exe",
            Path(os.environ.get("ProgramFiles", "")) / "Microsoft/Edge/Application/msedge.exe",
            Path(os.environ.get("ProgramFiles", "")) / "Google/Chrome/Application/chrome.exe",
            Path(os.environ.get("LOCALAPPDATA", "")) / "Google/Chrome/Application/chrome.exe",
        ]
        for p in win_paths:
            if p.exists():
                subprocess.Popen([str(p), f"--app={url}"])
                return
    for name in browser_candidates:
        exe = shutil.which(name)
        if exe:
            subprocess.Popen([exe, f"--app={url}"])
            return
    webbrowser.open(url)


def _load_tray_image(base: Path):
    from PIL import Image, ImageDraw

    png_path = base / "assets" / "sentinel.png"
    if png_path.exists():
        try:
            return Image.open(png_path).convert("RGBA")
        except Exception:
            pass
    img = Image.new("RGB", (64, 64), (16, 27, 45))
    draw = ImageDraw.Draw(img)
    draw.polygon([(32, 8), (54, 18), (50, 42), (32, 56), (14, 42), (10, 18)], fill=(34, 197, 94))
    return img


def _start_tray_optional(url: str, base: Path, stop_event: threading.Event) -> None:
    """Start desktop system tray icon with antivirus quick actions if pystray + pillow are installed."""
    try:
        import pystray
    except Exception:
        return

    def _run_tray() -> None:
        from src.app_paths import ensure_runtime_dirs
        from src.host_guard import scan_host_telemetry
        from src.policy_config import load_config, save_config
        from src.scanner_agent import scan_inbox_once

        img = _load_tray_image(base)

        def on_open(_icon, _item) -> None:
            _open_desktop_window(url, wait=False)

        def on_quick_scan(icon, _item) -> None:
            inbox_res = scan_inbox_once()
            host_res = scan_host_telemetry(persist_alerts=True)
            threats = sum(int(r.get("flagged_records", 0) or 0) for r in inbox_res) + int(host_res.get("total_findings", 0))
            msg = (
                f"Quick scan finished: {threats} finding(s) flagged."
                if threats > 0
                else "Quick scan complete: No threats detected."
            )
            try:
                if getattr(icon, "HAS_NOTIFICATION", False):
                    icon.notify(msg, "Sentinel Cyber Defence")
            except Exception:
                pass

        def on_toggle_shield(icon, _item) -> None:
            cur = bool(load_config().get("realtime_protection", True))
            new_state = not cur
            save_config({"realtime_protection": new_state})
            try:
                if getattr(icon, "HAS_NOTIFICATION", False):
                    icon.notify(
                        f"Real-time shield {'enabled' if new_state else 'paused'}.",
                        "Sentinel Cyber Defence",
                    )
            except Exception:
                pass

        def on_open_inbox(_icon, _item) -> None:
            _open_folder_in_os(ensure_runtime_dirs()["inbox_auto"])

        def on_open_quarantine(_icon, _item) -> None:
            _open_folder_in_os(ensure_runtime_dirs()["quarantine"])

        def on_quit(icon, _item) -> None:
            stop_event.set()
            icon.stop()
            os._exit(0)

        menu = pystray.Menu(
            pystray.MenuItem("Open Sentinel Protection Center", on_open, default=True),
            pystray.MenuItem("Run Quick Scan Now", on_quick_scan),
            pystray.MenuItem(
                lambda _item: "Pause Real-Time Shield" if load_config().get("realtime_protection", True) else "Resume Real-Time Shield",
                on_toggle_shield,
            ),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Open Watch Inbox Folder", on_open_inbox),
            pystray.MenuItem("Open Quarantine Vault", on_open_quarantine),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Quit Sentinel", on_quit),
        )
        icon = pystray.Icon("Sentinel", img, "Sentinel Cyber Defence", menu)
        icon.run()

    threading.Thread(target=_run_tray, daemon=True).start()


def _run_cli_subcommand(argv: list[str]) -> int:
    import pandas as pd
    from src.app_paths import ensure_runtime_dirs, get_state_dir
    from src.event_store import save_events
    from src.host_guard import collect_system_summary, scan_host_telemetry
    from src.malware_pipeline import predict_malware, train_malware_model
    from src.monitoring import data_quality_report
    from src.platform_inference import predict_nids
    from src.reporting import write_investigation_report
    from src.scanner_agent import (
        delete_quarantined_file,
        get_agent_status,
        list_quarantine,
        restore_quarantined_file,
        run_agent_loop,
        scan_any_file,
        scan_directory,
    )

    p = argparse.ArgumentParser(prog="sentinel", description="Sentinel Cyber Defence CLI & Runtime")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status", help="Show host, protection shield, and quarantine status")
    sub.add_parser("host-scan", help="Run live running-process and network-connection telemetry scan")

    sc = sub.add_parser("scan", help="Scan a file or folder (ML CSVs, EICAR, hashes, heuristics)")
    sc.add_argument("target")
    sc.add_argument("--detector", choices=["auto", "nids", "malware"], default="auto")
    sc.add_argument("--task", choices=["binary", "multiclass"], default="binary")
    sc.add_argument("--quarantine", action="store_true", help="Move flagged files to Quarantine Vault")
    sc.add_argument("--all-files", action="store_true", help="When scanning a folder, inspect non-CSV files too")

    qsub = sub.add_parser("quarantine", help="Inspect or manage Quarantine Vault items")
    qact = qsub.add_subparsers(dest="qcmd", required=True)
    qact.add_parser("list")
    qr = qact.add_parser("restore")
    qr.add_argument("quarantine_id")
    qr.add_argument("--dest", default=None)
    qd = qact.add_parser("delete")
    qd.add_argument("quarantine_id")

    ql = sub.add_parser("quality", help="Check CSV data quality")
    ql.add_argument("csv")

    nd = sub.add_parser("nids", help="Run CICIDS2017 NIDS inference on CSV")
    nd.add_argument("csv")
    nd.add_argument("--task", choices=["binary", "multiclass"], default="binary")
    nd.add_argument("--model", default="LGBMClassifier")

    tm = sub.add_parser("train-malware", help="Train custom CIC-MalMem-2022 pipeline")
    tm.add_argument("csv")
    tm.add_argument("--target")
    tm.add_argument("--model", choices=["ExtraTrees", "RandomForest"], default="ExtraTrees")

    mw = sub.add_parser("malware", help="Run CIC-MalMem-2022 malware inference on CSV")
    mw.add_argument("csv")
    mw.add_argument("--task", choices=["binary", "multiclass"], default="binary")
    mw.add_argument("--model", default="LightGBM")
    mw.add_argument("--source", choices=["auto", "pretrained", "custom"], default="auto")

    ag = sub.add_parser("agent", help="Run headless watch-folder + host guard agent loop")
    ag.add_argument("--interval", type=float, default=5.0)

    rp = sub.add_parser("report", help="Generate HTML/JSON investigation report from CSV")
    rp.add_argument("csv")
    rp.add_argument("--module", default="NIDS")
    rp.add_argument("--output", default=str(get_state_dir() / "outputs/reports/investigation.html"))

    a = p.parse_args(argv)
    dirs = ensure_runtime_dirs()

    if a.cmd == "status":
        print(json.dumps({"system": collect_system_summary(), "agent": get_agent_status()}, indent=2, default=str))
    elif a.cmd == "host-scan":
        res = scan_host_telemetry(persist_alerts=True)
        compact = {k: v for k, v in res.items() if k not in ("processes", "connections")}
        print(json.dumps(compact, indent=2, default=str))
    elif a.cmd == "scan":
        tp = Path(a.target).expanduser()
        if tp.is_dir():
            res = scan_directory(
                tp,
                detector=a.detector,
                task=a.task,
                move_processed=a.quarantine,
                include_all_files=a.all_files,
            )
        else:
            res = scan_any_file(tp, detector=a.detector, task=a.task, quarantine_flagged=a.quarantine)
        print(json.dumps(res, indent=2, default=str))
    elif a.cmd == "quarantine":
        if a.qcmd == "list":
            print(json.dumps(list_quarantine(), indent=2, default=str))
        elif a.qcmd == "restore":
            dest = restore_quarantined_file(a.quarantine_id, restore_dir=a.dest)
            print(json.dumps({"restored_to": str(dest)}, indent=2))
        elif a.qcmd == "delete":
            delete_quarantined_file(a.quarantine_id)
            print(json.dumps({"deleted": a.quarantine_id}, indent=2))
    elif a.cmd == "quality":
        df = pd.read_csv(a.csv, low_memory=False)
        print(json.dumps(data_quality_report(df), indent=2, default=str))
    elif a.cmd == "nids":
        df = pd.read_csv(a.csv, low_memory=False)
        r = predict_nids(df, a.task, a.model)
        save_events("NIDS", r, a.csv, df)
        out = pd.concat([df, r], axis=1)
        out_path = dirs["predictions"] / "nids_predictions.csv"
        out.to_csv(out_path, index=False)
        print(r.prediction_label.value_counts())
    elif a.cmd == "train-malware":
        print(json.dumps(train_malware_model(a.csv, a.target, a.model), indent=2, default=str))
    elif a.cmd == "malware":
        df = pd.read_csv(a.csv, low_memory=False)
        r = predict_malware(df, task=a.task, model_name=a.model, source=a.source)
        save_events("MALWARE", r, a.csv, df)
        out_path = dirs["predictions"] / "malware_predictions.csv"
        pd.concat([df, r], axis=1).to_csv(out_path, index=False)
        print(r.prediction_label.value_counts())
    elif a.cmd == "agent":
        run_agent_loop(interval_seconds=a.interval)
    elif a.cmd == "report":
        df = pd.read_csv(a.csv, low_memory=False)
        write_investigation_report(df, a.module, a.output, a.csv)
        print(a.output)
    return 0


_CLI_SUBCOMMANDS = {
    "status",
    "host-scan",
    "scan",
    "quarantine",
    "quality",
    "nids",
    "train-malware",
    "malware",
    "agent",
    "report",
}


def main() -> int:
    base = _base_dir()
    os.chdir(base)
    if str(base) not in sys.path:
        sys.path.insert(0, str(base))
    os.environ.setdefault("STREAMLIT_BROWSER_GATHER_USAGE_STATS", "false")

    from src.app_paths import ensure_runtime_dirs

    dirs = ensure_runtime_dirs()
    _ensure_stdio_and_logging(dirs["state"])

    if len(sys.argv) > 1 and sys.argv[1] in _CLI_SUBCOMMANDS:
        return _run_cli_subcommand(sys.argv[1:])

    parser = argparse.ArgumentParser(description="Sentinel native desktop and optional compatibility services")
    parser.add_argument(
        "--mode",
        choices=["desktop", "server", "agent", "ui", "api", "both"],
        default="desktop",
        help="desktop: native PySide6 application; ui/server/both: optional legacy web compatibility modes",
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8501)
    parser.add_argument("--api-port", type=int, default=8000)
    parser.add_argument("--scan-interval", type=float, default=None)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()

    if args.mode == "desktop":
        from app.main import main as desktop_main
        return desktop_main()

    if args.mode == "server":
        os.environ.setdefault("SENTINEL_SERVICE", "1")

    from src.scanner_agent import run_agent_loop

    stop_event = threading.Event()

    if args.mode == "agent":
        run_agent_loop(interval_seconds=args.scan_interval, stop_event=stop_event)
        return 0

    if args.mode == "api":
        _start_api(args.host, args.api_port)
        return 0

    ui_host = "127.0.0.1" if args.host == "0.0.0.0" else args.host
    url = f"http://{ui_host}:{args.port}"

    # Single-instance desktop UX: if Sentinel is already running, open the dashboard window instead of crashing on port conflict.
    if args.mode in ("desktop", "ui") and _is_ui_alive(url):
        if not args.no_browser:
            _open_desktop_window(url, wait=False)
        return 0

    if args.mode in ("desktop", "server"):
        threading.Thread(
            target=run_agent_loop,
            kwargs={"interval_seconds": args.scan_interval, "stop_event": stop_event},
            daemon=True,
        ).start()

    if args.mode in ("both", "server"):
        threading.Thread(
            target=_start_api,
            args=(args.host, args.api_port),
            daemon=True,
        ).start()

    if args.mode == "desktop" and not args.no_browser:
        threading.Thread(target=_open_desktop_window, args=(url,), daemon=True).start()
        _start_tray_optional(url, base, stop_event)
    elif args.mode in ("ui", "both") and not args.no_browser:
        threading.Thread(target=_open_desktop_window, args=(url,), daemon=True).start()

    from streamlit.web import cli as stcli

    sys.argv = [
        "streamlit",
        "run",
        str(base / "app.py"),
        "--server.address",
        args.host,
        "--server.port",
        str(args.port),
        "--global.developmentMode=false",
        "--server.headless=true",
        "--server.fileWatcherType=none",
        "--browser.gatherUsageStats=false",
    ]
    stcli.main()
    stop_event.set()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
