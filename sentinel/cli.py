"""CLI entry point for desktop and headless/server operation."""
from __future__ import annotations

import argparse
import json
import os
import platform
import signal
import sys
import threading
import time
from importlib.util import find_spec
from pathlib import Path
from typing import Any

from sentinel import __version__
from sentinel.config import data_home, ensure_data_dirs, load_config
from sentinel.engine import DetectionEngine


def diagnostics() -> dict[str, Any]:
    scapy_installed = find_spec("scapy") is not None
    if scapy_installed:
        try:
            from sentinel.capture.scapy_adapter import ScapyCaptureWorker
            interfaces = ScapyCaptureWorker.interfaces()
        except Exception:
            interfaces = []
    else:
        interfaces = []
    can_raw = False
    if os.name == "nt":
        try:
            import ctypes
            can_raw = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            can_raw = False
    elif hasattr(os, "geteuid"):
        can_raw = os.geteuid() == 0
        if not can_raw:
            try:
                status = Path("/proc/self/status").read_text(encoding="utf-8")
                cap_line = next(line for line in status.splitlines() if line.startswith("CapEff:"))
                effective = int(cap_line.split()[1], 16)
                can_raw = bool(effective & (1 << 13))
            except Exception:
                pass
    return {
        "app_version": __version__,
        "platform": platform.platform(),
        "python": sys.version.split()[0],
        "scapy_installed": scapy_installed,
        "psutil_installed": find_spec("psutil") is not None,
        "joblib_installed": find_spec("joblib") is not None,
        "capture_interfaces": interfaces,
        "likely_capture_privilege": can_raw,
        "model_directory": str(data_home() / "models"),
    }


def _emit_json(event: dict[str, Any], verbose_packets: bool = False) -> None:
    if event.get("type") == "packet" and not verbose_packets:
        return
    payload: dict[str, Any] = {"time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "event": event.get("type")}
    if event.get("type") == "packet":
        packet = event["packet"]
        payload.update({"src": packet.src_ip, "dst": packet.dst_ip, "protocol": packet.protocol,
                        "length": packet.length, "stats": event.get("stats")})
    elif event.get("type") in {"alert", "endpoint_alert", "behavioral_alert"}:
        prediction = event.get("prediction")
        payload.update({
            "module": event.get("module_id"),
            "label": event.get("classification") or getattr(prediction, "label", "Unknown"),
            "severity": event.get("severity") or getattr(prediction, "severity", "high"),
            "detection_kind": "behavioral_rule" if event.get("type") == "behavioral_alert" else "model",
        })
        if prediction is not None:
            payload["confidence"] = getattr(prediction, "confidence", None)
        if event.get("evidence") is not None:
            payload["evidence"] = event["evidence"]
    elif event.get("type") == "flow_summary":
        flow = event["flow"]
        payload.update({"flow_id": flow.flow_id, "src": f"{flow.src_ip}:{flow.src_port}",
                        "dst": f"{flow.dst_ip}:{flow.dst_port}", "protocol": flow.protocol,
                        "packets": flow.packet_count, "bytes": flow.byte_count})
    elif event.get("message"):
        payload["message"] = event["message"]
    print(json.dumps(payload, default=str), flush=True)


def run_headless(interface: str | None, verbose_packets: bool = False) -> int:
    ensure_data_dirs()
    config = load_config()
    capture_finished = threading.Event()
    exit_code = 0

    def emit(event: dict[str, Any]) -> None:
        nonlocal exit_code
        _emit_json(event, verbose_packets=verbose_packets)
        if event.get("type") == "capture_error":
            exit_code = 1
            capture_finished.set()
        elif event.get("type") == "capture_stopped":
            capture_finished.set()

    engine = DetectionEngine(config, emit)
    def request_shutdown(_signum: int, _frame: Any) -> None:
        capture_finished.set()

    previous_sigterm = signal.signal(signal.SIGTERM, request_shutdown)
    selected = interface or config.get("capture", {}).get("interface") or None
    engine.start_capture(selected)
    print(json.dumps({"event": "sentinel_started", "interface": selected or "default",
                      "models": engine.model_status(), "modules": list(engine.module_manager.modules)}), flush=True)
    try:
        while not capture_finished.wait(1.0):
            pass
    except KeyboardInterrupt:
        pass
    finally:
        engine.close()
        signal.signal(signal.SIGTERM, previous_sigterm)
    return exit_code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sentinel", description="Sentinel modular live threat monitoring")
    parser.add_argument("--version", action="version", version=f"Sentinel {__version__}")
    parser.add_argument("--headless", "--service", action="store_true", help="Run live capture without the desktop UI")
    parser.add_argument("--iface", default=None, help="Capture interface name; default uses Scapy's default interface")
    parser.add_argument("--verbose-packets", action="store_true", help="Print one JSON record per captured packet in headless mode")
    parser.add_argument("--doctor", action="store_true", help="Print installation and capture diagnostics")
    parser.add_argument("--list-interfaces", action="store_true", help="List capture interfaces")
    args = parser.parse_args(argv)

    if args.doctor:
        print(json.dumps(diagnostics(), indent=2))
        return 0
    if args.list_interfaces:
        print("\n".join(diagnostics()["capture_interfaces"]))
        return 0
    if args.headless:
        return run_headless(args.iface, verbose_packets=args.verbose_packets)

    try:
        from sentinel.ui.main_window import MainWindow
    except Exception as exc:
        print(f"Could not start desktop interface: {exc}", file=sys.stderr)
        return 2
    ensure_data_dirs()
    app = MainWindow(load_config())
    app.mainloop()
    return 0
