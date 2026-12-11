"""Live endpoint process telemetry module.

This collector does not claim malware classification unless a model with the
endpoint_process_snapshot input schema is explicitly installed.
"""
from __future__ import annotations

import threading
import time
from typing import Any

from sentinel.modules.base import ModuleContext


class EndpointTelemetryModule:
    module_id = "endpoint_telemetry"
    display_name = "Endpoint Process Telemetry"
    description = "Collects live process metadata; model-based malware labels require a compatible endpoint model."
    input_type = "endpoint_process_snapshot"

    def __init__(self, interval_seconds: float = 8.0) -> None:
        self.interval_seconds = interval_seconds
        self.context: ModuleContext | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.status = "Stopped"

    def start(self, context: ModuleContext) -> None:
        if self._thread and self._thread.is_alive():
            return
        self.context = context
        self._stop.clear()
        self.status = "Starting"
        self._thread = threading.Thread(target=self._run, name="sentinel-endpoint-telemetry", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        try:
            import psutil
        except ImportError:
            self.status = "psutil is not installed"
            if self.context:
                self.context.emit({"type": "module_error", "module_id": self.module_id, "message": self.status})
            return

        self.status = "Collecting process telemetry"
        while not self._stop.wait(self.interval_seconds):
            now = time.time()
            process_count = 0
            model = self.context.model_adapters.get("endpoint_malware") if self.context else None
            for process in psutil.process_iter():
                if self._stop.is_set():
                    break
                try:
                    with process.oneshot():
                        info = process.as_dict(attrs=["pid", "ppid", "name", "exe", "cmdline", "username",
                                                      "create_time", "memory_info", "memory_percent", "num_threads",
                                                      "cpu_percent", "open_files", "connections", "num_handles"])
                    process_count += 1
                    memory = info.get("memory_info")
                    row = {
                        "pid": float(info.get("pid") or 0),
                        "ppid": float(info.get("ppid") or 0),
                        "cpu_percent": float(info.get("cpu_percent") or 0),
                        "memory_rss": float(getattr(memory, "rss", 0) or 0),
                        "memory_percent": float(info.get("memory_percent") or 0),
                        "num_threads": float(info.get("num_threads") or 0),
                        "open_files_count": float(len(info.get("open_files") or [])),
                        "network_connections_count": float(len(info.get("connections") or [])),
                        "num_handles": float(info.get("num_handles") or 0),
                        "process_age_seconds": max(0.0, now - float(info.get("create_time") or now)),
                        "executable_path_length": float(len(info.get("exe") or "")),
                        "command_line_length": float(len(" ".join(info.get("cmdline") or []))),
                        "process_name_length": float(len(info.get("name") or "")),
                        "username_length": float(len(info.get("username") or "")),
                    }
                    if model is not None and model.manifest.input_type == self.input_type:
                        prediction = model.predict(row)
                        if prediction.is_alert and self.context:
                            self.context.emit({
                                "type": "endpoint_alert", "module_id": "endpoint_malware",
                                "pid": info.get("pid"), "process_name": info.get("name"),
                                "prediction": prediction,
                            })
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                    continue
                except Exception as exc:
                    if self.context:
                        self.context.emit({"type": "module_error", "module_id": self.module_id,
                                           "message": f"Process telemetry item skipped: {exc}"})
            if self.context:
                self.context.emit({"type": "endpoint_summary", "process_count": process_count})

    def on_packet(self, packet: Any) -> None:
        return

    def on_flow(self, flow: Any) -> None:
        return

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2.0)
        self.status = "Stopped"
        self.context = None
