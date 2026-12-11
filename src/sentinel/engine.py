"""Orchestrates live capture, flow extraction, modules, and local alert storage."""
from __future__ import annotations

import threading
import time
from collections import Counter
from pathlib import Path
from typing import Any, Callable

from sentinel.capture.flow import FlowRecord, FlowTracker
from sentinel.capture.packet import PacketView
from sentinel.capture.scapy_adapter import ScapyCaptureWorker
from sentinel.config import data_home
from sentinel.event_store import EventStore
from sentinel.models import ModelAdapter, ModelCompatibilityError
from sentinel.adaptive import AdaptiveLearningEngine
from sentinel.modules.base import ModuleContext
from sentinel.modules.manager import ModuleManager


class DetectionEngine:
    def __init__(self, config: dict[str, Any], emit: Callable[[dict[str, Any]], None]) -> None:
        self.config = config
        self.emit = emit
        self._lock = threading.RLock()
        self._worker: ScapyCaptureWorker | None = None
        self._maintenance_stop = threading.Event()
        self._maintenance_thread = threading.Thread(target=self._maintenance_loop,
                                                    name="sentinel-flow-maintenance", daemon=True)
        self._tracker = FlowTracker(
            idle_timeout=float(config["capture"].get("idle_timeout_seconds", 5.0)),
            max_duration=float(config["capture"].get("max_flow_seconds", 120.0)),
        )
        self.packet_count = 0
        self.byte_count = 0
        self.flow_count = 0
        self.alert_count = 0
        self.protocols: Counter[str] = Counter()
        self.model_adapters: dict[str, ModelAdapter] = {}
        self.model_errors: dict[str, str] = {}
        self._load_models()
        adaptive_cfg = config.get("adaptive", {})
        self.adaptive = AdaptiveLearningEngine(
            enabled=bool(adaptive_cfg.get("enabled", True)),
            delta=float(adaptive_cfg.get("delta", 0.005)),
            threshold=float(adaptive_cfg.get("threshold", 8.0)),
            history_size=int(adaptive_cfg.get("history_size", 5000)),
        )
        root = data_home()
        self.store = EventStore(root / "events.sqlite3")
        self.module_manager = ModuleManager(root / "plugins")
        self.module_context = ModuleContext(emit=self._module_emit, model_adapters=self.model_adapters, config=config)
        self._active_modules: set[str] = set()
        self._start_configured_modules()
        self._maintenance_thread.start()

    def _maintenance_loop(self) -> None:
        """Expire idle flows even when the interface becomes quiet."""
        while not self._maintenance_stop.wait(0.5):
            with self._lock:
                expired = self._tracker.expire_idle(time.time())
            for flow in expired:
                self._process_flow(flow)

    def _load_models(self) -> None:
        model_options = self.config.get("models", {})
        root = data_home() / "models"
        dirs = {
            "nids": Path(model_options.get("nids_dir") or (root / "nids")),
            "endpoint_malware": Path(model_options.get("endpoint_malware_dir") or (root / "endpoint_malware")),
        }
        for module_id, path in dirs.items():
            if not path.exists():
                continue
            try:
                adapter = ModelAdapter(path)
                if adapter.manifest.module_id != module_id:
                    raise ModelCompatibilityError(
                        f"manifest module_id '{adapter.manifest.module_id}' does not match '{module_id}'"
                    )
                expected_input = {"nids": "network_flow", "endpoint_malware": "endpoint_process_snapshot"}[module_id]
                if adapter.manifest.input_type != expected_input:
                    raise ModelCompatibilityError(
                        f"model input_type '{adapter.manifest.input_type}' does not match required '{expected_input}'"
                    )
                self.model_adapters[module_id] = adapter
            except Exception as exc:
                self.model_errors[module_id] = str(exc)

    def _start_configured_modules(self) -> None:
        for module_id, enabled in self.config.get("modules", {}).items():
            if enabled and module_id in self.module_manager.modules:
                self.enable_module(module_id)

    def _module_emit(self, event: dict[str, Any]) -> None:
        if event.get("type") in {"alert", "endpoint_alert"}:
            with self._lock:
                self.alert_count += 1
                alert_count = self.alert_count
            prediction = event.get("prediction")
            flow = event.get("flow")
            source = f"{flow.src_ip}:{flow.src_port}" if flow else str(event.get("process_name", ""))
            destination = f"{flow.dst_ip}:{flow.dst_port}" if flow else str(event.get("pid", ""))
            protocol = flow.protocol if flow else "PROCESS"
            label = getattr(prediction, "label", "Unknown")
            confidence = float(getattr(prediction, "confidence", 0.0))
            severity = getattr(prediction, "severity", "high")
            module_id = str(event.get("module_id", "unknown"))
            self.store.add_alert(module_id, severity, label, confidence, source, destination, protocol,
                                 details={"flow_id": getattr(flow, "flow_id", None),
                                          "pid": event.get("pid"), "process_name": event.get("process_name")})
            event["alert_count"] = alert_count
        self.emit(event)

    def enable_module(self, module_id: str) -> None:
        module = self.module_manager.get(module_id)
        if module is None or module_id in self._active_modules:
            return
        module.start(self.module_context)
        self._active_modules.add(module_id)
        self.emit({"type": "module_state", "module_id": module_id, "enabled": True})

    def disable_module(self, module_id: str) -> None:
        module = self.module_manager.get(module_id)
        if module is None or module_id not in self._active_modules:
            return
        module.stop()
        self._active_modules.discard(module_id)
        self.emit({"type": "module_state", "module_id": module_id, "enabled": False})

    def set_module_enabled(self, module_id: str, enabled: bool) -> None:
        self.config.setdefault("modules", {})[module_id] = enabled
        if enabled:
            self.enable_module(module_id)
        else:
            self.disable_module(module_id)

    def load_model(self, module_id: str, model_dir: str | Path) -> None:
        adapter = ModelAdapter(Path(model_dir))
        if adapter.manifest.module_id != module_id:
            raise ModelCompatibilityError(f"Model is for '{adapter.manifest.module_id}', not '{module_id}'")
        expected_input = {"nids": "network_flow", "endpoint_malware": "endpoint_process_snapshot"}.get(module_id)
        if expected_input and adapter.manifest.input_type != expected_input:
            raise ModelCompatibilityError(
                f"Model input_type '{adapter.manifest.input_type}' is incompatible; expected '{expected_input}'"
            )
        self.model_adapters[module_id] = adapter
        self.model_errors.pop(module_id, None)
        # Refresh contexts so active modules see the new adapter.
        self.module_context.model_adapters = self.model_adapters
        self.emit({"type": "model_state", "module_id": module_id, "loaded": True,
                   "model_name": adapter.model_name})

    def start_capture(self, interface: str | None = None) -> None:
        with self._lock:
            if self._worker and self._worker.is_alive:
                return
            selected = interface or self.config.get("capture", {}).get("interface") or None
            self._tracker = FlowTracker(
                idle_timeout=float(self.config["capture"].get("idle_timeout_seconds", 5.0)),
                max_duration=float(self.config["capture"].get("max_flow_seconds", 120.0)),
            )
            self._worker = ScapyCaptureWorker(
                interface=selected,
                on_packet=self._on_packet,
                on_error=lambda message: self.emit({"type": "capture_error", "message": message}),
                on_stopped=lambda: self.emit({"type": "capture_stopped"}),
            )
            self.emit({"type": "capture_state", "running": True, "interface": selected or "default"})
            self._worker.start()

    def _on_packet(self, packet: PacketView) -> None:
        now = time.time()
        with self._lock:
            self.packet_count += 1
            self.byte_count += packet.length
            self.protocols[packet.protocol] += 1
            module_snapshot = [self.module_manager.modules[key] for key in self._active_modules]
            expired = self._tracker.add_packet(packet)
            expired_flows = [expired] if expired is not None else []
            expired_flows.extend(self._tracker.expire_idle(now))
            stats = self.stats()
        self.emit({"type": "packet", "packet": packet, "stats": stats})
        for module in module_snapshot:
            try:
                module.on_packet(packet)
            except Exception as exc:
                self.emit({"type": "module_error", "module_id": getattr(module, "module_id", "unknown"),
                           "message": str(exc)})
        for flow in expired_flows:
            self._process_flow(flow)

    def _process_flow(self, flow: FlowRecord) -> None:
        with self._lock:
            self.flow_count += 1
            module_snapshot = [self.module_manager.modules[key] for key in self._active_modules]
        self.emit({"type": "flow_summary", "flow": flow, "stats": self.stats()})
        drift_signals = self.adaptive.observe(flow.features)
        for signal in drift_signals:
            self.emit({"type": "concept_drift", "signal": {
                "feature": signal.feature, "value": signal.value,
                "score": signal.score, "detected_at": signal.detected_at,
                "detector": signal.detector,
            }, "adaptive_status": self.adaptive.status()})
        for module in module_snapshot:
            try:
                module.on_flow(flow)
            except Exception as exc:
                self.emit({"type": "module_error", "module_id": getattr(module, "module_id", "unknown"),
                           "message": f"Model inference failed: {exc}"})

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "packets": self.packet_count,
                "bytes": self.byte_count,
                "flows": self.flow_count,
                "alerts": self.alert_count,
                "active_flows": len(self._tracker),
                "protocols": dict(self.protocols),
            }

    def stop_capture(self) -> None:
        with self._lock:
            worker = self._worker
            self._worker = None
        if worker:
            worker.stop()
        with self._lock:
            pending = self._tracker.flush_all()
        for flow in pending:
            self._process_flow(flow)
        self.emit({"type": "capture_state", "running": False})

    def recent_alerts(self, limit: int = 100) -> list[dict[str, Any]]:
        return self.store.recent_alerts(limit)

    def close(self) -> None:
        self.stop_capture()
        self._maintenance_stop.set()
        if self._maintenance_thread.is_alive():
            self._maintenance_thread.join(timeout=2.0)
        for module_id in list(self._active_modules):
            self.disable_module(module_id)
        self.store.close()

    def model_status(self) -> dict[str, str]:
        result = {}
        for module_id in ("nids", "endpoint_malware"):
            if module_id in self.model_adapters:
                adapter = self.model_adapters[module_id]
                result[module_id] = f"Ready: {adapter.model_name} ({adapter.manifest.input_type})"
            elif module_id in self.model_errors:
                result[module_id] = f"Error: {self.model_errors[module_id]}"
            elif module_id == "nids":
                result[module_id] = "Not configured — live flows are observed; ML classification is inactive."
            else:
                result[module_id] = "Not configured — endpoint telemetry is collection-only; malware classification is inactive."
        return result

    def adaptive_status(self) -> dict[str, Any]:
        return self.adaptive.status()
