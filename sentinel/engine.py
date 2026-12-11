"""Orchestrates live capture, flow extraction, modules, and local alert storage."""
from __future__ import annotations

import ipaddress
import socket
import threading
import time
from collections import Counter, deque
from pathlib import Path
from typing import Any, Callable

from sentinel.capture.flow import FlowRecord, FlowTracker
from sentinel.capture.packet import PacketView
from sentinel.capture.scapy_adapter import ScapyCaptureWorker
from sentinel.config import data_home
from sentinel.event_store import EventStore
from sentinel.models import ModelAdapter, ModelCompatibilityError
from sentinel.adaptive import AdaptiveLearningEngine
from sentinel.novelty import LiveNoveltyMonitor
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
        self.inbound_packet_count = 0
        self.outbound_packet_count = 0
        self.inbound_byte_count = 0
        self.outbound_byte_count = 0
        self.flow_count = 0
        self.alert_count = 0
        self.suspicious_flow_count = 0
        self.total_flow_duration = 0.0
        self.capture_error_count = 0
        self.last_capture_error = ""
        self.protocols: Counter[str] = Counter()
        self.protocol_bytes: Counter[str] = Counter()
        self.flow_protocols: Counter[str] = Counter()
        self._suspicious_flow_ids: deque[str] = deque(maxlen=2000)
        self._local_ips: set[str] = self._detect_local_ips(config.get("capture", {}).get("interface"))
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
        novelty_cfg = config.get("novelty", {})
        self.novelty = LiveNoveltyMonitor(
            baseline_flows=int(novelty_cfg.get("baseline_flows", 64)),
            z_threshold=float(novelty_cfg.get("z_threshold", 4.5)),
            source_cooldown_seconds=float(novelty_cfg.get("source_cooldown_seconds", 60.0)),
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

    @staticmethod
    def _detect_local_ips(interface: str | None = None) -> set[str]:
        """Resolve real local interface IP addresses for directional traffic classification."""
        ips: set[str] = {"127.0.0.1", "::1"}
        try:
            import psutil

            if_addrs = psutil.net_if_addrs()
            for nic_name, addrs in if_addrs.items():
                if interface and interface not in nic_name and nic_name not in interface:
                    continue
                for addr in addrs:
                    if addr.family in (socket.AF_INET, socket.AF_INET6) and addr.address:
                        ips.add(addr.address.split("%", 1)[0])
            if len(ips) <= 2:
                for addrs in if_addrs.values():
                    for addr in addrs:
                        if addr.family in (socket.AF_INET, socket.AF_INET6) and addr.address:
                            ips.add(addr.address.split("%", 1)[0])
        except Exception:
            pass
        try:
            for info in socket.getaddrinfo(socket.gethostname(), None):
                if info[4]:
                    ips.add(str(info[4][0]).split("%", 1)[0])
        except Exception:
            pass
        return ips

    @staticmethod
    def is_local_address(ip: str, local_ips: set[str] | None = None) -> bool:
        if local_ips and ip in local_ips:
            return True
        try:
            addr = ipaddress.ip_address(ip)
            return addr.is_loopback or addr.is_link_local or addr.is_private
        except ValueError:
            return False

    def _classify_direction(self, src_ip: str, dst_ip: str) -> str:
        src_local = src_ip in self._local_ips
        dst_local = dst_ip in self._local_ips
        if src_local and not dst_local:
            return "outbound"
        if dst_local and not src_local:
            return "inbound"
        if src_local:
            return "outbound"
        return "inbound"

    def _module_emit(self, event: dict[str, Any]) -> None:
        if event.get("type") in {"alert", "endpoint_alert", "behavioral_alert"}:
            with self._lock:
                self.alert_count += 1
                alert_count = self.alert_count
                flow = event.get("flow")
                if flow is not None and getattr(flow, "flow_id", None):
                    fid = str(flow.flow_id)
                    if fid not in self._suspicious_flow_ids:
                        self._suspicious_flow_ids.append(fid)
                        self.suspicious_flow_count += 1
            prediction = event.get("prediction")
            flow = event.get("flow")
            source = f"{flow.src_ip}:{flow.src_port}" if flow else str(event.get("process_name", ""))
            destination = f"{flow.dst_ip}:{flow.dst_port}" if flow else str(event.get("pid", ""))
            protocol = flow.protocol if flow else "PROCESS"
            label = str(event.get("classification") or getattr(prediction, "label", "Unknown"))
            confidence = float(getattr(prediction, "confidence", 0.0))
            severity = str(event.get("severity") or getattr(prediction, "severity", "high"))
            module_id = str(event.get("module_id", "unknown"))
            self.store.add_alert(module_id, severity, label, confidence, source, destination, protocol,
                                 details={"flow_id": getattr(flow, "flow_id", None),
                                          "pid": event.get("pid"), "process_name": event.get("process_name"),
                                          "rule_id": event.get("rule_id"), "evidence": event.get("evidence"),
                                          "detection_kind": "behavioral_rule" if event.get("type") == "behavioral_alert" else "model"})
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

    def _on_capture_error(self, message: str) -> None:
        with self._lock:
            self.capture_error_count += 1
            self.last_capture_error = str(message)
        self.emit({"type": "capture_error", "message": message, "capture_errors": self.capture_error_count})

    def start_capture(self, interface: str | None = None) -> None:
        with self._lock:
            if self._worker and self._worker.is_alive:
                return
            selected = interface or self.config.get("capture", {}).get("interface") or None
            self._local_ips = self._detect_local_ips(selected)
            self._tracker = FlowTracker(
                idle_timeout=float(self.config["capture"].get("idle_timeout_seconds", 5.0)),
                max_duration=float(self.config["capture"].get("max_flow_seconds", 120.0)),
            )
            self._worker = ScapyCaptureWorker(
                interface=selected,
                on_packet=self._on_packet,
                on_error=self._on_capture_error,
                on_stopped=lambda: self.emit({"type": "capture_stopped"}),
                on_started=lambda: self.emit({"type": "capture_state", "running": True,
                                              "status": "active", "interface": selected or "default",
                                              "local_ips": sorted(self._local_ips)}),
            )
            self.emit({"type": "capture_state", "running": False, "status": "initializing",
                       "interface": selected or "default", "local_ips": sorted(self._local_ips)})
            self._worker.start()

    def _on_packet(self, packet: PacketView) -> None:
        now = time.time()
        with self._lock:
            self.packet_count += 1
            self.byte_count += packet.length
            direction = self._classify_direction(packet.src_ip, packet.dst_ip)
            if direction == "outbound":
                self.outbound_packet_count += 1
                self.outbound_byte_count += packet.length
            else:
                self.inbound_packet_count += 1
                self.inbound_byte_count += packet.length
            self.protocols[packet.protocol] += 1
            self.protocol_bytes[packet.protocol] += packet.length
            module_snapshot = [self.module_manager.modules[key] for key in self._active_modules]
            expired = self._tracker.add_packet(packet)
            expired_flows = [expired] if expired is not None else []
            expired_flows.extend(self._tracker.expire_idle(now))
            stats = self.stats()
        self.emit({"type": "packet", "packet": packet, "direction": direction, "stats": stats})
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
            self.flow_protocols[flow.protocol] += 1
            self.total_flow_duration += flow.duration_seconds
            direction = self._classify_direction(flow.src_ip, flow.dst_ip)
            module_snapshot = [self.module_manager.modules[key] for key in self._active_modules]
            # Capture callbacks and idle maintenance can process different
            # completed flows concurrently. Serialize all stateful adaptive
            # updates with status snapshots under the engine lock.
            drift_signals = self.adaptive.observe(flow.features)
            novelty_event = self.novelty.observe(flow)
            adaptive_status = self.adaptive.status()
            novelty_status = self.novelty.status()
            if novelty_event is not None:
                self.alert_count += 1
                if flow.flow_id not in self._suspicious_flow_ids:
                    self._suspicious_flow_ids.append(flow.flow_id)
                    self.suspicious_flow_count += 1
        if novelty_event is not None:
            self.emit(novelty_event)
        for module in module_snapshot:
            try:
                module.on_flow(flow)
            except Exception as exc:
                self.emit({"type": "module_error", "module_id": getattr(module, "module_id", "unknown"),
                           "message": f"Model inference failed: {exc}"})
        with self._lock:
            is_suspicious = flow.flow_id in self._suspicious_flow_ids
        self.emit({"type": "flow_summary", "flow": flow, "direction": direction,
                   "is_suspicious": is_suspicious,
                   "stats": self.stats(),
                   "adaptive_status": adaptive_status,
                   "novelty_status": novelty_status})
        for signal in drift_signals:
            self.emit({"type": "concept_drift", "signal": {
                "feature": signal.feature, "value": signal.value,
                "score": signal.score, "detected_at": signal.detected_at,
                "detector": signal.detector,
            }, "adaptive_status": adaptive_status})

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "packets": self.packet_count,
                "bytes": self.byte_count,
                "inbound_packets": self.inbound_packet_count,
                "outbound_packets": self.outbound_packet_count,
                "inbound_bytes": self.inbound_byte_count,
                "outbound_bytes": self.outbound_byte_count,
                "flows": self.flow_count,
                "new_flows": self._tracker.created_count,
                "expired_flows": self.flow_count,
                "alerts": self.alert_count,
                "suspicious_flows": self.suspicious_flow_count,
                "avg_flow_duration": (self.total_flow_duration / self.flow_count) if self.flow_count else 0.0,
                "active_flows": len(self._tracker),
                "protocols": dict(self.protocols),
                "protocol_bytes": dict(self.protocol_bytes),
                "flow_protocols": dict(self.flow_protocols),
                "capture_errors": self.capture_error_count,
                "last_capture_error": self.last_capture_error,
                "local_ips": sorted(self._local_ips),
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
        with self._lock:
            return self.adaptive.status()
