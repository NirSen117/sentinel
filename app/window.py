"""Native PySide6 desktop application for Sentinel V1.2.7."""
from __future__ import annotations

import csv
import json
import logging
import secrets
import socket
import threading
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt, QThread, QTimer, QUrl, Signal
from PySide6.QtGui import QColor, QDesktopServices, QIcon
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QDialog, QFileDialog, QFrame,
    QGridLayout, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMainWindow,
    QMessageBox, QPushButton, QScrollArea, QSpinBox, QSplitter, QStackedWidget,
    QTabWidget, QTableWidget, QTableWidgetItem, QTextEdit, QToolButton,
    QVBoxLayout, QWidget,
)

from app.theme import APP_STYLESHEET, PALETTE, format_bps, format_bytes, format_duration
from app.widgets import (
    CompactLiveTrafficChart, MainLiveTrafficChart, MetricCard,
    NetworkCommunicationMap, PanelFrame, ProtocolDistributionPanel,
    SecurityActivity24hChart, ShapBarChart, make_badge,
)
from src.app_paths import ensure_runtime_dirs, get_bundle_dir, get_state_dir
from src.event_store import (
    audit, get_event, list_events, save_events, save_live_behavior_event,
    save_live_drift_event, save_live_novelty_event, update_status,
)
from src.policy_config import load_config, save_config

LOG = logging.getLogger(__name__)

APP_VERSION = "V1.2.7"
RESEARCH_TITLE = "An Adaptive and Modular Framework for Detecting Evolving Cyber Threats."

PAGES = [
    "Security Overview",
    "Live Analysis",
    "Live Network Monitoring",
    "Network Intrusion Detection",
    "Endpoint Monitoring",
    "Malware Detection",
    "Adaptive Detection",
    "Unknown Threat Investigation",
    "Explainable AI",
    "Alerts and Incidents",
    "Reports and Analytics",
    "Models and Datasets",
    "Module Manager",
    "Settings and System Information",
    "Android Simulator",
]

NAV_GROUPS = {
    "OVERVIEW": (0, 1),
    "NETWORK SECURITY": (2, 3),
    "ENDPOINT SECURITY": (4, 5),
    "THREAT INTELLIGENCE": (6, 7, 8),
    "OPERATIONS": (9, 10),
    "MANAGEMENT": (11, 12, 13),
    "DEVELOPMENT UTILITIES": (14,),
}

NAV_ICONS = ["◈", "▶", "⌁", "⬡", "⊡", "⬢", "◌", "⌖", "✳", "⚑", "▤", "◫", "⊞", "⚙", "↗"]


class Job(QThread):
    succeeded = Signal(object)
    failed = Signal(str)
    progress = Signal(str)

    def __init__(self, fn):
        super().__init__()
        self.fn = fn

    def run(self):
        try:
            self.succeeded.emit(self.fn())
        except Exception as exc:
            LOG.exception("Desktop task failed")
            self.failed.emit(str(exc))


class CaptureJob(QThread):
    packet_seen = Signal(object)
    packet_batch = Signal(object)
    started = Signal()
    completed = Signal(object)
    failed = Signal(str)

    def __init__(self, interface: str, packet_limit: int, output: Path):
        super().__init__()
        self.interface = interface
        self.packet_limit = packet_limit
        self.output = output
        self.stop_requested = threading.Event()

    def stop(self):
        self.stop_requested.set()

    def run(self):
        try:
            from scapy.all import ARP, ICMP, IP, IPv6, TCP, UDP, sniff, wrpcap

            pending_ui_rows: deque[dict[str, Any]] = deque(maxlen=50)
            pending_ui_packets = 0
            pending_ui_bytes = 0
            last_ui_flush = time.monotonic()

            def flush_ui_rows():
                nonlocal last_ui_flush, pending_ui_packets, pending_ui_bytes
                if pending_ui_packets:
                    self.packet_batch.emit({
                        "rows": list(pending_ui_rows),
                        "packets": pending_ui_packets,
                        "bytes": pending_ui_bytes,
                    })
                    pending_ui_rows.clear()
                    pending_ui_packets = 0
                    pending_ui_bytes = 0
                    last_ui_flush = time.monotonic()

            def on_packet(packet):
                nonlocal pending_ui_packets, pending_ui_bytes
                source = destination = "—"
                if packet.haslayer(IP):
                    source, destination = packet[IP].src, packet[IP].dst
                elif packet.haslayer(IPv6):
                    source, destination = packet[IPv6].src, packet[IPv6].dst
                elif packet.haslayer(ARP):
                    source, destination = packet[ARP].psrc, packet[ARP].pdst
                protocol = (
                    "TCP" if packet.haslayer(TCP)
                    else "UDP" if packet.haslayer(UDP)
                    else "ICMP" if packet.haslayer(ICMP)
                    else packet.lastlayer().name
                )
                row = {
                    "time": time.strftime("%H:%M:%S"),
                    "source": source,
                    "destination": destination,
                    "protocol": protocol,
                    "bytes": len(packet),
                }
                # Keep the per-record signal for non-UI observers; the desktop
                # subscribes to bounded batches so Qt's event queue cannot grow
                # once per captured packet.
                self.packet_seen.emit(row)
                pending_ui_rows.append(row)
                pending_ui_packets += 1
                pending_ui_bytes += row["bytes"]
                if time.monotonic() - last_ui_flush >= 0.25:
                    flush_ui_rows()

            # Use bounded, synchronous sniff calls instead of AsyncSniffer.stop().
            # On Windows Scapy may attempt to create a second layer-2 socket from
            # stop(), which fails on systems without its WinPcap compatibility
            # backend even when the original capture socket was already active.
            # A one-second timeout gives the Stop button a bounded response time
            # without opening another capture socket.
            packets = []
            started = False
            limit = max(1, int(self.packet_limit))
            while not self.stop_requested.is_set() and len(packets) < limit:
                remaining = limit - len(packets)
                batch = sniff(
                    iface=self.interface,
                    prn=on_packet,
                    store=True,
                    count=remaining,
                    timeout=1,
                )
                packets.extend(batch or [])
                flush_ui_rows()
                if not started:
                    started = True
                    self.started.emit()
            self.output.parent.mkdir(parents=True, exist_ok=True)
            flush_ui_rows()
            if packets:
                wrpcap(str(self.output), packets)
            self.completed.emit({"packets": len(packets), "pcap": str(self.output) if packets else ""})
        except Exception as exc:
            LOG.exception("Network capture failed")
            self.failed.emit(str(exc))


class LiveFlowEngineJob(QThread):
    event_received = Signal(object)
    failed = Signal(str)

    def __init__(self, interface: str, nids_rules: dict | None = None, module_states: dict[str, bool] | None = None):
        super().__init__()
        self.interface = interface
        self.nids_rules = dict(nids_rules or {})
        self.module_states = dict(module_states or {"nids": True, "endpoint_telemetry": False})
        self.stop_event = threading.Event()
        self.engine = None
        self._capture_stopped = threading.Event()
        self._last_progress_at = 0.0
        self._last_packets = 0
        self._last_bytes = 0
        self._last_in_bytes = 0
        self._last_out_bytes = 0
        self._last_new_flows = 0
        self._pending_flow_summaries: list[dict[str, Any]] = []
        self._last_flow_batch_at = time.monotonic()
        self._flow_batch_lock = threading.Lock()

    def stop(self):
        self.stop_event.set()

    def _forward(self, event):
        if event.get("type") == "capture_stopped":
            self._capture_stopped.set()
            self._flush_flow_summaries()
        if event.get("type") == "packet":
            now = time.monotonic()
            if now - self._last_progress_at >= 1.0:
                stats = event.get("stats", {})
                elapsed = max(now - self._last_progress_at, 1.0) if self._last_progress_at else 1.0
                packets = int(stats.get("packets", 0))
                byte_count = int(stats.get("bytes", 0))
                in_bytes = int(stats.get("inbound_bytes", 0))
                out_bytes = int(stats.get("outbound_bytes", 0))
                new_flows = int(stats.get("new_flows", 0))
                self.event_received.emit({
                    "type": "capture_progress",
                    "stats": stats,
                    "packets_per_second": max(0, packets - self._last_packets) / elapsed,
                    "bytes_per_second": max(0, byte_count - self._last_bytes) / elapsed,
                    "inbound_bps": max(0, in_bytes - self._last_in_bytes) / elapsed,
                    "outbound_bps": max(0, out_bytes - self._last_out_bytes) / elapsed,
                    "new_flows_per_second": max(0, new_flows - self._last_new_flows) / elapsed,
                })
                self._last_progress_at = now
                self._last_packets = packets
                self._last_bytes = byte_count
                self._last_in_bytes = in_bytes
                self._last_out_bytes = out_bytes
                self._last_new_flows = new_flows
            return
        if event.get("type") == "flow_summary":
            now = time.monotonic()
            with self._flow_batch_lock:
                self._pending_flow_summaries.append(event)
                should_flush = len(self._pending_flow_summaries) >= 64 or now - self._last_flow_batch_at >= 0.2
            if should_flush:
                self._flush_flow_summaries(now)
            return
        self.event_received.emit(event)

    def _flush_flow_summaries(self, now: float | None = None) -> None:
        with self._flow_batch_lock:
            if not self._pending_flow_summaries:
                return
            batch = self._pending_flow_summaries
            self._pending_flow_summaries = []
            self._last_flow_batch_at = now if now is not None else time.monotonic()
        self.event_received.emit({"type": "flow_batch", "events": batch})

    def run(self):
        try:
            import importlib
            DetectionEngine = importlib.import_module("sentinel.engine").DetectionEngine
            config = {
                "capture": {"interface": self.interface, "idle_timeout_seconds": 5.0, "max_flow_seconds": 120.0},
                "modules": self.module_states,
                "models": {},
                "nids_rules": self.nids_rules,
                "adaptive": {"enabled": True, "delta": 0.005, "threshold": 8.0, "history_size": 5000},
            }
            self.engine = DetectionEngine(config, self._forward)
            self.engine.start_capture(self.interface)
            while not self.stop_event.wait(0.2):
                self._flush_flow_summaries()
                # A Scapy capture worker can terminate on a permission, driver,
                # or interface error without stopping this Qt thread. Observe
                # the engine's terminal callback and release its resources.
                if self._capture_stopped.is_set():
                    break
            try:
                self.engine.close()
            finally:
                self._flush_flow_summaries()
                self.engine = None
        except Exception as exc:
            LOG.exception("Live flow engine failed")
            self.failed.emit(str(exc))


class HostTelemetryJob(QThread):
    snapshot = Signal(object)
    failed = Signal(str)

    def __init__(self, interval_seconds: int = 10):
        super().__init__()
        self.interval_seconds = max(5, int(interval_seconds))
        self.stop_event = threading.Event()

    def stop(self):
        self.stop_event.set()

    def run(self):
        import pandas as pd
        from src.host_guard import collect_system_summary, scan_network_connections, scan_running_processes

        active = set()
        while not self.stop_event.is_set():
            try:
                system_info = collect_system_summary()
                processes = scan_running_processes()
                connections = scan_network_connections()
                findings = processes["findings"] + connections["findings"]
                current = set()
                new_findings = []
                for item in findings:
                    signature = (item.get("pid"), item.get("exe"), item.get("remote_addr"), item.get("reason"))
                    current.add(signature)
                    if signature not in active:
                        new_findings.append(item)
                active = current
                if new_findings:
                    rows = [{
                        "prediction": 1,
                        "prediction_label": f"HOST_{str(x.get('severity', 'medium')).upper()}_RISK",
                        "confidence": 0.92 if str(x.get("severity")).lower() == "high" else 0.72,
                    } for x in new_findings]
                    save_events("HOST_GUARD", pd.DataFrame(rows), "local host telemetry", pd.DataFrame(new_findings))
                self.snapshot.emit({
                    "time": time.strftime("%H:%M:%S"),
                    "system": system_info,
                    "processes": processes["scanned_processes"],
                    "process_rows": processes["processes"],
                    "connections": connections["scanned_connections"],
                    "connection_rows": connections["connections"],
                    "findings": findings,
                    "new_findings": len(new_findings),
                    "network_note": connections.get("note"),
                })
            except Exception as exc:
                LOG.exception("Live host telemetry cycle failed")
                self.failed.emit(str(exc))
            self.stop_event.wait(self.interval_seconds)


class LiveFeatureFeedJob(QThread):
    status = Signal(str)
    batch_done = Signal(object)
    failed = Signal(str)

    def __init__(self, module: str, task: str, model_name: str, folder: Path, poll_seconds: int = 1):
        super().__init__()
        self.module = module
        self.task = task
        self.model_name = model_name
        self.folder = folder
        self.poll_seconds = max(1, int(poll_seconds))
        self.stop_event = threading.Event()
        self.processed = {}
        self.first_seen = {}
        self.novelty = None
        self.confidence_drift = None

    def stop(self):
        self.stop_event.set()

    def _load_novelty(self):
        if self.novelty is not None:
            return self.novelty
        import joblib
        import numpy as np
        import pandas as pd
        from sklearn.ensemble import IsolationForest
        from src.platform_inference import nids_features

        root = get_bundle_dir()
        sample = root / "data" / "processed" / "cicids2017_sample_100k.csv"
        features = nids_features()
        frame = pd.read_csv(sample, usecols=features + ["Binary_Label"], low_memory=False)
        benign = frame.loc[pd.to_numeric(frame["Binary_Label"], errors="coerce") == 0, features]
        if len(benign) < 50:
            raise ValueError("The bundled CICIDS baseline does not contain enough benign rows for live novelty scoring.")
        baseline = benign.sample(n=min(20000, len(benign)), random_state=42)
        x = baseline.apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0)
        model = IsolationForest(n_estimators=100, contamination="auto", random_state=42, n_jobs=-1)
        model.fit(x)
        scores = model.score_samples(x)
        threshold = float(np.quantile(scores, 0.05))
        self.novelty = (model, threshold, features)
        self.confidence_drift = __import__("src.adaptive_monitor", fromlist=["WindowDriftMonitor"]).WindowDriftMonitor(window=100, threshold=0.5)
        path = get_state_dir() / "outputs" / "models" / "sentinel_live_isolation_forest.joblib"
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({"model": model, "threshold": threshold, "features": features}, path)
        return self.novelty

    def _process_file(self, path: Path, signature):
        import numpy as np
        import pandas as pd
        from src.malware_pipeline import predict_malware
        from src.platform_inference import predict_nids

        frame = pd.read_csv(path, low_memory=False)
        if self.module == "NIDS":
            results = predict_nids(frame, task=self.task, model_name=self.model_name)
        else:
            results = predict_malware(frame, task=self.task, model_name=self.model_name)
        details = {
            "module": self.module,
            "file": str(path),
            "rows": len(results),
            "predictions": results["prediction_label"].astype(str).value_counts().to_dict(),
            "novelty_rows": None,
            "drift_events": [],
            "novelty_note": None,
        }
        if self.module == "NIDS":
            try:
                model, threshold, features = self._load_novelty()
                x = frame[features].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0)
                scores = model.score_samples(x)
                details["novelty_rows"] = int((scores < threshold).sum())
                details["minimum_anomaly_score"] = float(np.min(scores)) if len(scores) else None
                if "confidence" in results and self.confidence_drift:
                    drift_events = [event for value in results["confidence"].fillna(0) if (event := self.confidence_drift.update(float(value)))]
                    details["drift_events"] = drift_events
                    for event in drift_events:
                        audit("nids_live_feed", "confidence_distribution_drift", {**event, "source_file": str(path), "note": "Drift signal only; not an attack verdict."})
            except Exception as exc:
                LOG.exception("Optional NIDS novelty/drift scoring failed")
                details["novelty_note"] = str(exc)
        save_events(self.module, results, str(path), frame)
        self.processed[path] = signature
        self.batch_done.emit(details)

    def run(self):
        self.folder.mkdir(parents=True, exist_ok=True)
        self.status.emit(f"Watching {self.folder} · finalized CSV files only; files are left in place.")
        while not self.stop_event.wait(self.poll_seconds):
            for path in sorted(self.folder.glob("*.csv")):
                try:
                    stat = path.stat()
                    signature = (stat.st_size, stat.st_mtime_ns)
                    if self.processed.get(path) == signature:
                        continue
                    last = self.first_seen.get(path)
                    if last is None or last[0] != signature:
                        self.first_seen[path] = (signature, time.monotonic())
                        continue
                    if time.monotonic() - last[1] < 2:
                        continue
                    self.status.emit(f"Scoring live feature feed: {path.name}")
                    self._process_file(path, signature)
                    self.status.emit(f"Watching {self.folder} · latest: {path.name}")
                except Exception as exc:
                    LOG.exception("Live feature feed failed for %s", path)
                    self.status.emit(f"Feed error in {path.name}: {exc}")
                    try:
                        stat = path.stat()
                        self.processed[path] = (stat.st_size, stat.st_mtime_ns)
                    except OSError:
                        pass


class LiveFileWatchJob(QThread):
    status = Signal(str)
    item_done = Signal(object)

    def __init__(self, folder: Path, poll_seconds: int = 2):
        super().__init__()
        self.folder = folder
        self.poll_seconds = max(1, int(poll_seconds))
        self.stop_event = threading.Event()
        self.processed = {}
        self.first_seen = {}

    def stop(self):
        self.stop_event.set()

    def run(self):
        from src.scanner_agent import scan_any_file
        self.folder.mkdir(parents=True, exist_ok=True)
        self.status.emit(f"Watching {self.folder} · files are scanned and retained; quarantine is off.")
        while not self.stop_event.wait(self.poll_seconds):
            for path in sorted(self.folder.iterdir()):
                if not path.is_file():
                    continue
                try:
                    stat = path.stat()
                    signature = (stat.st_size, stat.st_mtime_ns)
                    if self.processed.get(path) == signature:
                        continue
                    last = self.first_seen.get(path)
                    if last is None or last[0] != signature:
                        self.first_seen[path] = (signature, time.monotonic())
                        continue
                    if time.monotonic() - last[1] < 2:
                        continue
                    result = scan_any_file(path, detector="auto", quarantine_flagged=False)
                    self.processed[path] = signature
                    self.item_done.emit(result)
                except Exception as exc:
                    LOG.exception("Live file scan failed for %s", path)
                    self.status.emit(f"File scan error · {path.name}: {exc}")


class SafeNidsDemoJob(QThread):
    """Replay labeled CICIDS rows through NIDS without generating network traffic."""
    record_ready = Signal(object)
    status = Signal(str)
    failed = Signal(str)

    def __init__(self, interval_seconds: float = 1.5, records_per_class: int = 12):
        super().__init__()
        self.interval_seconds = max(0.2, float(interval_seconds))
        self.records_per_class = max(1, int(records_per_class))
        self.stop_event = threading.Event()

    def stop(self):
        self.stop_event.set()

    def run(self):
        try:
            import pandas as pd
            from src.platform_inference import nids_features, predict_nids

            sample = get_bundle_dir() / "data" / "processed" / "cicids2017_sample_100k.csv"
            if not sample.exists():
                raise FileNotFoundError("The bundled CICIDS2017 sample is missing.")
            features = nids_features()
            frame = pd.read_csv(sample, usecols=features + ["Binary_Label"], low_memory=False)
            labels = pd.to_numeric(frame["Binary_Label"], errors="coerce")
            benign = frame.loc[labels == 0].sample(n=min(self.records_per_class, int((labels == 0).sum())), random_state=41)
            attacks = frame.loc[labels == 1].sample(n=min(self.records_per_class, int((labels == 1).sum())), random_state=42)
            if benign.empty or attacks.empty:
                raise ValueError("The bundled CICIDS sample must contain both benign and attack examples.")
            selected = []
            for index in range(max(len(benign), len(attacks))):
                if index < len(benign):
                    selected.append((benign.iloc[index], "BENIGN"))
                if index < len(attacks):
                    selected.append((attacks.iloc[index], "ATTACK"))
            total = len(selected)
            feature_rows = pd.DataFrame([record[features].to_dict() for record, _ in selected])
            predictions = predict_nids(feature_rows, task="binary", model_name="LGBMClassifier")
            self.status.emit(f"Safe demo replay: 0/{total} labeled CICIDS examples")
            for index, ((_record, expected), feature_record) in enumerate(zip(selected, feature_rows.to_dict(orient="records")), 1):
                if self.stop_event.is_set():
                    break
                features_frame = pd.DataFrame([feature_record])
                prediction = predictions.iloc[[index - 1]].reset_index(drop=True)
                save_events("NIDS_DEMO", prediction, "SAFE_DEMO_REPLAY · CICIDS2017 labeled sample", features_frame)
                predicted = str(prediction.iloc[0]["prediction_label"])
                confidence = float(prediction.iloc[0].get("confidence", 0.0) or 0.0)
                self.record_ready.emit({
                    "index": index,
                    "total": total,
                    "reference": expected,
                    "prediction": predicted,
                    "confidence": confidence,
                    "correct": predicted == expected,
                })
                self.status.emit(f"Safe demo replay: {index}/{total} · reference {expected} · model {predicted}")
                if index < total:
                    self.stop_event.wait(self.interval_seconds)
            self.status.emit("Safe demo replay stopped." if self.stop_event.is_set() else f"Safe demo replay complete · {total} labeled examples")
        except Exception as exc:
            LOG.exception("Safe NIDS demo replay failed")
            self.failed.emit(str(exc))


class MobileControllerJob(QThread):
    listening = Signal(str)
    traffic_observed = Signal(object)
    failed = Signal(str)

    def __init__(self, token, port: int = 8766):
        super().__init__()
        self.token = token
        self.port = int(port)
        self.server = None
        self.stop_requested = threading.Event()

    def stop(self):
        self.stop_requested.set()
        if self.server is not None and self.isRunning():
            threading.Thread(target=self.server.shutdown, daemon=True).start()

    def _record_traffic(self, event):
        if event["transition"]:
            from src.event_store import save_traffic_observation
            save_traffic_observation(
                event["mode"], event["peer_ip"], event["window_count"],
                event["window_seconds"], event["threshold"],
            )
        self.traffic_observed.emit(event)

    def run(self):
        from src.mobile_controller import create_mobile_server
        try:
            server = create_mobile_server("0.0.0.0", self.port, self.token, self._record_traffic)
            self.server = server
            if self.stop_requested.is_set():
                server.server_close()
                return
            self.listening.emit(local_lan_address())
            server.serve_forever(poll_interval=0.25)
        except Exception as exc:
            LOG.exception("Android demo controller failed")
            self.failed.emit(str(exc))
        finally:
            if self.server is not None:
                self.server.server_close()
                self.server = None


class EventInvestigationDialog(QDialog):
    """Detailed event investigation modal with analyst status & notes editing."""

    def __init__(self, event: dict[str, Any], parent=None):
        super().__init__(parent)
        self.event = event
        self.setWindowTitle(f"Event Investigation · {event.get('prediction', 'Finding')}")
        self.resize(680, 520)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(10)

        header = QHBoxLayout()
        title = QLabel(str(event.get("prediction", "Finding")))
        title.setStyleSheet(f"font-size:13pt; font-weight:700; color:{PALETTE['text']};")
        sev = str(event.get("severity", "info")).upper()
        tone = {"HIGH": "danger", "CRITICAL": "danger", "MEDIUM": "warning", "LOW": "info"}.get(sev, "muted")
        header.addWidget(title)
        header.addStretch(1)
        header.addWidget(make_badge(sev, tone))
        header.addWidget(make_badge(str(event.get("status", "open")).upper(), "accent"))
        layout.addLayout(header)

        meta = QLabel(
            f"Event ID: {event.get('event_id')} · Module: {event.get('module')} · "
            f"Source: {event.get('source_file') or 'N/A'} · Occurrences: {event.get('occurrence_count', 1)}\n"
            f"Created (UTC): {event.get('created_utc')} · Last Seen: {event.get('last_seen_utc') or event.get('created_utc')}"
        )
        meta.setWordWrap(True)
        meta.setStyleSheet(f"color:{PALETTE['text_secondary']}; font-size:8.5pt;")
        layout.addWidget(meta)

        layout.addWidget(QLabel("Evidence & Event Payload"))
        payload = QTextEdit()
        payload.setReadOnly(True)
        try:
            parsed = json.loads(event.get("record_json") or "{}")
        except Exception:
            parsed = {"raw": event.get("record_json")}
        payload.setPlainText(json.dumps(parsed, indent=2, default=str))
        layout.addWidget(payload, 1)

        controls = QHBoxLayout()
        self.status_combo = QComboBox()
        self.status_combo.addItems(["open", "investigating", "resolved", "false_positive"])
        idx = self.status_combo.findText(str(event.get("status", "open")))
        if idx >= 0:
            self.status_combo.setCurrentIndex(idx)
        self.notes_edit = QLineEdit(str(event.get("analyst_notes", "")))
        self.notes_edit.setPlaceholderText("Add analyst investigation notes…")
        save_btn = QPushButton("Save Status & Notes")
        save_btn.setObjectName("action")
        save_btn.clicked.connect(self._save)
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.reject)
        controls.addWidget(QLabel("Status"))
        controls.addWidget(self.status_combo)
        controls.addWidget(self.notes_edit, 1)
        controls.addWidget(save_btn)
        controls.addWidget(close_btn)
        layout.addLayout(controls)

    def _save(self):
        update_status(self.event["event_id"], self.status_combo.currentText(), notes=self.notes_edit.text())
        self.accept()


def local_lan_address() -> str:
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("192.0.2.1", 9))
        address = probe.getsockname()[0]
        if not address.startswith("127."):
            return address
    except OSError:
        pass
    finally:
        probe.close()
    try:
        for entry in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            address = entry[4][0]
            if not address.startswith(("127.", "169.254.")):
                return address
    except OSError:
        pass
    return "<connect-to-Wi-Fi>"


def table(headers: list[str]) -> QTableWidget:
    result = QTableWidget(0, len(headers))
    result.setHorizontalHeaderLabels(headers)
    result.setAlternatingRowColors(True)
    result.horizontalHeader().setStretchLastSection(True)
    result.verticalHeader().setVisible(False)
    result.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
    result.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    result.setSortingEnabled(True)
    return result


@lru_cache(maxsize=2)
def malware_model_status(task: str) -> tuple[tuple[str, str], ...]:
    """Load-check project-owned MalMem estimators once before exposing them in the UI."""
    if task not in ("binary", "multiclass"):
        return ()
    from src.malware_pipeline import list_pretrained_malware_models, load_pretrained_malware_artifacts

    status = []
    for model_name in list_pretrained_malware_models(task):
        try:
            model, preprocessor, _labels = load_pretrained_malware_artifacts(task=task, model_name=model_name)
            if not callable(getattr(model, "predict", None)):
                raise TypeError("loaded artifact does not provide predict()")
        except Exception as exc:
            reason = f"{type(exc).__name__}: {exc}"
            LOG.warning("Excluding unavailable MalMem model %s (%s): %s", model_name, task, reason)
            status.append((model_name, reason))
        else:
            status.append((model_name, ""))
            del model, preprocessor
    return tuple(status)


def available_malware_models(task: str) -> list[str]:
    return [name for name, error in malware_model_status(task) if not error]


def nids_model_availability(task: str) -> tuple[list[str], dict[str, str]]:
    from src.platform_inference import available_nids_models, unavailable_nids_models
    return available_nids_models(task), unavailable_nids_models(task)


def bundled_dataset(module: str) -> tuple[str, Path] | None:
    root = get_bundle_dir()
    if module == "NIDS":
        path = root / "data" / "processed" / "cicids2017_sample_100k.csv"
        label = "Bundled CICIDS2017 labeled flow sample (100k)"
    else:
        path = root / "data" / "CIC-MalMem-2022" / "raw" / "Obfuscated-MalMem2022.csv"
        label = "Bundled CIC-MalMem-2022 labeled memory dataset"
    return (label, path) if path.exists() else None


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except (ValueError, TypeError, AttributeError):
        return None


def _protocol_bucket(proto: str) -> str:
    p = str(proto or "").upper()
    if p == "TCP":
        return "TCP"
    if p == "UDP":
        return "UDP"
    if p in ("ICMP", "ICMPV6"):
        return "ICMP"
    return "Other"


class SentinelWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"Sentinel {APP_VERSION} | Enterprise Cyber Threat Monitoring")
        self.setWindowIcon(QIcon(str(get_bundle_dir() / "assets" / "sentinel.ico")))
        self.resize(1460, 920)
        self.setMinimumSize(1040, 680)
        self.setStyleSheet(APP_STYLESHEET)

        self.last_results = None
        self.last_frame = None
        self.last_task = "binary"
        self.last_model = "LGBMClassifier"
        self.last_module = "NIDS"
        self.shap_auto_started = False
        self.capture_packet_count = 0
        self.capture_byte_count = 0
        self.live_workers: dict[str, QThread] = {}
        self._active_jobs: set[QThread] = set()
        self.live_feed_widgets: dict[str, dict[str, Any]] = {}
        self.live_feed_folders: dict[str, Path] = {}
        self.live_research_widgets: dict[int, dict[str, Any]] = {}
        self.sidebar_collapsed = False
        self.nav_group_headers: dict[str, QToolButton] = {}
        self.nav_group_indices: dict[str, list[QPushButton]] = {}

        # Live network state (all populated only from real capture engine events)
        self._capture_status = "stopped"
        self._flow_capture_failed = False
        self._active_interface = ""
        self._last_stats: dict[str, Any] = {}
        self._last_progress_emit_ts = 0.0
        self._pending_detections_tick = 0
        self._pending_drifts_tick = 0
        self._live_flows: deque[dict[str, Any]] = deque(maxlen=2500)
        self._live_flow_index: dict[str, dict[str, Any]] = {}
        self._flow_page = 0
        self._flow_page_size = 50
        self._local_ips: set[str] = {"127.0.0.1", "::1"}
        self._module_enabled_states = {"nids": True, "endpoint_telemetry": False}
        self._latest_host_snapshot: dict[str, Any] | None = None
        self._available_interfaces: list[str] = []

        root = QWidget()
        outer = QHBoxLayout(root)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # Persistent left sidebar (256px desktop, collapsible to 68px icon rail)
        side = QFrame()
        self.sidebar = side
        side.setObjectName("sidebar")
        side.setFixedWidth(256)
        nav = QVBoxLayout(side)
        nav.setContentsMargins(10, 10, 10, 12)
        nav.setSpacing(6)

        brand_row = QHBoxLayout()
        self.brand_label = QLabel(f"◈  SENTINEL")
        self.brand_label.setObjectName("brand")
        self.version_badge = make_badge(APP_VERSION, "accent")
        brand_row.addWidget(self.brand_label)
        brand_row.addStretch(1)
        brand_row.addWidget(self.version_badge)
        nav.addLayout(brand_row)

        self.sidebar_toggle = QPushButton("‹  Collapse")
        self.sidebar_toggle.setToolTip("Collapse navigation to icon rail")
        self.sidebar_toggle.clicked.connect(self.toggle_sidebar)
        nav.addWidget(self.sidebar_toggle)

        self.nav_buttons: list[QPushButton] = [None] * len(PAGES)  # type: ignore[list-item]
        self.stack = QStackedWidget()
        for i in range(len(PAGES)):
            self.stack.addWidget(self.make_page(i))

        nav_scroll = QScrollArea()
        nav_scroll.setWidgetResizable(True)
        nav_scroll.setFrameShape(QFrame.Shape.NoFrame)
        nav_content = QWidget()
        nav_list = QVBoxLayout(nav_content)
        nav_list.setContentsMargins(0, 2, 0, 2)
        nav_list.setSpacing(2)

        for group, indices in NAV_GROUPS.items():
            group_button = QToolButton()
            group_button.setObjectName("navGroup")
            group_button.setText(f"⌄  {group}")
            group_button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextOnly)
            group_button.setCheckable(True)
            group_button.setChecked(True)
            nav_list.addWidget(group_button)
            self.nav_group_headers[group] = group_button
            group_buttons = []
            for index in indices:
                button = QPushButton(f"{NAV_ICONS[index]}   {PAGES[index]}")
                button.setObjectName("navPage")
                button.setToolTip(PAGES[index])
                button.clicked.connect(lambda _checked=False, idx=index: self.navigate(idx))
                nav_list.addWidget(button)
                self.nav_buttons[index] = button
                group_buttons.append(button)
            self.nav_group_indices[group] = group_buttons
            group_button.toggled.connect(
                lambda expanded, buttons=group_buttons, ctrl=group_button, name=group: (
                    [b.setVisible(expanded) for b in buttons],
                    ctrl.setText(f"{'⌄' if expanded else '›'}  {name}"),
                )
            )
        nav_list.addStretch(1)
        nav_scroll.setWidget(nav_content)
        nav.addWidget(nav_scroll, 1)

        # Sidebar footer: version, operating mode, overall system health
        footer = QFrame()
        footer.setObjectName("subpanel")
        footer_lay = QVBoxLayout(footer)
        footer_lay.setContentsMargins(8, 7, 8, 7)
        footer_lay.setSpacing(3)
        profile = str(load_config().get("profile", "desktop")).upper()
        self.nav_mode_label = QLabel(f"●  {profile} MODE · {APP_VERSION}")
        self.nav_mode_label.setStyleSheet(f"color:{PALETTE['text_secondary']}; font-size:7.5pt; font-weight:600;")
        self.nav_status_label = QLabel("System Health: Ready")
        self.nav_status_label.setStyleSheet(f"color:{PALETTE['accent']}; font-size:7.5pt;")
        footer_lay.addWidget(self.nav_mode_label)
        footer_lay.addWidget(self.nav_status_label)
        self.sidebar_footer = footer
        nav.addWidget(footer)

        # Right main area (topbar + stacked pages)
        main_col = QWidget()
        main_vbox = QVBoxLayout(main_col)
        main_vbox.setContentsMargins(0, 0, 0, 0)
        main_vbox.setSpacing(0)

        topbar = QFrame()
        topbar.setObjectName("topbar")
        topbar.setFixedHeight(44)
        top_lay = QHBoxLayout(topbar)
        top_lay.setContentsMargins(18, 6, 18, 6)
        top_lay.setSpacing(10)
        self.topbar_crumb = QLabel("OVERVIEW  /  Security Overview")
        self.topbar_crumb.setStyleSheet(f"color:{PALETTE['text_secondary']}; font-weight:600; font-size:8.5pt;")
        self.topbar_research = QLabel(RESEARCH_TITLE)
        self.topbar_research.setStyleSheet(f"color:{PALETTE['text_muted']}; font-size:8pt;")
        self.topbar_capture_badge = make_badge("CAPTURE: STOPPED", "muted")
        self.topbar_health_badge = make_badge("HEALTH: READY", "accent")
        top_lay.addWidget(self.topbar_crumb)
        top_lay.addWidget(self.topbar_research, 1)
        top_lay.addWidget(self.topbar_capture_badge)
        top_lay.addWidget(self.topbar_health_badge)

        main_vbox.addWidget(topbar)
        main_vbox.addWidget(self.stack, 1)

        outer.addWidget(side)
        outer.addWidget(main_col, 1)
        self.setCentralWidget(root)

        # 1-second timer to advance live charts with 0 throughput during quiet capture intervals
        self.live_chart_timer = QTimer(self)
        self.live_chart_timer.setInterval(1000)
        self.live_chart_timer.timeout.connect(self._on_live_chart_tick)
        self.live_chart_timer.start()

        # Live capture can complete many flows in a short interval. Coalesce
        # expensive table and event-store dashboard renders to keep Qt responsive.
        self.flow_table_refresh_timer = QTimer(self)
        self.flow_table_refresh_timer.setSingleShot(True)
        self.flow_table_refresh_timer.setInterval(250)
        self.flow_table_refresh_timer.timeout.connect(self.refresh_flow_table)
        self.overview_refresh_timer = QTimer(self)
        self.overview_refresh_timer.setSingleShot(True)
        self.overview_refresh_timer.setInterval(5000)
        self.overview_refresh_timer.timeout.connect(self.refresh_overview_dashboard)

        self.refresh_interfaces()
        self.refresh_overview_dashboard()
        self.navigate(0)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if event.size().width() < 1140 and not self.sidebar_collapsed:
            self.toggle_sidebar()

    def navigate(self, index: int) -> None:
        self.stack.setCurrentIndex(index)
        for i, button in enumerate(self.nav_buttons):
            button.setObjectName("active" if i == index else "navPage")
            button.style().unpolish(button)
            button.style().polish(button)
        group_name = next((g for g, idxs in NAV_GROUPS.items() if index in idxs), "SENTINEL")
        self.topbar_crumb.setText(f"{group_name}  /  {PAGES[index]}")
        if index == 8 and not self.shap_auto_started:
            self.shap_auto_started = True
            QTimer.singleShot(0, lambda: self.start_shap_explanation("sample"))

    def toggle_sidebar(self) -> None:
        self.sidebar_collapsed = not self.sidebar_collapsed
        if self.sidebar_collapsed:
            self.sidebar.setFixedWidth(68)
            self.brand_label.setText("◈")
            self.version_badge.hide()
            self.sidebar_toggle.setText("›")
            self.sidebar_toggle.setToolTip("Expand navigation")
            self.sidebar_toggle.setFixedWidth(44)
            self.sidebar_footer.hide()
            for header in self.nav_group_headers.values():
                header.hide()
            for index, button in enumerate(self.nav_buttons):
                button.setText(NAV_ICONS[index])
                button.setFixedWidth(44)
                button.setFixedHeight(36)
                button.setToolTip(PAGES[index])
                button.show()
        else:
            self.sidebar.setFixedWidth(256)
            self.brand_label.setText("◈  SENTINEL")
            self.version_badge.show()
            self.sidebar_toggle.setText("‹  Collapse")
            self.sidebar_toggle.setToolTip("Collapse navigation to icon rail")
            self.sidebar_toggle.setMinimumWidth(0)
            self.sidebar_toggle.setMaximumWidth(16777215)
            self.sidebar_footer.show()
            for group, header in self.nav_group_headers.items():
                header.show()
                for index in NAV_GROUPS[group]:
                    button = self.nav_buttons[index]
                    button.setText(f"{NAV_ICONS[index]}   {PAGES[index]}")
                    button.setMinimumWidth(0)
                    button.setMaximumWidth(16777215)
                    button.setFixedHeight(34)
                    button.setToolTip(f"Open {PAGES[index]}")
                    button.setVisible(header.isChecked())

    def content_page(self, title: str, subtitle: str) -> tuple[QScrollArea, QVBoxLayout]:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(20, 16, 20, 18)
        layout.setSpacing(12)
        head = QVBoxLayout()
        head.setSpacing(2)
        title_lbl = QLabel(title)
        title_lbl.setObjectName("pageTitle")
        head.addWidget(title_lbl)
        if subtitle:
            sub_lbl = QLabel(subtitle)
            sub_lbl.setObjectName("muted")
            sub_lbl.setWordWrap(True)
            head.addWidget(sub_lbl)
        layout.addLayout(head)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidget(page)
        return scroll, layout

    def make_page(self, index: int) -> QWidget:
        if index == 0:
            return self.security_overview_page()
        if index == 1:
            return self.live_analysis_page()
        if index == 2:
            return self.live_monitor_page()
        if index == 3:
            return self.inference_page("NIDS")
        if index == 4:
            return self.endpoint_monitoring_page()
        if index == 5:
            return self.inference_page("MALWARE")
        if index in (6, 7):
            return self.live_research_page(index)
        if index == 8:
            return self.explainable_ai_page()
        if index == 9:
            return self.events_page()
        if index == 10:
            return self.reports_page()
        if index == 11:
            return self.models_page()
        if index == 12:
            return self.module_manager_page()
        if index == 13:
            return self.settings_page()
        return self.android_simulator_page()

    # ------------------------------------------------------------------
    # Page 0: Security Overview (Section 4)
    # ------------------------------------------------------------------
    def security_overview_page(self) -> QWidget:
        page, layout = self.content_page(
            "Security Overview",
            "Enterprise telemetry posture across live network capture, behavioral rules, endpoint checks, and statistical drift.",
        )

        # Toolbar
        toolbar = QHBoxLayout()
        self.start_all_live = QPushButton("▶  Start Live Monitoring")
        self.start_all_live.setObjectName("action")
        self.stop_all_live = QPushButton("■  Stop Sensors")
        self.stop_all_live.setEnabled(False)
        self.start_all_live.clicked.connect(self.start_live_analysis)
        self.stop_all_live.clicked.connect(self.stop_live_analysis)
        toolbar.addWidget(self.start_all_live)
        toolbar.addWidget(self.stop_all_live)
        toolbar.addStretch(1)

        self.overview_period = QComboBox()
        self.overview_period.addItems(["24 hours", "7 days", "30 days", "All time"])
        self.overview_module = QComboBox()
        self.overview_module.addItems(["All modules", "Live NIDS", "Host telemetry", "File scan", "Offline benchmark"])
        self.overview_severity = QComboBox()
        self.overview_severity.addItems(["All severities", "High", "Medium", "Low", "Info"])
        self.overview_search = QLineEdit()
        self.overview_search.setPlaceholderText("Filter events…")
        self.overview_search.setFixedWidth(210)
        self.overview_refresh = QPushButton("↻  Refresh")
        for ctrl, w in ((self.overview_period, 100), (self.overview_module, 128), (self.overview_severity, 118)):
            ctrl.setFixedWidth(w)
            toolbar.addWidget(ctrl)
        toolbar.addWidget(self.overview_search)
        toolbar.addWidget(self.overview_refresh)
        layout.addLayout(toolbar)

        # 4.1 Six compact metric cards
        self.overview_metrics: dict[str, MetricCard] = {}
        cards_row = QHBoxLayout()
        cards_row.setSpacing(10)
        card_specs = (
            ("interfaces", "Active Interfaces", "0", "Scanning adapters", "⌘", PALETTE["info"]),
            ("packets", "Packets Captured", "0", "0.0 pkt/s · stopped", "⌁", PALETTE["accent"]),
            ("flows", "Active Flows", "0", "0 completed flows", "⇄", PALETTE["success"]),
            ("threats", "Threat Findings", "0", "NIDS & file rules", "⚑", PALETTE["danger"]),
            ("endpoint", "Endpoint Findings", "0", "Host process & socket", "⊡", PALETTE["warning"]),
            ("drift", "Drift Events", "0", "Page-Hinkley shift", "◌", PALETTE["info"]),
        )
        for key, title, val, status, icon, accent in card_specs:
            card = MetricCard(title, val, status, icon=icon, accent=accent)
            self.overview_metrics[key] = card
            cards_row.addWidget(card, 1)
        layout.addLayout(cards_row)

        # 4.2 Security Activity Analytics (Left: 24h Activity | Right: Current Security Summary)
        analytics_row = QHBoxLayout()
        analytics_row.setSpacing(12)

        left_panel = PanelFrame("Security Activity — Last 24 Hours", "Observed live throughput and stored security events")
        self.activity_24h_stats = QLabel("In: 0 B · Out: 0 B · Detections: 0 · Suspicious Flows: 0 · Drift Events: 0")
        self.activity_24h_stats.setStyleSheet(f"color:{PALETTE['text_secondary']}; font-size:8.5pt; font-weight:600;")
        left_panel.outer.addWidget(self.activity_24h_stats)
        self.security_activity_chart = SecurityActivity24hChart()
        left_panel.outer.addWidget(self.security_activity_chart, 1)

        right_panel = PanelFrame("Current Security Summary", "Sensor coverage, observations, and findings by category")
        self.security_summary_table = table(["Category", "Observations", "Findings", "Status"])
        self.security_summary_table.setSortingEnabled(False)
        self.security_summary_table.setMaximumHeight(235)
        right_panel.outer.addWidget(self.security_summary_table, 1)

        analytics_row.addWidget(left_panel, 1)
        analytics_row.addWidget(right_panel, 1)
        layout.addLayout(analytics_row)

        # 4.3 Compact live network graph + 4.4 Recent events
        lower_row = QHBoxLayout()
        lower_row.setSpacing(12)

        graph_panel = PanelFrame("Live Network Traffic", "Real-time incoming/outgoing throughput & detection markers")
        open_live_btn = QPushButton("Open Live Network Monitoring →")
        open_live_btn.clicked.connect(lambda: self.navigate(2))
        graph_panel.header.addWidget(open_live_btn)
        self.overview_traffic_chart = CompactLiveTrafficChart()
        self.overview_traffic_chart.clicked.connect(lambda: self.navigate(2))
        graph_panel.outer.addWidget(self.overview_traffic_chart, 1)

        recent_panel = PanelFrame("Recent Events", "Click any event to open detailed investigation")
        view_all_btn = QPushButton("All Incidents →")
        view_all_btn.clicked.connect(lambda: self.navigate(9))
        recent_panel.header.addWidget(view_all_btn)
        self.overview_recent_table = table(["Timestamp", "Module", "Event", "Severity", "Status", "ID"])
        self.overview_recent_table.setColumnHidden(5, True)
        self.overview_recent_table.setMinimumHeight(170)
        self.overview_recent_table.cellClicked.connect(self._on_overview_event_clicked)
        recent_panel.outer.addWidget(self.overview_recent_table, 1)

        lower_row.addWidget(graph_panel, 5)
        lower_row.addWidget(recent_panel, 6)
        layout.addLayout(lower_row)

        self.overview_period.currentTextChanged.connect(self.refresh_overview_dashboard)
        self.overview_module.currentTextChanged.connect(self.refresh_overview_dashboard)
        self.overview_severity.currentTextChanged.connect(self.refresh_overview_dashboard)
        self.overview_search.textChanged.connect(lambda _t: QTimer.singleShot(180, self.refresh_overview_dashboard))
        self.overview_refresh.clicked.connect(self.refresh_overview_dashboard)
        self.overview_timer = QTimer(self)
        self.overview_timer.setInterval(10000)
        self.overview_timer.timeout.connect(self.refresh_overview_dashboard)
        self.overview_timer.start()
        return page

    def _on_overview_event_clicked(self, row: int, _col: int) -> None:
        item = self.overview_recent_table.item(row, 5)
        if not item:
            return
        event_id = item.text().strip()
        if not event_id or event_id == "—":
            return
        self.investigate_event(event_id)

    def investigate_event(self, event_id: str) -> None:
        event = get_event(event_id)
        if not event:
            return
        dialog = EventInvestigationDialog(event, self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self.refresh_overview_dashboard()
            if hasattr(self, "event_table"):
                self.reload_events()

    def refresh_overview_dashboard(self) -> None:
        if not hasattr(self, "overview_recent_table"):
            return
        now = datetime.now(timezone.utc)
        period = self.overview_period.currentText()
        range_start = {
            "24 hours": now - timedelta(hours=24),
            "7 days": now - timedelta(days=7),
            "30 days": now - timedelta(days=30),
        }.get(period)
        selected_module = self.overview_module.currentText()
        selected_severity = self.overview_severity.currentText()
        search = self.overview_search.text().strip().lower()

        all_events = list_events(limit=10000)
        events = []
        last_24h_events = []
        prev_24h_events = []
        cutoff_24h = now - timedelta(hours=24)
        cutoff_48h = now - timedelta(hours=48)

        for event in all_events:
            created = _parse_iso(event.get("last_seen_utc") or event.get("created_utc"))
            if created is None:
                continue
            event["_created"] = created
            if created >= cutoff_24h:
                last_24h_events.append(event)
            elif created >= cutoff_48h:
                prev_24h_events.append(event)

            if range_start and created < range_start:
                continue
            module = event.get("module", "")
            if selected_module == "Live NIDS" and "NIDS_LIVE" not in module and module != "NIDS_TRAFFIC_MONITOR":
                continue
            if selected_module == "Host telemetry" and "HOST" not in module:
                continue
            if selected_module == "File scan" and "FILE" not in module:
                continue
            if selected_module == "Offline benchmark" and module not in {"NIDS", "MALWARE"}:
                continue
            if selected_severity != "All severities" and event.get("severity", "").lower() != selected_severity.lower():
                continue
            searchable = " ".join((
                module, event.get("prediction", ""), event.get("source_file", ""),
                event.get("record_json", ""), event.get("analyst_notes", ""),
            )).lower()
            if search and search not in searchable:
                continue
            events.append(event)

        # Metric cards
        iface_count = len(self._available_interfaces)
        active_iface = self._active_interface or (self.interface_combo.currentText() if hasattr(self, "interface_combo") else "")
        self.overview_metrics["interfaces"].set_data(
            f"{iface_count}",
            f"Selected: {active_iface[:26]}" if active_iface else "No capture adapter selected",
            tone="info" if self._capture_status == "active" else None,
        )

        stats = self._last_stats
        pkt_count = int(stats.get("packets", 0))
        flow_active = int(stats.get("active_flows", 0))
        flow_total = int(stats.get("flows", 0))
        self.overview_metrics["packets"].set_data(
            f"{pkt_count:,}",
            f"{self._capture_status.capitalize()} · {format_bytes(stats.get('bytes', 0))}",
            tone="success" if self._capture_status == "active" else None,
        )
        self.overview_metrics["flows"].set_data(
            f"{flow_active:,}",
            f"{flow_total:,} completed · {int(stats.get('suspicious_flows', 0)):,} suspicious",
            tone="accent" if flow_active > 0 else None,
        )

        def _is_threat(e):
            m = e.get("module", "")
            sev = str(e.get("severity", "")).lower()
            # Offline NIDS benchmark predictions and unsupervised novelty leads
            # are not confirmed threats. Keep this KPI tied to actionable live
            # rules and file findings, which are separately identified in the
            # event record.
            live_rule = m in {"NIDS_LIVE_RULE", "NIDS_TRAFFIC_MONITOR"}
            file_finding = m.startswith("FILE")
            return (live_rule or file_finding) and sev in {"medium", "high", "critical"}

        def _is_endpoint(e):
            return "HOST" in e.get("module", "")

        def _is_drift(e):
            return "DRIFT" in e.get("module", "")

        threat_now = sum(1 for e in events if _is_threat(e))
        endpoint_now = sum(1 for e in events if _is_endpoint(e))
        drift_now = sum(1 for e in events if _is_drift(e))

        def _hist_delta(pred_fn):
            prev_c = sum(1 for e in prev_24h_events if pred_fn(e))
            curr_c = sum(1 for e in last_24h_events if pred_fn(e))
            if prev_c == 0:
                return None
            diff = curr_c - prev_c
            return f"{'+' if diff >= 0 else ''}{diff} vs prior 24h"

        self.overview_metrics["threats"].set_data(
            f"{threat_now:,}",
            f"{sum(1 for e in events if _is_threat(e) and e.get('status') in {'open', 'investigating'}):,} open",
            delta=_hist_delta(_is_threat),
            tone="danger" if threat_now > 0 else None,
        )
        self.overview_metrics["endpoint"].set_data(
            f"{endpoint_now:,}",
            f"{self._latest_host_snapshot['processes'] if self._latest_host_snapshot else 0} procs last scan",
            delta=_hist_delta(_is_endpoint),
            tone="warning" if endpoint_now > 0 else None,
        )
        self.overview_metrics["drift"].set_data(
            f"{drift_now:,}",
            "Feature distribution shift signals",
            delta=_hist_delta(_is_drift),
            tone="info" if drift_now > 0 else None,
        )

        # 24h Activity chart + breakdown
        det_buckets = [0] * 24
        susp_buckets = [0] * 24
        drift_buckets = [0] * 24
        for e in last_24h_events:
            age_sec = (now - e["_created"]).total_seconds()
            if 0 <= age_sec <= 86400:
                b = min(23, max(0, 23 - int(age_sec // 3600)))
                if _is_drift(e):
                    drift_buckets[b] += 1
                elif e.get("module") == "NIDS_LIVE_RULE":
                    susp_buckets[b] += 1
                elif e.get("module") == "NIDS_TRAFFIC_MONITOR" or e.get("module", "").startswith(("HOST", "FILE")):
                    det_buckets[b] += 1
        self.security_activity_chart.set_buckets(det_buckets, susp_buckets, drift_buckets)
        in_b = int(stats.get("inbound_bytes", 0))
        out_b = int(stats.get("outbound_bytes", 0))
        self.activity_24h_stats.setText(
            f"In: {format_bytes(in_b)} · Out: {format_bytes(out_b)} · "
            f"Detections (24h): {sum(det_buckets)} · Suspicious Flows: {sum(susp_buckets) + int(stats.get('suspicious_flows', 0))} · Drift: {sum(drift_buckets)}"
        )

        # Current Security Summary table
        host_running = "host" in self.live_workers and self.live_workers["host"].isRunning()
        file_running = "files" in self.live_workers and self.live_workers["files"].isRunning()
        summary_rows = [
            ("Network Capture & Flows", f"{pkt_count:,} pkts · {flow_total:,} flows", f"{int(stats.get('capture_errors', 0))} errors", self._capture_status.upper()),
            ("Behavioral NIDS Rules", f"{flow_total:,} flows inspected", f"{sum(1 for e in last_24h_events if e.get('module') == 'NIDS_LIVE_RULE')} rule alerts (24h)", "ACTIVE" if self._capture_status == "active" else "STANDBY"),
            ("Endpoint Telemetry", f"{self._latest_host_snapshot['processes'] if self._latest_host_snapshot else 0} processes", f"{sum(1 for e in last_24h_events if _is_endpoint(e))} host findings", "ACTIVE" if host_running else "STOPPED"),
            ("File Artifact Watch", str(self.file_watch_folder.name if hasattr(self, "file_watch_folder") else "auto"), f"{sum(1 for e in last_24h_events if 'FILE' in e.get('module', ''))} file findings", "WATCHING" if file_running else "STOPPED"),
            ("Drift Monitor (Page-Hinkley)", f"{int(getattr(self, 'flow_adaptive_status', {}).get('observations', 0)):,} observations", f"{sum(drift_buckets)} drift signals (24h)", "ACTIVE" if self._capture_status == "active" else "STANDBY"),
            ("Novelty Investigator", f"{int(getattr(self, 'flow_novelty_status', {}).get('baseline_observations', 0))}/64 baseline", f"{sum(1 for e in last_24h_events if e.get('module') == 'NIDS_LIVE_NOVELTY')} leads", "ACTIVE" if self._capture_status == "active" else "STANDBY"),
            ("CICIDS / MalMem ML", "Offline & compatible feed", "Schema-enforced", "SCHEMA-GATED"),
        ]
        self.security_summary_table.setRowCount(0)
        for row in summary_rows:
            self.add_row(self.security_summary_table, list(row))

        # Recent Events table
        recent = sorted(events, key=lambda e: e["_created"], reverse=True)
        self.overview_recent_table.setSortingEnabled(False)
        self.overview_recent_table.setRowCount(0)
        for event in recent[:12]:
            self.add_row(self.overview_recent_table, [
                event["_created"].astimezone().strftime("%m-%d %H:%M:%S"),
                event.get("module", ""),
                event.get("prediction", "Finding"),
                event.get("severity", "info").upper(),
                event.get("status", "open"),
                event.get("event_id", ""),
            ])
        if not recent:
            self.add_row(self.overview_recent_table, ["—", "—", "No matching findings in selected period", "—", "—", "—"])
        self.overview_recent_table.setSortingEnabled(True)
        self._sync_global_status_badges()

    def _sync_global_status_badges(self) -> None:
        cap_upper = self._capture_status.upper()
        cap_tone = {"active": "success", "initializing": "warning", "error": "danger"}.get(self._capture_status, "muted")
        self.topbar_capture_badge.setText(f"CAPTURE: {cap_upper}")
        self._apply_badge_style(self.topbar_capture_badge, cap_tone)

        if self._capture_status == "error":
            health_txt, h_tone = "HEALTH: CAPTURE ERROR", "danger"
        elif self._capture_status == "active":
            health_txt, h_tone = "HEALTH: MONITORING ACTIVE", "success"
        else:
            health_txt, h_tone = "HEALTH: READY", "accent"
        self.topbar_health_badge.setText(health_txt)
        self._apply_badge_style(self.topbar_health_badge, h_tone)
        self.nav_status_label.setText(f"System Health: {health_txt.replace('HEALTH: ', '').title()}")
        self.nav_status_label.setStyleSheet(f"color:{PALETTE[h_tone]}; font-size:7.5pt;")

        if hasattr(self, "live_status_values"):
            self.live_status_values["nids"].setText(cap_upper)
            self.live_status_values["host"].setText("ACTIVE" if "host" in self.live_workers and self.live_workers["host"].isRunning() else "STOPPED")
            self.live_status_values["files"].setText("WATCHING" if "files" in self.live_workers and self.live_workers["files"].isRunning() else "STOPPED")

    @staticmethod
    def _apply_badge_style(label: QLabel, tone: str) -> None:
        colors = {
            "success": (PALETTE["success"], "#142D24", "#235340"),
            "accent": (PALETTE["accent"], "#153D36", "#236459"),
            "warning": (PALETTE["warning"], "#2F2715", "#5C4B22"),
            "danger": (PALETTE["danger"], "#2F191C", "#5E2D33"),
            "info": (PALETTE["info"], "#162638", "#2B4A6E"),
            "muted": (PALETTE["text_secondary"], PALETTE["bg_secondary"], PALETTE["border"]),
        }
        fg, bg, border = colors.get(tone, colors["muted"])
        label.setStyleSheet(
            f"color:{fg}; background:{bg}; border:1px solid {border}; "
            f"border-radius:4px; padding:2px 7px; font-size:7.5pt; font-weight:700;"
        )

    # ------------------------------------------------------------------
    # Page 1: Live Analysis (Unified Live Sensor Orchestration)
    # ------------------------------------------------------------------
    def live_analysis_page(self) -> QWidget:
        page, layout = self.content_page(
            "Live Analysis",
            "Coordinate live network capture, endpoint telemetry, and file artifact scanning from one operational console.",
        )
        ctrl_panel = PanelFrame("Live Sensor Control", "Authorize target interface under Live Network Monitoring before starting")
        ctrl_row = QHBoxLayout()
        start_btn = QPushButton("▶  Start All Authorized Sensors")
        start_btn.setObjectName("action")
        stop_btn = QPushButton("■  Stop All Sensors")
        open_net = QPushButton("Configure Interface & Rules →")
        open_net.clicked.connect(lambda: self.navigate(2))
        start_btn.clicked.connect(self.start_live_analysis)
        stop_btn.clicked.connect(self.stop_live_analysis)
        ctrl_row.addWidget(start_btn)
        ctrl_row.addWidget(stop_btn)
        ctrl_row.addWidget(open_net)
        ctrl_row.addStretch(1)
        ctrl_panel.outer.addLayout(ctrl_row)

        self.live_status_values: dict[str, QLabel] = {}
        status_grid = QHBoxLayout()
        for key, label_txt in (
            ("nids", "Network Flow Engine"),
            ("host", "Endpoint Telemetry"),
            ("files", "File Watch Scanner"),
            ("malware", "Memory Feature Feed"),
        ):
            box = QFrame()
            box.setObjectName("subpanel")
            b_lay = QVBoxLayout(box)
            b_lay.setContentsMargins(10, 8, 10, 8)
            t = QLabel(label_txt)
            t.setObjectName("muted")
            v = QLabel("STOPPED" if key != "malware" else "OPTIONAL FEED")
            v.setStyleSheet(f"font-size:11pt; font-weight:700; color:{PALETTE['text']};")
            b_lay.addWidget(t)
            b_lay.addWidget(v)
            self.live_status_values[key] = v
            status_grid.addWidget(box, 1)
        ctrl_panel.outer.addLayout(status_grid)
        layout.addWidget(ctrl_panel)

        # File watch folder config
        dirs = ensure_runtime_dirs()
        self.file_watch_folder = dirs["inbox_auto"]
        file_panel = PanelFrame("File Artifact Watch", "Passive SHA-256 / EICAR / entropy scanning (quarantine disabled)")
        f_row = QHBoxLayout()
        self.file_watch_path = QLabel(str(self.file_watch_folder))
        self.file_watch_path.setObjectName("muted")
        choose_folder = QPushButton("Choose Folder…")
        choose_folder.clicked.connect(self.choose_live_file_folder)
        f_row.addWidget(self.file_watch_path, 1)
        f_row.addWidget(choose_folder)
        file_panel.outer.addLayout(f_row)
        layout.addWidget(file_panel)

        # Development tools: Safe offline CICIDS replay
        utilities = QHBoxLayout()
        demo_toggle = QToolButton()
        demo_toggle.setText("Development tools: Safe offline replay  ▸")
        demo_toggle.setCheckable(True)
        utilities.addWidget(demo_toggle)
        android_btn = QPushButton("Open Android Simulator →")
        android_btn.clicked.connect(lambda: self.navigate(14))
        utilities.addWidget(android_btn)
        utilities.addStretch(1)
        layout.addLayout(utilities)

        demo_box = PanelFrame(
            "Offline CICIDS2017 Demonstration Replay",
            "Replays labeled CICIDS examples through the trained model. Never mixed with live packet capture.",
        )
        demo_box.setVisible(False)
        demo_controls = QHBoxLayout()
        self.start_demo_button = QPushButton("Start Safe Demo Replay")
        self.start_demo_button.setObjectName("action")
        self.stop_demo_button = QPushButton("Stop Demo")
        self.stop_demo_button.setEnabled(False)
        self.start_demo_button.clicked.connect(self.start_safe_demo)
        self.stop_demo_button.clicked.connect(self.stop_safe_demo)
        self.demo_status = QLabel("Ready · 12 benign and 12 attack examples")
        self.demo_status.setObjectName("muted")
        demo_controls.addWidget(self.start_demo_button)
        demo_controls.addWidget(self.stop_demo_button)
        demo_controls.addWidget(self.demo_status, 1)
        demo_box.outer.addLayout(demo_controls)
        self.demo_table = table(["Time", "Example", "Reference", "NIDS Prediction", "Confidence", "Match"])
        self.demo_table.setMaximumHeight(200)
        demo_box.outer.addWidget(self.demo_table)
        layout.addWidget(demo_box)
        demo_toggle.toggled.connect(
            lambda shown: (
                demo_box.setVisible(shown),
                demo_toggle.setText(f"Development tools: Safe offline replay  {'▾' if shown else '▸'}"),
            )
        )
        layout.addStretch(1)
        return page

    # ------------------------------------------------------------------
    # Page 2: Live Network Monitoring — Major Feature (Section 5)
    # ------------------------------------------------------------------
    def live_monitor_page(self) -> QWidget:
        page, layout = self.content_page(
            "Live Network Monitoring",
            "Real-time packet capture, incoming/outgoing throughput visualization, bidirectional flow analytics, and endpoint communication mapping.",
        )

        # Capture Controls & Authorization Bar
        ctrl_panel = PanelFrame(
            "Interface & Capture Controls",
            "Authorized live capture only. Errors are reported directly and never substituted with synthetic traffic.",
        )
        top_ctrl = QHBoxLayout()
        self.interface_combo = QComboBox()
        refresh_if_btn = QPushButton("↻  Refresh Interfaces")
        refresh_if_btn.clicked.connect(self.refresh_interfaces)
        self.capture_ack = QCheckBox("I am authorized to monitor traffic on the selected network.")
        self.flow_start = QPushButton("▶  Start Live Flow Analysis")
        self.flow_start.setObjectName("action")
        self.flow_stop = QPushButton("■  Stop Flow Analysis")
        self.flow_stop.setEnabled(False)
        self.flow_start.clicked.connect(self.start_flow_analysis)
        self.flow_stop.clicked.connect(self.stop_flow_analysis)

        top_ctrl.addWidget(QLabel("Interface"))
        top_ctrl.addWidget(self.interface_combo, 2)
        top_ctrl.addWidget(refresh_if_btn)
        top_ctrl.addWidget(self.flow_start)
        top_ctrl.addWidget(self.flow_stop)
        ctrl_panel.outer.addLayout(top_ctrl)

        ack_row = QHBoxLayout()
        ack_row.addWidget(self.capture_ack)
        ack_row.addStretch(1)
        self.flow_status = QLabel("Idle · waiting for authorized capture")
        self.flow_status.setObjectName("muted")
        ack_row.addWidget(self.flow_status)
        ctrl_panel.outer.addLayout(ack_row)

        self.capture_error_banner = QLabel("")
        self.capture_error_banner.setVisible(False)
        self.capture_error_banner.setWordWrap(True)
        self.capture_error_banner.setStyleSheet(
            f"background:#2F191C; color:{PALETTE['danger']}; border:1px solid #5E2D33; "
            f"border-radius:4px; padding:7px 10px; font-weight:600;"
        )
        ctrl_panel.outer.addWidget(self.capture_error_banner)
        layout.addWidget(ctrl_panel)

        # 5.1 Top 6 Compact Metric Cards
        self.net_cards: dict[str, MetricCard] = {}
        net_cards_row = QHBoxLayout()
        net_cards_row.setSpacing(10)
        net_card_specs = (
            ("status", "Capture Status", "STOPPED", "0 errors · idle", "●", PALETTE["text_muted"]),
            ("pps", "Packets / Sec", "0.0", "0 total packets", "⌁", PALETTE["accent"]),
            ("in_bps", "Incoming Throughput", "0 B/s", "0 B received", "↓", PALETTE["success"]),
            ("out_bps", "Outgoing Throughput", "0 B/s", "0 B transmitted", "↑", PALETTE["info"]),
            ("active_flows", "Active Flows", "0", "0 completed flows", "⇄", PALETTE["accent"]),
            ("total_bytes", "Total Captured", "0 B", "Metadata-only capture", "▤", PALETTE["text_secondary"]),
        )
        for key, title, val, status, icon, accent in net_card_specs:
            card = MetricCard(title, val, status, icon=icon, accent=accent)
            self.net_cards[key] = card
            net_cards_row.addWidget(card, 1)
        layout.addLayout(net_cards_row)

        # 5.2 Main Live Network Traffic Graph
        graph_panel = PanelFrame(
            "Real-Time Network Traffic",
            "Incoming, outgoing, and total throughput with detection & drift markers · hover for point metrics",
        )
        self.window_buttons: dict[str, QPushButton] = {}
        for label in ("30s", "1m", "5m", "15m", "1h"):
            btn = QPushButton(label)
            btn.setObjectName("chipActive" if label == "1m" else "chip")
            btn.clicked.connect(lambda _c=False, w=label: self._set_traffic_window(w))
            self.window_buttons[label] = btn
            graph_panel.header.addWidget(btn)
        self.graph_pause_btn = QPushButton("⏸ Pause Graph")
        self.graph_pause_btn.setObjectName("chip")
        self.graph_pause_btn.setCheckable(True)
        self.graph_pause_btn.toggled.connect(self._toggle_graph_pause)
        graph_panel.header.addWidget(self.graph_pause_btn)

        self.main_traffic_chart = MainLiveTrafficChart()
        graph_panel.outer.addWidget(self.main_traffic_chart)
        layout.addWidget(graph_panel)

        # 5.3 Live Bidirectional Flow Analytics + Live Flow Table + Inspection Panel
        flow_panel = PanelFrame(
            "Live Bidirectional Flow Analytics",
            "Completed and expiring flows reconstructed from real captured packets · click any row to inspect features",
        )
        # 8-metric flow strip
        self.flow_stat_labels: dict[str, QLabel] = {}
        flow_strip = QHBoxLayout()
        flow_strip.setSpacing(8)
        for key, label_txt, tone in (
            ("active", "Active Flows", PALETTE["text"]),
            ("new_rate", "New Flows/s", PALETTE["accent"]),
            ("expired", "Expired Flows", PALETTE["text"]),
            ("tcp", "TCP Flows", PALETTE["accent"]),
            ("udp", "UDP Flows", PALETTE["info"]),
            ("icmp", "ICMP Flows", PALETTE["warning"]),
            ("suspicious", "Suspicious Flows", PALETTE["danger"]),
            ("avg_dur", "Avg Duration", PALETTE["text_secondary"]),
        ):
            chip = QFrame()
            chip.setObjectName("subpanel")
            c_lay = QVBoxLayout(chip)
            c_lay.setContentsMargins(8, 5, 8, 5)
            c_lay.setSpacing(1)
            k_lbl = QLabel(label_txt)
            k_lbl.setStyleSheet(f"color:{PALETTE['text_muted']}; font-size:7.5pt;")
            v_lbl = QLabel("0" if key != "avg_dur" else "0 ms")
            v_lbl.setStyleSheet(f"color:{tone}; font-size:11pt; font-weight:700;")
            c_lay.addWidget(k_lbl)
            c_lay.addWidget(v_lbl)
            self.flow_stat_labels[key] = v_lbl
            flow_strip.addWidget(chip, 1)
        flow_panel.outer.addLayout(flow_strip)

        # Filter & Sort Toolbar
        f_toolbar = QHBoxLayout()
        self.flow_ip_filter = QLineEdit()
        self.flow_ip_filter.setPlaceholderText("Search IP (src or dst)…")
        self.flow_proto_filter = QComboBox()
        self.flow_proto_filter.addItems(["All Protocols", "TCP", "UDP", "ICMP", "Other"])
        self.flow_port_filter = QLineEdit()
        self.flow_port_filter.setPlaceholderText("Port…")
        self.flow_port_filter.setFixedWidth(85)
        self.flow_suspicious_only = QCheckBox("Suspicious only")
        self.flow_sort_combo = QComboBox()
        self.flow_sort_combo.addItems(["Newest", "Bytes (High-Low)", "Packets (High-Low)", "Duration (High-Low)"])
        f_toolbar.addWidget(self.flow_ip_filter, 2)
        f_toolbar.addWidget(self.flow_proto_filter)
        f_toolbar.addWidget(self.flow_port_filter)
        f_toolbar.addWidget(self.flow_suspicious_only)
        f_toolbar.addWidget(QLabel("Sort"))
        f_toolbar.addWidget(self.flow_sort_combo)
        flow_panel.outer.addLayout(f_toolbar)

        # Flow Table + Flow Inspection Drawer side-by-side splitter
        flow_split = QSplitter(Qt.Orientation.Horizontal)
        table_container = QWidget()
        t_lay = QVBoxLayout(table_container)
        t_lay.setContentsMargins(0, 0, 0, 0)
        t_lay.setSpacing(6)
        self.flow_table = table([
            "Timestamp", "Source IP", "Src Port", "Destination IP", "Dst Port",
            "Protocol", "Packets", "Bytes", "Duration", "Status", "FlowID",
        ])
        self.flow_table.setColumnHidden(10, True)
        self.flow_table.setMinimumHeight(250)
        self.flow_table.setSortingEnabled(False)
        self.flow_table.cellClicked.connect(self._on_flow_row_clicked)
        t_lay.addWidget(self.flow_table, 1)

        page_row = QHBoxLayout()
        self.flow_prev_btn = QPushButton("‹ Prev")
        self.flow_next_btn = QPushButton("Next ›")
        self.flow_page_label = QLabel("Page 1 · 0 flows")
        self.flow_page_label.setObjectName("muted")
        self.flow_prev_btn.clicked.connect(lambda: self._change_flow_page(-1))
        self.flow_next_btn.clicked.connect(lambda: self._change_flow_page(1))
        page_row.addWidget(self.flow_prev_btn)
        page_row.addWidget(self.flow_page_label)
        page_row.addWidget(self.flow_next_btn)
        page_row.addStretch(1)
        t_lay.addLayout(page_row)

        # Individual Flow Inspection Drawer
        inspect_box = QFrame()
        inspect_box.setObjectName("subpanel")
        inspect_box.setMinimumWidth(330)
        ins_lay = QVBoxLayout(inspect_box)
        ins_lay.setContentsMargins(10, 9, 10, 9)
        ins_lay.setSpacing(6)
        ins_title = QLabel("Flow Inspector")
        ins_title.setObjectName("sectionTitle")
        ins_lay.addWidget(ins_title)
        self.flow_inspect_summary = QLabel("Select a flow row to inspect timestamps, directional byte/packet stats, extracted features, and findings.")
        self.flow_inspect_summary.setWordWrap(True)
        self.flow_inspect_summary.setStyleSheet(f"color:{PALETTE['text_secondary']}; font-size:8pt;")
        ins_lay.addWidget(self.flow_inspect_summary)
        self.flow_inspect_findings = QLabel("Associated findings: —")
        self.flow_inspect_findings.setWordWrap(True)
        self.flow_inspect_findings.setStyleSheet(f"color:{PALETTE['text_muted']}; font-size:8pt;")
        ins_lay.addWidget(self.flow_inspect_findings)
        self.flow_features_table = table(["Feature", "Value"])
        self.flow_features_table.setSortingEnabled(False)
        ins_lay.addWidget(self.flow_features_table, 1)

        flow_split.addWidget(table_container)
        flow_split.addWidget(inspect_box)
        flow_split.setStretchFactor(0, 3)
        flow_split.setStretchFactor(1, 2)
        flow_panel.outer.addWidget(flow_split)
        layout.addWidget(flow_panel)

        for sig in (
            self.flow_ip_filter.textChanged,
            self.flow_proto_filter.currentTextChanged,
            self.flow_port_filter.textChanged,
            self.flow_sort_combo.currentTextChanged,
        ):
            sig.connect(self._reset_flow_page_and_refresh)
        self.flow_suspicious_only.toggled.connect(self._reset_flow_page_and_refresh)

        # 5.4 Network Communication Visualization & 5.5 Protocol Distribution
        bottom_viz = QHBoxLayout()
        bottom_viz.setSpacing(12)
        map_panel = PanelFrame(
            "Network Communication Map",
            "Observed local/remote endpoints, directional edges, volume thickness, and suspicious indicators",
        )
        self.topology_widget = NetworkCommunicationMap()
        map_panel.outer.addWidget(self.topology_widget, 1)

        self.protocol_panel = ProtocolDistributionPanel()
        bottom_viz.addWidget(map_panel, 2)
        bottom_viz.addWidget(self.protocol_panel, 1)
        layout.addLayout(bottom_viz)

        # Collapsible Rule Thresholds & Optional Explicit PCAP Capture
        extra_tabs = QTabWidget()
        rules_tab = QWidget()
        r_lay = QHBoxLayout(rules_tab)
        rule_cfg = load_config().get("nids_rules", {})
        r_lay.addWidget(QLabel("Flow-rate alert (flows / 2s)"))
        self.flow_rate_threshold = QSpinBox()
        self.flow_rate_threshold.setRange(2, 100000)
        self.flow_rate_threshold.setValue(int(rule_cfg.get("flows_per_window", 20)))
        r_lay.addWidget(self.flow_rate_threshold)
        r_lay.addWidget(QLabel("Port-scan alert (unique ports / 10s)"))
        self.port_scan_threshold = QSpinBox()
        self.port_scan_threshold.setRange(3, 65535)
        self.port_scan_threshold.setValue(int(rule_cfg.get("distinct_destination_ports", 12)))
        r_lay.addWidget(self.port_scan_threshold)
        save_rules = QPushButton("Save Rule Thresholds")
        save_rules.clicked.connect(self.save_live_rule_thresholds)
        r_lay.addWidget(save_rules)
        r_lay.addStretch(1)
        extra_tabs.addTab(rules_tab, "Behavioral Rule Thresholds")

        pcap_tab = QWidget()
        p_lay = QVBoxLayout(pcap_tab)
        p_ctrl = QHBoxLayout()
        self.capture_limit = QSpinBox()
        self.capture_limit.setRange(100, 10000)
        self.capture_limit.setSingleStep(500)
        self.capture_limit.setValue(5000)
        self.capture_start = QPushButton("Start Explicit PCAP Capture")
        self.capture_stop = QPushButton("Stop & Save PCAP")
        self.capture_stop.setEnabled(False)
        self.capture_start.clicked.connect(self.start_capture)
        self.capture_stop.clicked.connect(self.stop_capture)
        self.capture_stats = QLabel("Idle · explicit authorized PCAP recording (separate from flow analysis)")
        self.capture_stats.setObjectName("muted")
        p_ctrl.addWidget(QLabel("Packet limit"))
        p_ctrl.addWidget(self.capture_limit)
        p_ctrl.addWidget(self.capture_start)
        p_ctrl.addWidget(self.capture_stop)
        p_ctrl.addWidget(self.capture_stats, 1)
        p_lay.addLayout(p_ctrl)
        self.capture_table = table(["Time", "Source", "Destination", "Protocol", "Bytes"])
        self.capture_table.setMaximumHeight(160)
        p_lay.addWidget(self.capture_table)
        extra_tabs.addTab(pcap_tab, "Explicit PCAP Capture")
        layout.addWidget(extra_tabs)

        return page

    def _set_traffic_window(self, label: str) -> None:
        self.main_traffic_chart.set_window(label)
        for w, btn in self.window_buttons.items():
            btn.setObjectName("chipActive" if w == label else "chip")
            btn.style().unpolish(btn)
            btn.style().polish(btn)

    def _toggle_graph_pause(self, paused: bool) -> None:
        self.main_traffic_chart.set_paused(paused)
        self.graph_pause_btn.setText("▶ Resume Graph" if paused else "⏸ Pause Graph")

    def _on_live_chart_tick(self) -> None:
        if self._capture_status != "active":
            return
        now = time.monotonic()
        if now - self._last_progress_emit_ts < 1.05:
            return
        stats = self._last_stats
        active_flows = int(stats.get("active_flows", 0))
        det = self._pending_detections_tick
        drifts = self._pending_drifts_tick
        self._pending_detections_tick = 0
        self._pending_drifts_tick = 0
        self.main_traffic_chart.add_sample(0.0, 0.0, 0.0, active_flows=active_flows, detections=det, drifts=drifts)
        self.overview_traffic_chart.add_sample(0.0, 0.0, 0.0, active_flows=active_flows, detections=det)
        self._last_progress_emit_ts = now

    def _reset_flow_page_and_refresh(self) -> None:
        self._flow_page = 0
        self.refresh_flow_table()

    def _schedule_flow_table_refresh(self) -> None:
        if hasattr(self, "flow_table_refresh_timer") and not self.flow_table_refresh_timer.isActive():
            self.flow_table_refresh_timer.start()

    def _schedule_overview_refresh(self) -> None:
        if hasattr(self, "overview_refresh_timer") and not self.overview_refresh_timer.isActive():
            self.overview_refresh_timer.start()

    def _change_flow_page(self, delta: int) -> None:
        self._flow_page = max(0, self._flow_page + delta)
        self.refresh_flow_table()

    def _filtered_flows(self) -> list[dict[str, Any]]:
        ip_q = self.flow_ip_filter.text().strip().lower()
        proto_q = self.flow_proto_filter.currentText()
        port_q = self.flow_port_filter.text().strip()
        susp_only = self.flow_suspicious_only.isChecked()
        sort_mode = self.flow_sort_combo.currentText()

        rows = []
        for item in self._live_flows:
            if ip_q and ip_q not in item["src_ip"].lower() and ip_q not in item["dst_ip"].lower():
                continue
            if proto_q != "All Protocols" and _protocol_bucket(item["protocol"]) != proto_q:
                continue
            if port_q and str(item["src_port"]) != port_q and str(item["dst_port"]) != port_q:
                continue
            if susp_only and not item["suspicious"]:
                continue
            rows.append(item)

        if sort_mode == "Bytes (High-Low)":
            rows.sort(key=lambda r: r["bytes"], reverse=True)
        elif sort_mode == "Packets (High-Low)":
            rows.sort(key=lambda r: r["packets"], reverse=True)
        elif sort_mode == "Duration (High-Low)":
            rows.sort(key=lambda r: r["duration"], reverse=True)
        else:
            rows.sort(key=lambda r: r["end_ts"], reverse=True)
        return rows

    def refresh_flow_table(self) -> None:
        if not hasattr(self, "flow_table"):
            return
        rows = self._filtered_flows()
        total = len(rows)
        max_page = max(0, (total - 1) // self._flow_page_size)
        self._flow_page = min(self._flow_page, max_page)
        start = self._flow_page * self._flow_page_size
        page_rows = rows[start : start + self._flow_page_size]

        self.flow_table.setRowCount(0)
        for item in page_rows:
            self.add_row(self.flow_table, [
                item["timestamp"],
                item["src_ip"],
                item["src_port"],
                item["dst_ip"],
                item["dst_port"],
                item["protocol"],
                f"{item['packets']:,}",
                format_bytes(item["bytes"]),
                format_duration(item["duration"]),
                item["status"],
                item["flow_id"],
            ])
            if item["suspicious"]:
                r_idx = self.flow_table.rowCount() - 1
                status_item = self.flow_table.item(r_idx, 9)
                if status_item:
                    status_item.setForeground(QColor(PALETTE["danger"]))

        self.flow_page_label.setText(f"Page {self._flow_page + 1} / {max_page + 1} · {total:,} flows")
        self.flow_prev_btn.setEnabled(self._flow_page > 0)
        self.flow_next_btn.setEnabled(self._flow_page < max_page)

    def _on_flow_row_clicked(self, row: int, _col: int) -> None:
        id_item = self.flow_table.item(row, 10)
        if not id_item:
            return
        entry = self._live_flow_index.get(id_item.text())
        if not entry:
            return
        self._populate_flow_inspector(entry)

    def _populate_flow_inspector(self, entry: dict[str, Any]) -> None:
        flow = entry["flow"]
        start_str = time.strftime("%H:%M:%S", time.localtime(flow.start_timestamp))
        end_str = time.strftime("%H:%M:%S", time.localtime(flow.end_timestamp))
        fwd_p = int(flow.features.get("total_fwd_packets", 0))
        bwd_p = int(flow.features.get("total_bwd_packets", 0))
        fwd_b = int(flow.features.get("total_fwd_bytes", 0))
        bwd_b = int(flow.features.get("total_bwd_bytes", 0))
        self.flow_inspect_summary.setText(
            f"Flow ID: {flow.flow_id} · Direction: {entry['direction'].upper()} · Protocol: {flow.protocol}\n"
            f"Endpoint: {flow.src_ip}:{flow.src_port}  →  {flow.dst_ip}:{flow.dst_port}\n"
            f"Window: {start_str} – {end_str} ({format_duration(flow.duration_seconds)})\n"
            f"Packets: {flow.packet_count:,} (Fwd {fwd_p} / Bwd {bwd_p}) · Bytes: {format_bytes(flow.byte_count)} (Fwd {format_bytes(fwd_b)} / Bwd {format_bytes(bwd_b)})"
        )
        findings = entry.get("findings") or []
        if findings:
            self.flow_inspect_findings.setText("Associated findings: " + " | ".join(findings))
            self.flow_inspect_findings.setStyleSheet(f"color:{PALETTE['danger']}; font-size:8pt; font-weight:600;")
        else:
            self.flow_inspect_findings.setText("Associated findings: Observed normal (behavioral rules clear; CICIDS ML inference is schema-gated)")
            self.flow_inspect_findings.setStyleSheet(f"color:{PALETTE['text_muted']}; font-size:8pt;")
        self.flow_features_table.setRowCount(0)
        for k, v in flow.features.items():
            val_str = f"{v:.4f}" if isinstance(v, float) else str(v)
            self.add_row(self.flow_features_table, [k, val_str])

    def refresh_interfaces(self) -> None:
        if not hasattr(self, "interface_combo"):
            return
        self.interface_combo.clear()
        try:
            from scapy.all import get_if_list
            interfaces = [str(item) for item in get_if_list()]
            self._available_interfaces = interfaces
            self.interface_combo.addItems(interfaces)
            if not interfaces:
                self.capture_stats.setText("No capture interfaces available. Install Npcap and run Sentinel with capture permission.")
        except Exception as exc:
            self._available_interfaces = []
            self.capture_stats.setText(f"Scapy/Npcap unavailable: {exc}")

    # ------------------------------------------------------------------
    # Page 4: Endpoint Monitoring
    # ------------------------------------------------------------------
    def _start_job(self, job: QThread, attribute: str = "job") -> None:
        """Keep every asynchronous desktop task strongly referenced through finish."""
        setattr(self, attribute, job)
        self._active_jobs.add(job)
        job.finished.connect(lambda worker=job: self._active_jobs.discard(worker))
        job.start()

    def endpoint_monitoring_page(self) -> QWidget:
        page, layout = self.content_page(
            "Endpoint Monitoring",
            "Live host process telemetry, active socket inspection, and static file artifact analysis.",
        )
        notice = QLabel(
            "Endpoint telemetry uses psutil process/socket metadata and deterministic host rules. "
            "CIC-MalMem-2022 trained models require memory-dump features and are kept strictly separate from live process lists."
        )
        notice.setWordWrap(True)
        notice.setObjectName("muted")
        layout.addWidget(notice)

        ctrl = QHBoxLayout()
        scan_now = QPushButton("▶  Run Host Snapshot Now")
        scan_now.setObjectName("action")
        self.host_poll_start = QPushButton("Start Live Polling (10s)")
        self.host_poll_stop = QPushButton("Stop Polling")
        self.host_poll_stop.setEnabled(False)
        scan_file_btn = QPushButton("Scan Local File…")
        scan_now.clicked.connect(self.run_single_host_scan)
        self.host_poll_start.clicked.connect(self.start_host_telemetry)
        self.host_poll_stop.clicked.connect(self.stop_host_telemetry)
        scan_file_btn.clicked.connect(self.scan_single_host_file)
        self.host_status = QLabel("Endpoint polling is stopped · click Run Host Snapshot Now for live OS telemetry.")
        self.host_status.setObjectName("muted")
        ctrl.addWidget(scan_now)
        ctrl.addWidget(self.host_poll_start)
        ctrl.addWidget(self.host_poll_stop)
        ctrl.addWidget(scan_file_btn)
        ctrl.addWidget(self.host_status, 1)
        layout.addLayout(ctrl)

        self.endpoint_cards: dict[str, MetricCard] = {}
        ep_row = QHBoxLayout()
        for key, title, val, status, icon, accent in (
            ("cpu", "CPU Utilization", "—", "Host processor", "⚙", PALETTE["info"]),
            ("mem", "Memory Usage", "—", "RAM utilization", "▤", PALETTE["accent"]),
            ("procs", "Processes Scanned", "0", "Active OS processes", "⊡", PALETTE["text_secondary"]),
            ("findings", "Endpoint Findings", "0", "Heuristic host rules", "⚑", PALETTE["warning"]),
        ):
            c = MetricCard(title, val, status, icon=icon, accent=accent)
            self.endpoint_cards[key] = c
            ep_row.addWidget(c, 1)
        layout.addLayout(ep_row)

        tabs = QTabWidget()
        self.host_findings_table = table(["Time", "PID", "Process", "Severity", "Reason"])
        self.host_processes_table = table(["PID", "Name", "User", "Memory %", "Severity", "Reason", "Executable"])
        self.host_sockets_table = table(["PID", "Process", "Status", "Local Address", "Remote Address", "Severity", "Reason"])
        tabs.addTab(self.host_findings_table, "Heuristic Findings")
        tabs.addTab(self.host_processes_table, "Running Processes")
        tabs.addTab(self.host_sockets_table, "Active Network Sockets")
        layout.addWidget(tabs, 1)
        return page

    def run_single_host_scan(self) -> None:
        self.host_status.setText("Scanning host processes and active sockets…")
        def _scan():
            from src.host_guard import collect_system_summary, scan_host_telemetry
            res = scan_host_telemetry(persist_alerts=False)
            sys_info = collect_system_summary()
            return {
                "time": time.strftime("%H:%M:%S"),
                "system": sys_info,
                "processes": res["scanned_processes"],
                "process_rows": res.get("processes", []),
                "connections": res["scanned_connections"],
                "connection_rows": res.get("connections", []),
                "findings": res.get("findings", []),
                "new_findings": 0,
                "network_note": res.get("network_note"),
            }
        job = Job(_scan)
        job.succeeded.connect(self.on_host_snapshot)
        job.failed.connect(lambda err: self.host_status.setText(f"Host scan failed: {err}"))
        self._start_job(job)

    def stop_host_telemetry(self) -> None:
        worker = self.live_workers.get("host")
        if worker and worker.isRunning():
            worker.stop()
        if hasattr(self, "host_poll_start"):
            self.host_poll_start.setEnabled(True)
            self.host_poll_stop.setEnabled(False)
        self.host_status.setText("Endpoint polling stopped.")
        self._sync_global_status_badges()

    def scan_single_host_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select file for static artifact inspection", str(get_state_dir()))
        if not path:
            return
        from src.host_guard import inspect_generic_file
        try:
            res = inspect_generic_file(path)
            QMessageBox.information(
                self,
                "Static File Inspection",
                f"File: {res['file']}\nVerdict: {res['verdict']}\nEntropy: {res['entropy']}\nSHA-256: {res['sha256']}\nReasons: {', '.join(res['reasons']) or 'None'}",
            )
        except Exception as exc:
            QMessageBox.critical(self, "File scan failed", str(exc))

    # ------------------------------------------------------------------
    # Page 12: Module Manager
    # ------------------------------------------------------------------
    def module_manager_page(self) -> QWidget:
        page, layout = self.content_page(
            "Module Manager",
            "Inspect built-in detection modules, local plugins, input schema contracts, and module runtime toggles.",
        )
        trust_note = QLabel(
            "Security policy: Local plugins under Sentinel's plugins directory execute trusted Python code. "
            "Plugins are never loaded silently from untrusted network locations."
        )
        trust_note.setWordWrap(True)
        trust_note.setStyleSheet(f"color:{PALETTE['warning']}; font-size:8.5pt;")
        layout.addWidget(trust_note)

        toggles_panel = PanelFrame("Module Activation Policy", "Controls which built-in modules attach during live DetectionEngine runs")
        t_row = QHBoxLayout()
        self.mod_nids_check = QCheckBox("Enable NIDS Flow Module (Behavioral Rules + Schema-Gated Adapter)")
        self.mod_nids_check.setChecked(self._module_enabled_states["nids"])
        self.mod_ep_check = QCheckBox("Enable Endpoint Telemetry Module (psutil Process Metadata)")
        self.mod_ep_check.setChecked(self._module_enabled_states["endpoint_telemetry"])
        apply_btn = QPushButton("Apply Module Settings")
        apply_btn.setObjectName("action")
        apply_btn.clicked.connect(self._apply_module_toggles)
        t_row.addWidget(self.mod_nids_check)
        t_row.addWidget(self.mod_ep_check)
        t_row.addWidget(apply_btn)
        t_row.addStretch(1)
        toggles_panel.outer.addLayout(t_row)
        layout.addWidget(toggles_panel)

        self.module_table = table(["Module ID", "Display Name", "Input Schema", "Enabled", "Description"])
        self._refresh_module_table()
        layout.addWidget(self.module_table, 1)
        return page

    def _apply_module_toggles(self) -> None:
        self._module_enabled_states["nids"] = self.mod_nids_check.isChecked()
        self._module_enabled_states["endpoint_telemetry"] = self.mod_ep_check.isChecked()
        if hasattr(self, "flow_job") and self.flow_job.isRunning() and self.flow_job.engine is not None:
            for mod_id, enabled in self._module_enabled_states.items():
                self.flow_job.engine.set_module_enabled(mod_id, enabled)
        self._refresh_module_table()

    def _refresh_module_table(self) -> None:
        from sentinel.config import data_home
        from sentinel.modules.manager import ModuleManager

        mgr = ModuleManager(data_home() / "plugins")
        self.module_table.setRowCount(0)
        for desc in mgr.descriptions():
            mod_id = desc["module_id"]
            enabled = self._module_enabled_states.get(mod_id, True)
            self.add_row(self.module_table, [
                mod_id,
                desc["display_name"],
                desc["input_type"],
                "Enabled" if enabled else "Disabled",
                desc["description"],
            ])

    # ------------------------------------------------------------------
    # Live Sensor Lifecycle & Event Handling
    # ------------------------------------------------------------------
    def choose_live_file_folder(self):
        path = QFileDialog.getExistingDirectory(self, "Choose folder for live file scanning", str(self.file_watch_folder))
        if path:
            self.file_watch_folder = Path(path)
            self.file_watch_path.setText(path)

    def start_live_analysis(self):
        if not self.capture_ack.isChecked():
            QMessageBox.warning(
                self, "Authorization required",
                "Select an interface and confirm authorization under Live Network Monitoring before starting live packet analysis.",
            )
            self.navigate(2)
            return
        self.start_flow_analysis()
        self.start_host_telemetry()
        worker = self.live_workers.get("files")
        if not worker or not worker.isRunning():
            worker = LiveFileWatchJob(self.file_watch_folder)
            worker.status.connect(self.on_file_watch_status)
            worker.item_done.connect(self.on_file_watch_item)
            self.live_workers["files"] = worker
            worker.start()
        self.start_all_live.setEnabled(False)
        self.stop_all_live.setEnabled(True)

    def stop_live_analysis(self):
        for worker in self.live_workers.values():
            if worker.isRunning():
                worker.stop()
        self.stop_flow_analysis()
        self.stop_host_telemetry()
        self.start_all_live.setEnabled(True)
        self.stop_all_live.setEnabled(False)
        for module in ("NIDS", "MALWARE"):
            widgets = self.live_feed_widgets.get(module)
            if widgets:
                widgets["start"].setEnabled(True)
                widgets["stop"].setEnabled(False)

    def start_host_telemetry(self):
        worker = self.live_workers.get("host")
        if worker and worker.isRunning():
            return
        worker = HostTelemetryJob(interval_seconds=10)
        worker.snapshot.connect(self.on_host_snapshot)
        worker.failed.connect(lambda error: self.host_status.setText(f"Host monitor error: {error}"))
        self.live_workers["host"] = worker
        worker.start()
        if hasattr(self, "host_poll_start"):
            self.host_poll_start.setEnabled(False)
            self.host_poll_stop.setEnabled(True)
        self.host_status.setText("Passive local process and socket monitoring · 10 second refresh · no destructive actions.")
        self._sync_global_status_badges()

    def on_host_snapshot(self, snapshot):
        self._latest_host_snapshot = snapshot
        sys_info = snapshot.get("system") or {}
        if hasattr(self, "endpoint_cards"):
            self.endpoint_cards["cpu"].set_data(f"{sys_info.get('cpu_percent', 0):.1f}%", f"{sys_info.get('os', '')} · uptime {sys_info.get('uptime', '')}")
            self.endpoint_cards["mem"].set_data(f"{sys_info.get('memory_percent', 0):.1f}%", f"{sys_info.get('memory_total_gb', 0)} GB total")
            self.endpoint_cards["procs"].set_data(f"{snapshot['processes']:,}", f"{snapshot['connections']:,} active sockets")
            f_cnt = len(snapshot["findings"])
            self.endpoint_cards["findings"].set_data(f"{f_cnt}", f"{snapshot['new_findings']} newly flagged", tone="danger" if f_cnt else "success")

        self.host_status.setText(
            f"Last scan {snapshot['time']} · {snapshot['processes']} processes · "
            f"{snapshot['connections']} sockets · {len(snapshot['findings'])} finding(s)"
        )
        self.host_findings_table.setRowCount(0)
        for item in snapshot["findings"][:100]:
            self.add_row(self.host_findings_table, [
                snapshot["time"], item.get("pid", ""), item.get("name", item.get("process", "")),
                item.get("severity", ""), item.get("reason", ""),
            ])
        if hasattr(self, "host_processes_table"):
            self.host_processes_table.setSortingEnabled(False)
            self.host_processes_table.setRowCount(0)
            for proc in snapshot.get("process_rows", [])[:300]:
                self.add_row(self.host_processes_table, [
                    proc.get("pid", ""), proc.get("name", ""), proc.get("user", ""),
                    proc.get("memory_pct", ""), proc.get("severity", ""), proc.get("reason", ""), proc.get("exe", ""),
                ])
            self.host_processes_table.setSortingEnabled(True)
        if hasattr(self, "host_sockets_table"):
            self.host_sockets_table.setSortingEnabled(False)
            self.host_sockets_table.setRowCount(0)
            for conn in snapshot.get("connection_rows", [])[:300]:
                self.add_row(self.host_sockets_table, [
                    conn.get("pid", ""), conn.get("process", ""), conn.get("status", ""),
                    conn.get("local_addr", ""), conn.get("remote_addr", ""),
                    conn.get("severity", ""), conn.get("reason", ""),
                ])
            self.host_sockets_table.setSortingEnabled(True)
        self.refresh_overview_dashboard()

    def start_capture(self):
        if not self.capture_ack.isChecked():
            QMessageBox.warning(self, "Authorization required", "Confirm that you are authorized to monitor this network before starting capture.")
            return
        if hasattr(self, "flow_job") and self.flow_job.isRunning():
            QMessageBox.information(self, "Capture already active", "Stop live flow analysis before starting the separate PCAP capture.")
            return
        interface = self.interface_combo.currentText()
        if not interface:
            QMessageBox.warning(self, "No interface", "No network interface is available. Install Npcap and refresh the interface list.")
            return
        output = get_state_dir() / "captures" / f"sentinel_capture_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap"
        self.capture_table.setRowCount(0)
        self.capture_packet_count = 0
        self.capture_byte_count = 0
        self.capture_start.setEnabled(False)
        self.capture_stats.setText(f"Starting capture on {interface} · max {self.capture_limit.value():,} packets")
        self.capture_job = CaptureJob(interface, self.capture_limit.value(), output)
        self.capture_job.packet_batch.connect(self.on_packet_seen)
        self.capture_job.started.connect(lambda: self.capture_stop.setEnabled(True))
        self.capture_job.completed.connect(self.capture_completed)
        self.capture_job.failed.connect(self.capture_failed)
        self.capture_job.start()

    def start_flow_analysis(self):
        if not self.capture_ack.isChecked():
            QMessageBox.warning(self, "Authorization required", "Confirm that you are authorized to monitor this network before starting capture.")
            return
        if hasattr(self, "capture_job") and self.capture_job.isRunning():
            QMessageBox.information(self, "Capture already active", "Stop the separate PCAP capture before starting live flow analysis.")
            return
        if hasattr(self, "flow_job") and self.flow_job.isRunning():
            return
        interface = self.interface_combo.currentText()
        if not interface:
            QMessageBox.warning(self, "No interface", "No network interface is available. Install Npcap and refresh the interface list.")
            return
        self._active_interface = interface
        self._live_flows.clear()
        self._live_flow_index.clear()
        self._flow_page = 0
        self.flow_table.setRowCount(0)
        self.topology_widget.clear()
        self.main_traffic_chart.clear()
        self.main_traffic_chart.set_context(interface, "Initializing")
        self.capture_error_banner.setVisible(False)
        self._capture_status = "initializing"
        self._flow_capture_failed = False
        self.flow_start.setEnabled(False)
        self.flow_stop.setEnabled(True)
        self.flow_status.setText(f"Initializing capture on {interface}…")

        live_rules = load_config().get("nids_rules", {}).copy()
        live_rules["flows_per_window"] = self.flow_rate_threshold.value()
        live_rules["distinct_destination_ports"] = self.port_scan_threshold.value()
        self.flow_job = LiveFlowEngineJob(interface, live_rules, self._module_enabled_states)
        self.flow_job.event_received.connect(self.on_flow_engine_event)
        self.flow_job.failed.connect(lambda error: self._handle_capture_error(error))
        self.flow_job.finished.connect(self.on_flow_engine_finished)
        self.flow_job.start()
        self._sync_global_status_badges()

    def _handle_capture_error(self, message: str) -> None:
        self._capture_status = "error"
        self._flow_capture_failed = True
        self.capture_error_banner.setText(f"Capture error: {message}")
        self.capture_error_banner.setVisible(True)
        self.flow_status.setText(f"Live capture error: {message}")
        self.main_traffic_chart.set_context(self._active_interface, "Error")
        if hasattr(self, "net_cards"):
            self.net_cards["status"].set_data("ERROR", message[:64], tone="danger")
        self._sync_global_status_badges()
        self.refresh_overview_dashboard()

    def save_live_rule_thresholds(self):
        config = load_config()
        rules = dict(config.get("nids_rules", {}))
        rules["flows_per_window"] = self.flow_rate_threshold.value()
        rules["distinct_destination_ports"] = self.port_scan_threshold.value()
        save_config({"nids_rules": rules})
        self.flow_status.setText(
            f"Saved live rule thresholds · {rules['flows_per_window']} flows / 2s · "
            f"{rules['distinct_destination_ports']} ports / 10s"
        )

    def stop_flow_analysis(self):
        if hasattr(self, "flow_job") and self.flow_job.isRunning():
            self.flow_status.setText("Stopping flow analysis…")
            self.flow_job.stop()
        self.flow_stop.setEnabled(False)

    def on_flow_engine_event(self, event: dict[str, Any]):
        kind = event.get("type")
        if kind == "capture_progress":
            self._capture_status = "active"
            self._last_progress_emit_ts = time.monotonic()
            stats = event.get("stats", {})
            self._last_stats = stats
            if stats.get("local_ips"):
                self._local_ips = set(stats["local_ips"])
                self.topology_widget.set_local_ips(self._local_ips)

            pps = float(event.get("packets_per_second", 0.0))
            bps = float(event.get("bytes_per_second", 0.0))
            in_bps = float(event.get("inbound_bps", bps))
            out_bps = float(event.get("outbound_bps", 0.0))
            new_fps = float(event.get("new_flows_per_second", 0.0))
            active_flows = int(stats.get("active_flows", 0))
            det = self._pending_detections_tick
            drifts = self._pending_drifts_tick
            self._pending_detections_tick = 0
            self._pending_drifts_tick = 0

            self.main_traffic_chart.set_context(self._active_interface, "Active")
            self.main_traffic_chart.add_sample(pps, in_bps, out_bps, active_flows=active_flows, detections=det, drifts=drifts)
            self.overview_traffic_chart.add_sample(pps, in_bps, out_bps, active_flows=active_flows, detections=det)
            self._update_network_stats_ui(stats, pps, in_bps, out_bps, new_fps)
            self.flow_status.setText(
                f"Capture active · {stats.get('packets', 0):,} packets · {pps:.1f} pkt/s · "
                f"{active_flows:,} active flows · CICIDS ML inference schema-gated"
            )
            self._sync_global_status_badges()

        elif kind == "behavioral_alert":
            self._pending_detections_tick += 1
            flow = event.get("flow")
            if flow is not None:
                classification = str(event.get("classification", "SUSPICIOUS_PATTERN"))
                try:
                    save_live_behavior_event(
                        classification, event.get("severity", "medium"),
                        f"{flow.src_ip}:{flow.src_port}", f"{flow.dst_ip}:{flow.dst_port}", flow.protocol,
                        event.get("evidence", {}), flow.flow_id,
                    )
                except Exception:
                    LOG.exception("Could not persist live NIDS behavioral alert")
                self._mark_flow_finding(flow.flow_id, classification)

        elif kind == "novelty_alert":
            self._pending_detections_tick += 1
            flow = event.get("flow")
            evidence = event.get("evidence", {})
            if flow is not None:
                try:
                    save_live_novelty_event(
                        f"{flow.src_ip}:{flow.src_port}", f"{flow.dst_ip}:{flow.dst_port}",
                        flow.protocol, event.get("score", 0.0), evidence, flow.flow_id,
                    )
                except Exception:
                    LOG.exception("Could not persist live novelty investigation lead")
                features = ", ".join(evidence.get("unusual_features", {}).keys())
                stamp = time.strftime("%H:%M:%S", time.localtime(flow.end_timestamp))
                self.add_live_research_row(7, [
                    stamp, f"{flow.src_ip}:{flow.src_port}", f"{flow.dst_ip}:{flow.dst_port}",
                    flow.protocol, event.get("score", "—"), features,
                ])
                self._mark_flow_finding(flow.flow_id, f"NOVELTY_LEAD ({features or 'multi-feature'})")
            self.update_live_research_state(novelty=getattr(self, "flow_novelty_status", None), capture_running=True)

        elif kind == "capture_state":
            running = bool(event.get("running"))
            capture_status = event.get("status", "stopped")
            self._capture_status = capture_status
            if event.get("local_ips"):
                self._local_ips = set(event["local_ips"])
                self.topology_widget.set_local_ips(self._local_ips)
            if capture_status == "active":
                self._flow_capture_failed = False
                self.capture_error_banner.setVisible(False)
                self.flow_status.setText(f"Capture active on {event.get('interface', 'default')} · listening for packets")
                self.main_traffic_chart.set_context(self._active_interface or str(event.get("interface", "")), "Active")
                self.net_cards["status"].set_data("ACTIVE", f"Interface: {event.get('interface', 'default')}", tone="success")
            elif capture_status == "initializing":
                self.flow_status.setText(f"Capture initializing on {event.get('interface', 'default')}…")
                self.main_traffic_chart.set_context(self._active_interface or str(event.get("interface", "")), "Initializing")
                self.net_cards["status"].set_data("STARTING", "Opening capture handle", tone="warning")
            else:
                self.flow_status.setText("Live capture stopped.")
                self.main_traffic_chart.set_context(self._active_interface, "Stopped")
                self.net_cards["status"].set_data("STOPPED", "0 active capture", tone="muted")
            self.update_live_research_state(capture_running=running)
            self._schedule_overview_refresh()

        elif kind == "capture_error":
            self._handle_capture_error(str(event.get("message", "Unknown capture error")))

        elif kind == "module_error":
            self.flow_status.setText(f"{event.get('module_id', 'Module')} error: {event.get('message')}")

        elif kind == "concept_drift":
            self._pending_drifts_tick += 1
            signal = event.get("signal", {})
            status = event.get("adaptive_status", {})
            try:
                save_live_drift_event(
                    signal.get("feature", "unknown"), signal.get("value", 0.0),
                    signal.get("score", 0.0), signal.get("detector", "page_hinkley"),
                    status.get("observations", 0), signal.get("detected_at", ""),
                )
            except Exception:
                LOG.exception("Could not persist live concept-drift signal")
            self.flow_status.setText(
                f"Drift review signal · {signal.get('feature')}={signal.get('value')} · "
                f"{status.get('observations', 0)} flows observed · not an attack verdict"
            )
            self.add_live_research_row(6, [
                signal.get("detected_at", ""), signal.get("feature", ""),
                signal.get("value", ""), signal.get("score", ""), signal.get("detector", ""),
            ])

        elif kind == "flow_batch":
            summaries = event.get("events", [])
            for summary in summaries:
                self._process_flow_summary(summary, refresh=False, update_state=False)
            if summaries:
                latest = summaries[-1]
                self.flow_adaptive_status = latest.get("adaptive_status", {})
                self.flow_novelty_status = latest.get("novelty_status", {})
                self.update_live_research_state(self.flow_adaptive_status, self.flow_novelty_status, True)
                self._schedule_flow_table_refresh()
                self._schedule_overview_refresh()

        elif kind in {"flow_summary", "alert"}:
            flow = event.get("flow")
            if flow is None:
                return
            stats = event.get("stats", {})
            if stats:
                self._last_stats = stats
                self._update_network_stats_ui(stats)
            if kind == "flow_summary":
                self._process_flow_summary(event, refresh=True)
            else:
                self._pending_detections_tick += 1
                label = getattr(event.get("prediction"), "label", "Alert")
                self._mark_flow_finding(flow.flow_id, str(label))
            self._schedule_overview_refresh()

        elif kind == "capture_stopped":
            failed = bool(getattr(self, "_flow_capture_failed", False))
            self._capture_status = "error" if failed else "stopped"
            self.flow_status.setText(
                "Capture stopped after a capture error; check interface and permission." if failed else "Live capture stopped."
            )
            self.main_traffic_chart.set_context(self._active_interface, "Error" if failed else "Stopped")
            self.net_cards["status"].set_data("ERROR" if failed else "STOPPED", "Check NIC/permissions" if failed else "Capture stopped", tone="danger" if failed else "muted")
            self.update_live_research_state(capture_running=False)
            self._schedule_overview_refresh()

    def _process_flow_summary(
        self, event: dict[str, Any], refresh: bool = False, update_state: bool = True,
    ) -> None:
        flow = event.get("flow")
        if flow is None:
            return
        stats = event.get("stats", {})
        if stats:
            self._last_stats = stats
        if update_state:
            self.flow_adaptive_status = event.get("adaptive_status", {})
            self.flow_novelty_status = event.get("novelty_status", {})
            self.update_live_research_state(self.flow_adaptive_status, self.flow_novelty_status, True)
        is_susp = bool(event.get("is_suspicious", False))
        direction = str(event.get("direction", "inbound"))
        self.topology_widget.add_flow(
            flow.src_ip, flow.dst_ip, flow.protocol,
            byte_count=flow.byte_count, suspicious=is_susp,
        )
        stamp = time.strftime("%H:%M:%S", time.localtime(flow.end_timestamp))
        existing = self._live_flow_index.get(flow.flow_id)
        findings_list = list(existing.get("findings", [])) if existing else []
        status_text = findings_list[0] if findings_list else ("Suspicious" if is_susp else "Observed")
        entry = {
            "flow_id": flow.flow_id,
            "timestamp": stamp,
            "end_ts": flow.end_timestamp,
            "src_ip": flow.src_ip,
            "src_port": flow.src_port,
            "dst_ip": flow.dst_ip,
            "dst_port": flow.dst_port,
            "protocol": flow.protocol,
            "packets": flow.packet_count,
            "bytes": flow.byte_count,
            "duration": flow.duration_seconds,
            "status": status_text,
            "suspicious": is_susp or bool(findings_list),
            "direction": direction,
            "flow": flow,
            "findings": findings_list,
        }
        if existing is None or "flow" not in existing:
            self._live_flows.append(entry)
        self._live_flow_index[flow.flow_id] = entry
        if len(self._live_flow_index) > 3000:
            active_ids = {item["flow_id"] for item in self._live_flows}
            self._live_flow_index = {key: value for key, value in self._live_flow_index.items() if key in active_ids}
        if refresh:
            self.refresh_flow_table()

    def _mark_flow_finding(self, flow_id: str, finding_label: str) -> None:
        entry = self._live_flow_index.get(flow_id)
        if entry:
            entry["suspicious"] = True
            if finding_label not in entry["findings"]:
                entry["findings"].append(finding_label)
            entry["status"] = entry["findings"][0]
            self._schedule_flow_table_refresh()
        else:
            # Store stub if behavioral alert arrived right before flow_summary
            self._live_flow_index[flow_id] = {"findings": [finding_label], "suspicious": True}

    def _update_network_stats_ui(
        self,
        stats: dict[str, Any],
        pps: float | None = None,
        in_bps: float | None = None,
        out_bps: float | None = None,
        new_fps: float | None = None,
    ) -> None:
        if not hasattr(self, "net_cards"):
            return
        total_pkts = int(stats.get("packets", 0))
        total_bytes = int(stats.get("bytes", 0))
        in_bytes = int(stats.get("inbound_bytes", 0))
        out_bytes = int(stats.get("outbound_bytes", 0))
        active_flows = int(stats.get("active_flows", 0))
        expired_flows = int(stats.get("flows", 0))
        err_count = int(stats.get("capture_errors", 0))

        self.net_cards["status"].set_data(
            self._capture_status.upper(),
            f"{err_count} capture error(s)",
            tone="success" if self._capture_status == "active" else ("danger" if err_count else "muted"),
        )
        if pps is not None:
            self.net_cards["pps"].set_data(f"{pps:.1f}", f"{total_pkts:,} total packets")
        else:
            self.net_cards["pps"].status_label.setText(f"{total_pkts:,} total packets")
        if in_bps is not None:
            self.net_cards["in_bps"].set_data(format_bps(in_bps), f"{format_bytes(in_bytes)} received")
        else:
            self.net_cards["in_bps"].status_label.setText(f"{format_bytes(in_bytes)} received")
        if out_bps is not None:
            self.net_cards["out_bps"].set_data(format_bps(out_bps), f"{format_bytes(out_bytes)} transmitted")
        else:
            self.net_cards["out_bps"].status_label.setText(f"{format_bytes(out_bytes)} transmitted")
        self.net_cards["active_flows"].set_data(f"{active_flows:,}", f"{expired_flows:,} completed")
        self.net_cards["total_bytes"].set_data(format_bytes(total_bytes), f"{int(stats.get('suspicious_flows', 0)):,} suspicious flows")

        # Flow analytics strip
        flow_protos = stats.get("flow_protocols") or {}
        self.flow_stat_labels["active"].setText(f"{active_flows:,}")
        if new_fps is not None:
            self.flow_stat_labels["new_rate"].setText(f"{new_fps:.1f}/s")
        self.flow_stat_labels["expired"].setText(f"{expired_flows:,}")
        self.flow_stat_labels["tcp"].setText(f"{int(flow_protos.get('TCP', 0)):,}")
        self.flow_stat_labels["udp"].setText(f"{int(flow_protos.get('UDP', 0)):,}")
        self.flow_stat_labels["icmp"].setText(f"{int(flow_protos.get('ICMP', 0)) + int(flow_protos.get('ICMPv6', 0)):,}")
        self.flow_stat_labels["suspicious"].setText(f"{int(stats.get('suspicious_flows', 0)):,}")
        self.flow_stat_labels["avg_dur"].setText(format_duration(float(stats.get("avg_flow_duration", 0.0))))

        # Protocol distribution panels
        self.protocol_panel.update_distribution(
            stats.get("protocols", {}),
            stats.get("protocol_bytes", {}),
            flow_protos,
        )

    def on_flow_engine_finished(self):
        self.flow_start.setEnabled(True)
        self.flow_stop.setEnabled(False)

    def on_packet_seen(self, packet):
        if isinstance(packet, dict) and "rows" in packet:
            rows = packet["rows"]
            self.capture_packet_count += int(packet.get("packets", len(rows)))
            self.capture_byte_count += int(packet.get("bytes", sum(int(item["bytes"]) for item in rows)))
        else:
            rows = packet if isinstance(packet, list) else [packet]
            self.capture_packet_count += len(rows)
            self.capture_byte_count += sum(int(item["bytes"]) for item in rows)
        for item in rows:
            self.add_row(self.capture_table, [item["time"], item["source"], item["destination"], item["protocol"], item["bytes"]])
        while self.capture_table.rowCount() > 250:
            self.capture_table.removeRow(0)
        self.capture_stats.setText(f"Capturing · {self.capture_packet_count:,} packets · {self.capture_byte_count:,} bytes")

    def stop_capture(self):
        if hasattr(self, "capture_job") and self.capture_job.isRunning():
            self.capture_stats.setText("Stopping capture and writing PCAP…")
            self.capture_job.stop()
            self.capture_stop.setEnabled(False)

    def capture_completed(self, result):
        self.capture_start.setEnabled(True)
        self.capture_stop.setEnabled(False)
        path = result.get("pcap")
        self.capture_stats.setText(f"Capture stopped · {result['packets']:,} packets · {self.capture_byte_count:,} bytes · PCAP: {path or 'none'}")

    def capture_failed(self, error):
        self.capture_start.setEnabled(True)
        self.capture_stop.setEnabled(False)
        self.capture_stats.setText("Capture failed")
        QMessageBox.critical(self, "Network capture failed", error)

    # ------------------------------------------------------------------
    # NIDS / Malware Inference & Feature Feeds (Pages 3, 5)
    # ------------------------------------------------------------------
    def inference_page(self, module: str) -> QWidget:
        title = "Network Intrusion Detection" if module == "NIDS" else "Malware Detection"
        subtitle = (
            "Live packets are analyzed on the NIC flow path; CICIDS trained models remain schema-gated."
            if module == "NIDS"
            else "Memory-model scoring requires a compatible CIC-MalMem-2022 feature producer."
        )
        page, layout = self.content_page(title, subtitle)
        tabs = QTabWidget()
        if module == "NIDS":
            tabs.addTab(self.nids_live_entry_page(), "Live Packet Analysis")
            tabs.addTab(self.live_feature_feed_page(module), "Compatible 70-Feature Feed")
        else:
            tabs.addTab(self.live_feature_feed_page(module), "Compatible Memory Feature Feed")
        tabs.addTab(self.dataset_benchmark_page(module), "Offline Dataset Benchmark")
        layout.addWidget(tabs, 1)
        return page

    def nids_live_entry_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        note = QLabel(
            "Sentinel reads real packets from a selected network interface, reconstructs bidirectional flows, evaluates "
            "rolling-window behavioral rules, and monitors feature drift. It never asks for a CSV to run live NIDS. "
            "CICIDS2017 trained models stay isolated on their exact 70-feature schema until live extractor parity is verified."
        )
        note.setWordWrap(True)
        note.setObjectName("muted")
        layout.addWidget(note)
        action = QPushButton("Open Live Network Monitoring →")
        action.setObjectName("action")
        action.clicked.connect(lambda: self.navigate(2))
        layout.addWidget(action, alignment=Qt.AlignmentFlag.AlignLeft)
        layout.addStretch(1)
        return page

    def live_feature_feed_page(self, module: str) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        folder = ensure_runtime_dirs()["inbox_nids" if module == "NIDS" else "inbox_malware"]
        self.live_feed_folders[module] = folder
        schema_text = (
            "Optional folder feed for finalized records matching the CICIDS2017 70-feature schema."
            if module == "NIDS"
            else "Optional folder feed for finalized CIC-MalMem-2022 memory-feature records. Process metadata is not a substitute."
        )
        detail = QLabel(schema_text)
        detail.setWordWrap(True)
        detail.setObjectName("muted")
        layout.addWidget(detail)
        controls = QHBoxLayout()
        task = QComboBox()
        task.addItems(["binary", "multiclass"])
        model = QComboBox()
        if module == "NIDS":
            model_names, errors = nids_model_availability("binary")
            model.addItems(model_names or ["No compatible model available"])
            model.setToolTip("Hidden unavailable models: " + "; ".join(f"{name}: {reason}" for name, reason in errors.items()))
            task.currentTextChanged.connect(lambda value: self.refresh_nids_models(model, value))
        else:
            model.addItems(available_malware_models("binary") or ["No compatible model available"])
            task.currentTextChanged.connect(lambda value: self.refresh_malware_models(model, value))
        start_btn = QPushButton("Start Live Feed")
        start_btn.setObjectName("action")
        if module == "NIDS":
            start_btn.setEnabled(bool(model_names))
            task.currentTextChanged.connect(lambda value: start_btn.setEnabled(bool(nids_model_availability(value)[0])))
        else:
            start_btn.setEnabled(bool(available_malware_models("binary")))
            task.currentTextChanged.connect(lambda value: start_btn.setEnabled(bool(available_malware_models(value))))
        stop_btn = QPushButton("Stop Feed")
        stop_btn.setEnabled(False)
        controls.addWidget(QLabel("Task"))
        controls.addWidget(task)
        controls.addWidget(QLabel("Model"))
        controls.addWidget(model)
        controls.addWidget(start_btn)
        controls.addWidget(stop_btn)
        layout.addLayout(controls)

        path_row = QHBoxLayout()
        path_label = QLabel(str(folder))
        path_label.setWordWrap(True)
        path_label.setObjectName("muted")
        browse = QPushButton("Choose Feed Folder…")
        open_folder = QPushButton("Open Folder")
        browse.clicked.connect(lambda: self.choose_feed_folder(module, path_label))
        open_folder.clicked.connect(lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.live_feed_folders[module]))))
        path_row.addWidget(path_label, 1)
        path_row.addWidget(browse)
        path_row.addWidget(open_folder)
        layout.addLayout(path_row)

        status = QLabel("Stopped · finalized CSV files are scored automatically.")
        status.setObjectName("muted")
        layout.addWidget(status)
        results = table(["Time", "File", "Rows", "Predictions", "Novelty Outliers", "Drift Signals"])
        layout.addWidget(results, 1)
        self.live_feed_widgets[module] = {"task": task, "model": model, "start": start_btn, "stop": stop_btn, "path": path_label, "status": status, "table": results}
        start_btn.clicked.connect(lambda: self.start_feature_feed(module))
        stop_btn.clicked.connect(lambda: self.stop_feature_feed(module))
        return page

    def choose_feed_folder(self, module: str, label: QLabel):
        path = QFileDialog.getExistingDirectory(self, "Choose live feature feed folder", str(self.live_feed_folders[module]))
        if path:
            self.live_feed_folders[module] = Path(path)
            label.setText(path)

    def start_feature_feed(self, module: str):
        widgets = self.live_feed_widgets[module]
        old = self.live_workers.get(module)
        if old and old.isRunning():
            return
        worker = LiveFeatureFeedJob(module, widgets["task"].currentText(), widgets["model"].currentText(), self.live_feed_folders[module])
        worker.status.connect(widgets["status"].setText)
        worker.batch_done.connect(lambda result, name=module: self.on_live_batch(name, result))
        worker.failed.connect(lambda error, name=module: widgets["status"].setText(f"Live feed error: {error}"))
        worker.finished.connect(lambda name=module: self.on_live_worker_finished(name))
        self.live_workers[module] = worker
        widgets["start"].setEnabled(False)
        widgets["stop"].setEnabled(True)
        worker.start()

    def stop_feature_feed(self, module: str):
        worker = self.live_workers.get(module)
        if worker and worker.isRunning():
            worker.stop()
        widgets = self.live_feed_widgets[module]
        widgets["start"].setEnabled(True)
        widgets["stop"].setEnabled(False)
        widgets["status"].setText("Feed stopped.")

    def on_live_worker_finished(self, module: str):
        widgets = self.live_feed_widgets.get(module)
        if widgets:
            widgets["start"].setEnabled(True)
            widgets["stop"].setEnabled(False)

    def on_live_batch(self, module: str, result: dict[str, Any]):
        widgets = self.live_feed_widgets[module]
        predictions = json.dumps(result["predictions"], ensure_ascii=False)
        novelty = "—" if result.get("novelty_rows") is None else str(result["novelty_rows"])
        self.add_row(widgets["table"], [time.strftime("%H:%M:%S"), Path(result["file"]).name, result["rows"], predictions, novelty, len(result.get("drift_events", []))])
        while widgets["table"].rowCount() > 100:
            widgets["table"].removeRow(0)
        note = f" Optional novelty scoring unavailable: {result['novelty_note']}" if result.get("novelty_note") else ""
        widgets["status"].setText(f"Processed {result['rows']:,} rows from {Path(result['file']).name}.{note}")

    def on_file_watch_status(self, status: str):
        if hasattr(self, "live_status_values"):
            self.live_status_values["files"].setText("WATCHING" if status.startswith("Watching") else "SCANNING")

    def on_file_watch_item(self, result):
        flagged = int(result.get("flagged_records", 1 if result.get("flagged") else 0) or 0)
        if hasattr(self, "live_status_values"):
            self.live_status_values["files"].setText(f"SCANNED ({flagged})")

    def dataset_benchmark_page(self, module: str) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        description = QLabel("Offline research dataset benchmark. Separate from live NIC packet and endpoint sensors.")
        description.setWordWrap(True)
        description.setObjectName("muted")
        layout.addWidget(description)
        controls = QHBoxLayout()
        source = QComboBox()
        local = bundled_dataset(module)
        if local:
            source.addItem(local[0], str(local[1]))
        else:
            source.addItem("No bundled dataset found", "")
        model = QComboBox()
        task = QComboBox()
        task.addItems(["binary", "multiclass"])
        if module == "NIDS":
            model_names, errors = nids_model_availability("binary")
            model.addItems(model_names or ["No compatible model available"])
            model.setToolTip("Hidden unavailable models: " + "; ".join(f"{name}: {reason}" for name, reason in errors.items()))
            task.currentTextChanged.connect(lambda value: self.refresh_nids_models(model, value))
        else:
            model.addItems(available_malware_models("binary") or ["No compatible model available"])
            task.currentTextChanged.connect(lambda value: self.refresh_malware_models(model, value))
        run_local = QPushButton("Process Local Dataset")
        run_local.setObjectName("action")
        run_local.setEnabled(bool(local) and bool(model_names if module == "NIDS" else available_malware_models("binary")))
        browse = QPushButton("Choose Another CSV…")
        browse.setEnabled(bool(model_names if module == "NIDS" else available_malware_models("binary")))
        malware_demo = None
        if module != "NIDS":
            malware_demo = QPushButton("Run Bundled MalMem Demo (6 samples)")
            malware_demo.setToolTip("Runs the real CIC-MalMem preprocessing and classifier on a small balanced sample from the bundled dataset. This is an offline memory-feature benchmark, not a live endpoint scan.")
            malware_demo.clicked.connect(lambda: self.start_malware_demo(task.currentText(), model.currentText(), malware_demo))
        task.currentTextChanged.connect(lambda value: (
            run_local.setEnabled(bool(local) and bool(nids_model_availability(value)[0] if module == "NIDS" else available_malware_models(value))),
            browse.setEnabled(bool(nids_model_availability(value)[0] if module == "NIDS" else available_malware_models(value))),
        ))
        run_local.clicked.connect(lambda: self.start_prediction(module, task.currentText(), model.currentText(), source.currentData(), run_local))
        browse.clicked.connect(lambda: self.choose_csv(module, task.currentText(), model.currentText(), run_local))
        controls.addWidget(QLabel("Dataset"))
        controls.addWidget(source, 2)
        controls.addWidget(QLabel("Task"))
        controls.addWidget(task)
        controls.addWidget(QLabel("Model"))
        controls.addWidget(model)
        controls.addWidget(run_local)
        controls.addWidget(browse)
        if malware_demo:
            controls.addWidget(malware_demo)
        layout.addLayout(controls)

        summary_lbl = QLabel("Select a dataset and model to run offline benchmark scoring.")
        summary_lbl.setObjectName("muted")
        metrics_lbl = QLabel("Evaluation metrics appear when reference labels are present.")
        metrics_lbl.setObjectName("muted")
        res_table = table(["Prediction", "Confidence"])
        layout.addWidget(summary_lbl)
        layout.addWidget(metrics_lbl)
        layout.addWidget(res_table, 1)

        actions = QHBoxLayout()
        export = QPushButton("Export Predictions CSV")
        export.clicked.connect(self.export_predictions)
        explain = QPushButton("Explain First Record (SHAP)")
        explain.setEnabled(model.currentText() not in {"LogisticRegression", "No compatible model available"})
        model.currentTextChanged.connect(
            lambda name: explain.setEnabled(name not in {"LogisticRegression", "No compatible model available"})
        )
        explain.clicked.connect(self.explain_last)
        actions.addWidget(export)
        actions.addWidget(explain)
        actions.addStretch(1)
        layout.addLayout(actions)
        if not hasattr(self, "inference_widgets"):
            self.inference_widgets = {}
        self.inference_widgets[module] = (task, model, source, run_local, summary_lbl, metrics_lbl, res_table)
        return page

    def start_malware_demo(self, task: str, model: str, button: QPushButton):
        """Run a small real-model demo on bundled memory-feature records."""
        if task != "binary":
            QMessageBox.information(self, "MalMem demo", "The bundled presentation demo uses the binary Benign/Malware task. Select binary to continue.")
            return
        if model not in available_malware_models(task):
            QMessageBox.warning(self, "Model unavailable", f"{model} is not available for this task.")
            return
        button.setEnabled(False)
        button.setText("Scoring demo samples…")
        _t, _m, _s, _r, summary, _metrics, _tbl = self.inference_widgets["Malware"]
        summary.setText("Reading six bundled CIC-MalMem records and scoring them with the selected model…")

        def run():
            from src.malware_pipeline import load_bundled_malware_demo, predict_malware
            frame = load_bundled_malware_demo(per_class=3)
            predictions = predict_malware(frame, task=task, model_name=model, source="pretrained")
            evaluation = self.evaluate_labeled_frame(frame, predictions, "Malware", task)
            return {"path": "Bundled CIC-MalMem demo · 6 labeled memory-feature records", "frame": frame,
                    "predictions": predictions, "evaluation": evaluation, "task": task, "model": model}

        job = Job(run)
        job.succeeded.connect(lambda result: (button.setEnabled(True), button.setText("Run Bundled MalMem Demo (6 samples)"), self.predictions_ready(result, "Malware", self.inference_widgets["Malware"][3])))
        job.failed.connect(lambda error: (button.setEnabled(True), button.setText("Run Bundled MalMem Demo (6 samples)"), self.job_failed(error, self.inference_widgets["Malware"][3])))
        self._start_job(job)

    def refresh_malware_models(self, combo: QComboBox, task: str):
        current = combo.currentText()
        combo.clear()
        models = available_malware_models(task)
        combo.addItems(models or ["No compatible model available"])
        idx = combo.findText(current)
        if idx >= 0:
            combo.setCurrentIndex(idx)

    def refresh_nids_models(self, combo: QComboBox, task: str) -> list[str]:
        current = combo.currentText()
        models, errors = nids_model_availability(task)
        combo.clear()
        combo.addItems(models or ["No compatible model available"])
        combo.setToolTip("Hidden unavailable models: " + "; ".join(f"{name}: {reason}" for name, reason in errors.items()))
        idx = combo.findText(current)
        if idx >= 0:
            combo.setCurrentIndex(idx)
        return models

    def choose_csv(self, module, task, model, button):
        path, _ = QFileDialog.getOpenFileName(self, "Select feature CSV", str(get_state_dir()), "CSV files (*.csv)")
        if path:
            self.start_prediction(module, task, model, path, button)

    def start_prediction(self, module, task, model, path, button):
        if not path:
            QMessageBox.warning(self, "Dataset unavailable", "No bundled dataset was found. Choose an input CSV instead.")
            return
        compatible_models = nids_model_availability(task)[0] if module == "NIDS" else available_malware_models(task)
        if model not in compatible_models:
            QMessageBox.warning(self, "Model unavailable", f"{model} could not be loaded safely and is not available for {task} inference.")
            return
        button.setEnabled(False)
        button.setText("Scoring…")
        _t, _m, _s, _r, summary, _metrics, _tbl = self.inference_widgets[module]
        summary.setText(f"Scoring {Path(path).name} in background worker…")
        def run():
            import pandas as pd
            from src.malware_pipeline import predict_malware
            from src.platform_inference import predict_nids
            frame = pd.read_csv(path, low_memory=False)
            predictions = predict_nids(frame, task=task, model_name=model) if module == "NIDS" else predict_malware(frame, task=task, model_name=model)
            save_events(module, predictions, path, frame)
            evaluation = self.evaluate_labeled_frame(frame, predictions, module, task)
            return {"path": path, "frame": frame, "predictions": predictions, "evaluation": evaluation, "task": task, "model": model}
        job = Job(run)
        job.succeeded.connect(lambda result: self.predictions_ready(result, module, button))
        job.failed.connect(lambda error: self.job_failed(error, button))
        self._start_job(job)

    @staticmethod
    def evaluate_labeled_frame(frame, predictions, module, task):
        import pandas as pd
        from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
        if module == "NIDS":
            target = "Binary_Label" if task == "binary" else "Multi_Label"
            if target not in frame:
                return None
            truth = frame[target]
            if task == "binary":
                truth = pd.to_numeric(truth, errors="coerce").map({0: "BENIGN", 1: "ATTACK"})
            else:
                mapping_path = get_bundle_dir() / "outputs" / "reports" / "label_mapping.json"
                mapping = json.loads(mapping_path.read_text(encoding="utf-8"))
                truth = truth.astype(str).map(mapping)
        else:
            target = "Category"
            if target not in frame:
                return None
            truth = frame[target].astype(str).str.strip()
            if task == "binary":
                truth = truth.map(lambda value: "Benign" if value.lower() == "benign" else "Malware")
        valid = truth.notna()
        if not valid.any():
            return None
        actual = truth[valid].astype(str)
        predicted = predictions.loc[valid, "prediction_label"].astype(str)
        return {
            "target": target,
            "accuracy": float(accuracy_score(actual, predicted)),
            "confusion_matrix": confusion_matrix(actual, predicted).tolist(),
            "classification_report": classification_report(actual, predicted, output_dict=True, zero_division=0),
        }

    def predictions_ready(self, result, module, button):
        button.setEnabled(True)
        button.setText("Process Local Dataset")
        self.last_results = result["predictions"].copy()
        self.last_frame = result["frame"]
        self.last_module = module
        self.last_task = result.get("task", "binary")
        self.last_model = result.get("model", "LGBMClassifier" if module == "NIDS" else "LightGBM")
        if hasattr(self, "explain_latest_button"):
            self.explain_latest_button.setEnabled(module == "NIDS" and self.last_task == "binary" and self.last_model != "LogisticRegression")
        self.last_evaluation = result.get("evaluation")
        _t, _m, _s, _r, summary, metrics_label, result_table = self.inference_widgets[module]
        summary.setText(f"{len(self.last_results):,} records · {Path(result['path']).name} · saved to local event store")
        evaluation = result.get("evaluation")
        if evaluation:
            class_rows = evaluation["classification_report"]
            classes = [f"{name} F1 {m['f1-score']:.3f}" for name, m in class_rows.items() if isinstance(m, dict) and "f1-score" in m]
            metrics_label.setText(f"Offline benchmark ({evaluation['target']}) · accuracy {evaluation['accuracy']:.3%} · " + " | ".join(classes[:5]))
        else:
            metrics_label.setText("No recognized reference label column found.")
        result_table.setRowCount(0)
        for _, row in self.last_results.head(5000).iterrows():
            self.add_row(result_table, [
                str(row.get("prediction_label", row.get("prediction", ""))),
                f"{float(row.get('confidence', 0)):.4f}" if "confidence" in row else "—",
            ])
        self.refresh_overview_dashboard()
        QMessageBox.information(self, "Prediction complete", f"Processed {len(self.last_results):,} rows. Showing up to 5,000 rows; export retains all rows.")

    def job_failed(self, error, button=None):
        if button:
            button.setEnabled(True)
            button.setText("Process Local Dataset")
        QMessageBox.critical(self, "Sentinel task failed", error)

    def export_predictions(self):
        import pandas as pd
        if self.last_results is None:
            QMessageBox.information(self, "No predictions", "Run an inference job first.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Save prediction results", "sentinel_predictions.csv", "CSV files (*.csv)")
        if path:
            pd.concat([self.last_frame.reset_index(drop=True), self.last_results.reset_index(drop=True)], axis=1).to_csv(path, index=False)

    def explain_last(self):
        if self.last_results is None:
            QMessageBox.information(self, "No prediction result", "Run an inference job before requesting an explanation.")
            return
        def run():
            import joblib
            import pandas as pd
            from src.explainability import explain_pretrained_malware, explain_tree_model
            if self.last_module == "NIDS":
                from src.platform_inference import MODEL_DIR, nids_features
                features = nids_features()
                x = self.last_frame[features].apply(pd.to_numeric, errors="coerce").replace([float("inf"), -float("inf")], float("nan")).fillna(0).iloc[:1]
                scaler = joblib.load(MODEL_DIR / "fitted_standard_scaler.joblib")
                model = joblib.load(MODEL_DIR / f"{self.last_model}_{self.last_task}.joblib")
                raw_class = int(self.last_results.iloc[0]["prediction"])
                return explain_tree_model(model, pd.DataFrame(scaler.transform(x), columns=features), max_rows=1, class_index=raw_class)
            from src.malware_pipeline import load_pretrained_malware_artifacts
            model, preprocessor, _labels = load_pretrained_malware_artifacts(task=self.last_task, model_name=self.last_model)
            return explain_pretrained_malware(model, preprocessor, self.last_frame.iloc[:1].copy(), max_rows=1, class_index=int(self.last_results.iloc[0]["prediction"]))
        job = Job(run)
        def show(data):
            data["source"] = "latest"
            data["model_name"] = self.last_model
            data["predicted_label"] = str(self.last_results.iloc[0].get("prediction_label", "prediction"))
            self.shap_explanation_ready(data)
            self.navigate(8)
        job.succeeded.connect(show)
        job.failed.connect(lambda error: QMessageBox.critical(self, "Explanation unavailable", error))
        self._start_job(job)

    # ------------------------------------------------------------------
    # Pages 6, 7, 8: Threat Intelligence (Adaptive, Unknown Threat, SHAP)
    # ------------------------------------------------------------------
    def live_research_page(self, index: int) -> QWidget:
        adaptive = index == 6
        title = "Adaptive Detection" if adaptive else "Unknown Threat Investigation"
        page, layout = self.content_page(title, "Live flow telemetry from the selected network interface; no CSV is required.")
        if adaptive:
            explanation = (
                "Page-Hinkley drift detection continuously monitors completed live flow features. "
                "A drift signal indicates statistical distribution shift; it is not an attack verdict and never retrains models on unlabelled traffic."
            )
            state = QLabel("Waiting for live flow capture · 0 flows observed")
            results = table(["Time", "Feature", "Observed Value", "Drift Score", "Detector"])
        else:
            explanation = (
                "Learns a session-local statistical baseline from the first 64 unlabeled live flows, then flags multi-feature outliers "
                "as investigation leads. An outlier is statistical evidence for review, not proof of an attack."
            )
            state = QLabel("Waiting for live capture · 0/64 baseline flows")
            results = table(["Time", "Source", "Destination", "Protocol", "Outlier Score", "Unusual Features"])

        exp_lbl = QLabel(explanation)
        exp_lbl.setWordWrap(True)
        exp_lbl.setObjectName("muted")
        layout.addWidget(exp_lbl)
        state.setWordWrap(True)
        layout.addWidget(state)
        open_live = QPushButton("Open Live Network Monitoring →")
        open_live.setObjectName("action")
        open_live.clicked.connect(lambda: self.navigate(2))
        layout.addWidget(open_live, alignment=Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(results, 1)
        self.live_research_widgets[index] = {"state": state, "table": results}
        return page

    def update_live_research_state(self, adaptive=None, novelty=None, capture_running=None):
        for index in (6, 7):
            widgets = self.live_research_widgets.get(index)
            if not widgets:
                continue
            capture = "Live capture active" if capture_running is not False else "Capture stopped"
            if index == 6 and adaptive is not None:
                last = adaptive.get("last_drift") or {}
                widgets["state"].setText(
                    f"{capture} · {adaptive.get('observations', 0):,} flows observed · "
                    f"{adaptive.get('drift_count', 0):,} drift signal(s) · last: {last.get('feature', 'none')}"
                )
            elif index == 7 and novelty is not None:
                if novelty.get("baseline_ready"):
                    baseline = f"Reference ready ({novelty.get('baseline_required', 64)} unlabeled flows)"
                else:
                    baseline = f"Learning reference ({novelty.get('baseline_observations', 0)}/{novelty.get('baseline_required', 64)} flows)"
                widgets["state"].setText(f"{capture} · {baseline} · {novelty.get('alert_count', 0)} investigation lead(s)")

    def add_live_research_row(self, index: int, values: list[Any]):
        widgets = self.live_research_widgets.get(index)
        if not widgets:
            return
        self.add_row(widgets["table"], values)
        while widgets["table"].rowCount() > 200:
            widgets["table"].removeRow(0)

    def explainable_ai_page(self) -> QWidget:
        page, layout = self.content_page(
            "Explainable AI",
            "TreeSHAP global feature importance and signed local attributions for Sentinel's trained CICIDS2017 models.",
        )
        controls = QHBoxLayout()
        self.shap_model = QComboBox()
        nids_models, errors = nids_model_availability("binary")
        self.shap_model.addItems(nids_models or ["No compatible model available"])
        self.shap_model.setToolTip("Hidden unavailable models: " + "; ".join(f"{name}: {reason}" for name, reason in errors.items()))
        self.explain_sample_button = QPushButton("Explain Bundled CICIDS Sample")
        self.explain_sample_button.setObjectName("action")
        self.explain_sample_button.setEnabled(bool(nids_models))
        self.explain_sample_button.clicked.connect(lambda: self.start_shap_explanation("sample"))
        self.explain_latest_button = QPushButton("Explain Latest NIDS Result")
        self.explain_latest_button.setEnabled(False)
        self.explain_latest_button.clicked.connect(lambda: self.start_shap_explanation("latest"))
        controls.addWidget(QLabel("NIDS Model"))
        controls.addWidget(self.shap_model)
        controls.addWidget(self.explain_sample_button)
        controls.addWidget(self.explain_latest_button)
        controls.addStretch(1)
        layout.addLayout(controls)

        self.shap_status = QLabel("SHAP ready · select a model and generate explanations.")
        self.shap_status.setWordWrap(True)
        self.shap_status.setObjectName("muted")
        layout.addWidget(self.shap_status)

        self.shap_narrative = QLabel("Run an explanation to see a plain-language summary of what the selected model output was and which measured features pushed it toward or away from that output.")
        self.shap_narrative.setWordWrap(True)
        self.shap_narrative.setObjectName("panel")
        layout.addWidget(self.shap_narrative)

        charts = QHBoxLayout()
        self.shap_global_chart = ShapBarChart("Global Feature Importance · mean |SHAP|")
        self.shap_local_chart = ShapBarChart("Local Record Attribution · signed SHAP", signed=True)
        charts.addWidget(self.shap_global_chart, 1)
        charts.addWidget(self.shap_local_chart, 1)
        layout.addLayout(charts, 1)

        note = QLabel("SHAP attributes trained CICIDS model predictions on compatible inputs; it does not explain live-flow behavioral rules or establish causality.")
        note.setWordWrap(True)
        note.setObjectName("muted")
        layout.addWidget(note)
        return page

    def start_shap_explanation(self, source: str):
        if hasattr(self, "shap_job") and self.shap_job.isRunning():
            return
        latest_frame = None
        latest_prediction = None
        if source == "latest":
            if self.last_frame is None or self.last_results is None or self.last_module != "NIDS":
                self.shap_explanation_failed("Run a NIDS prediction first.")
                return
            if self.last_task != "binary":
                self.shap_explanation_failed("Latest-result SHAP is available for binary NIDS predictions.")
                return
            if self.last_frame.empty or self.last_results.empty:
                self.shap_explanation_failed("The latest NIDS prediction contains no records to explain.")
                return
            effective_model = self.last_model
            latest_frame = self.last_frame.iloc[[-1]].copy()
            latest_prediction = int(self.last_results.iloc[-1]["prediction"])
        else:
            effective_model = self.shap_model.currentText()
        if effective_model not in nids_model_availability("binary")[0]:
            self.shap_explanation_failed(f"{effective_model} is unavailable because its model artifact failed validation.")
            return
        model_name = effective_model
        self.shap_status.setText("Calculating TreeSHAP values…")
        self.explain_sample_button.setEnabled(False)
        self.explain_latest_button.setEnabled(False)
        def run():
            import joblib
            import numpy as np
            import pandas as pd
            from src.explainability import explain_tree_model
            from src.platform_inference import MODEL_DIR, nids_features
            features = nids_features()
            scaler = joblib.load(MODEL_DIR / "fitted_standard_scaler.joblib")
            active_model_name = model_name
            model = joblib.load(MODEL_DIR / f"{active_model_name}_binary.joblib")
            if source == "sample":
                sample_path = get_bundle_dir() / "data" / "processed" / "cicids2017_sample_100k.csv"
                if not sample_path.exists():
                    raise FileNotFoundError("The bundled CICIDS2017 sample is missing.")
                selected = {0: [], 1: []}
                counts = {0: 0, 1: 0}
                for chunk in pd.read_csv(sample_path, usecols=features + ["Binary_Label"], chunksize=8192, low_memory=False):
                    labels = pd.to_numeric(chunk["Binary_Label"], errors="coerce").fillna(-1)
                    for label in (0, 1):
                        if counts[label] < 24:
                            part = chunk.loc[labels == label].head(24 - counts[label])
                            if not part.empty:
                                selected[label].append(part)
                                counts[label] += len(part)
                    if counts[0] >= 24 and counts[1] >= 24:
                        break
                frame = pd.concat(selected[0] + selected[1], ignore_index=True)
                raw = frame[features].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0)
                predicted_class = int(model.predict(scaler.transform(raw.iloc[:1]))[0])
            else:
                raw = latest_frame[features].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0)
                predicted_class = latest_prediction
            scaled = pd.DataFrame(scaler.transform(raw), columns=features)
            actual_model_class = int(model.predict(scaled.iloc[:1])[0])
            if source == "latest" and actual_model_class != predicted_class:
                raise ValueError("The saved prediction does not match the currently loaded model output; rerun NIDS prediction before explaining it.")
            result = explain_tree_model(model, scaled, max_rows=min(48, len(scaled)), class_index=predicted_class)
            result["predicted_label"] = "ATTACK" if predicted_class == 1 else "BENIGN"
            result["model_name"] = active_model_name
            result["source"] = source
            return result
        job = Job(run)
        job.succeeded.connect(self.shap_explanation_ready)
        job.failed.connect(self.shap_explanation_failed)
        self._start_job(job, attribute="shap_job")

    def shap_explanation_ready(self, result):
        from src.explainability import summarize_shap_explanation
        importance = result.get("feature_importance", [])[:12]
        local = result.get("local_explanations", [{}])[0].get("top_features", [])
        self.shap_global_chart.set_rows([(item["feature"], item["mean_abs_shap"]) for item in importance])
        self.shap_local_chart.set_rows([(item["feature"], item["shap_value"]) for item in local])
        source = "bundled CICIDS2017 sample" if result["source"] == "sample" else "latest NIDS prediction"
        self.shap_status.setText(f"SHAP ready · {result['model_name']} · predicted {result['predicted_label']} · {source} ({result['explained_rows']} rows)")
        self.shap_narrative.setText(summarize_shap_explanation(result))
        self.explain_sample_button.setEnabled(True)
        self.explain_latest_button.setEnabled(self.last_results is not None and self.last_module == "NIDS" and self.last_task == "binary")

    def shap_explanation_failed(self, error):
        self.shap_status.setText(f"SHAP explanation failed: {error}")
        self.explain_sample_button.setEnabled(True)
        self.explain_latest_button.setEnabled(self.last_results is not None and self.last_module == "NIDS" and self.last_task == "binary")

    # ------------------------------------------------------------------
    # Pages 9, 10: Operations (Alerts & Incidents, Reports & Analytics)
    # ------------------------------------------------------------------
    def events_page(self) -> QWidget:
        page, layout = self.content_page("Alerts and Incidents", "Search, filter, investigate, and triage locally stored security events.")
        controls = QHBoxLayout()
        self.event_search = QLineEdit()
        self.event_search.setPlaceholderText("Search module, finding, evidence, or analyst note")
        self.event_status_filter = QComboBox()
        self.event_status_filter.addItems(["all", "open", "investigating", "resolved", "false_positive"])
        self.event_severity_filter = QComboBox()
        self.event_severity_filter.addItems(["all", "info", "low", "medium", "high", "critical"])
        refresh = QPushButton("↻  Refresh")
        controls.addWidget(self.event_search, 1)
        controls.addWidget(QLabel("Status"))
        controls.addWidget(self.event_status_filter)
        controls.addWidget(QLabel("Severity"))
        controls.addWidget(self.event_severity_filter)
        controls.addWidget(refresh)
        layout.addLayout(controls)

        self.event_table = table(["Time (UTC)", "Module", "Source", "Finding", "Confidence", "Severity", "Status", "Occurrences", "Event ID"])
        self.event_table.setColumnHidden(8, True)
        self.event_table.cellDoubleClicked.connect(self.show_event_details)
        layout.addWidget(self.event_table, 1)

        actions = QHBoxLayout()
        self.event_status_edit = QComboBox()
        self.event_status_edit.addItems(["open", "investigating", "resolved", "false_positive"])
        self.event_note_edit = QLineEdit()
        self.event_note_edit.setPlaceholderText("Analyst note for selected finding…")
        save = QPushButton("Save Status & Note")
        save.setObjectName("action")
        save.clicked.connect(self.save_selected_event)
        inspect_btn = QPushButton("Inspect Selected")
        inspect_btn.clicked.connect(lambda: self.selected_event() and self.investigate_event(self.selected_event()))
        self.event_page_label = QLabel("Page 1")
        previous = QPushButton("‹ Prev")
        previous.clicked.connect(lambda: self.change_event_page(-1))
        next_page = QPushButton("Next ›")
        next_page.clicked.connect(lambda: self.change_event_page(1))
        export = QPushButton("Export CSV")
        export.clicked.connect(self.export_events_csv)
        actions.addWidget(self.event_status_edit)
        actions.addWidget(self.event_note_edit, 1)
        actions.addWidget(save)
        actions.addWidget(inspect_btn)
        actions.addWidget(export)
        actions.addWidget(previous)
        actions.addWidget(self.event_page_label)
        actions.addWidget(next_page)
        layout.addLayout(actions)

        self.event_offset = 0
        self.event_limit = 100
        refresh.clicked.connect(self.reload_events)
        self.event_search.textChanged.connect(lambda _text: self.reset_event_search())
        self.event_status_filter.currentTextChanged.connect(lambda _text: self.reset_event_search())
        self.event_severity_filter.currentTextChanged.connect(lambda _text: self.reset_event_search())
        self.reload_events()
        return page

    def reset_event_search(self):
        self.event_offset = 0
        QTimer.singleShot(180, self.reload_events)

    def change_event_page(self, direction: int):
        self.event_offset = max(0, self.event_offset + int(direction) * self.event_limit)
        self.reload_events()

    def current_event_filters(self):
        return {
            "limit": self.event_limit,
            "offset": self.event_offset,
            "search": self.event_search.text(),
            "status": self.event_status_filter.currentText(),
            "severity": self.event_severity_filter.currentText(),
        }

    def reload_events(self):
        t = self.event_table
        t.setSortingEnabled(False)
        t.setRowCount(0)
        events = list_events(**self.current_event_filters())
        for e in events:
            confidence = e.get("confidence")
            confidence_text = f"{float(confidence):.4f}" if confidence is not None else "—"
            self.add_row(t, [
                e.get("last_seen_utc") or e["created_utc"], e["module"],
                e["source_file"] or "", e["prediction"], confidence_text,
                e["severity"], e["status"], e.get("occurrence_count", 1), e["event_id"],
            ])
        t.setSortingEnabled(True)
        self.event_page_label.setText(f"Page {self.event_offset // self.event_limit + 1} · {len(events)} shown")

    def selected_event(self) -> str | None:
        row = self.event_table.currentRow()
        if row < 0:
            return None
        item = self.event_table.item(row, 8)
        return item.text() if item else None

    def show_event_details(self, row: int, _column: int):
        item = self.event_table.item(row, 8)
        if item:
            self.investigate_event(item.text())

    def save_selected_event(self):
        event_id = self.selected_event()
        if not event_id:
            QMessageBox.information(self, "Select a finding", "Choose a finding row before updating its status.")
            return
        update_status(event_id, self.event_status_edit.currentText(), notes=self.event_note_edit.text())
        self.reload_events()
        self.refresh_overview_dashboard()

    def export_events_csv(self):
        path, _ = QFileDialog.getSaveFileName(self, "Export filtered findings", "sentinel-events.csv", "CSV files (*.csv)")
        if not path:
            return
        filters = self.current_event_filters()
        filters["limit"] = 10000
        filters["offset"] = 0
        events = list_events(**filters)
        columns = [
            "created_utc", "last_seen_utc", "event_id", "module", "prediction",
            "severity", "status", "confidence", "occurrence_count", "analyst_notes", "source_file", "record_json",
        ]
        with open(path, "w", newline="", encoding="utf-8-sig") as output:
            writer = csv.DictWriter(output, fieldnames=columns, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(events)
        QMessageBox.information(self, "Export complete", f"Exported {len(events)} findings to {path}")

    def reports_page(self) -> QWidget:
        page, layout = self.content_page("Reports and Analytics", "Generate local HTML/JSON investigation reports and review stored event analytics.")
        panel = PanelFrame("Investigation Report Generator", "Exports summary metrics and prediction samples locally")
        row = QHBoxLayout()
        button = QPushButton("Save Latest Investigation Report")
        button.setObjectName("action")
        button.clicked.connect(self.make_report)
        export_events = QPushButton("Export Event Store Summary CSV")
        export_events.clicked.connect(self.export_events_csv)
        row.addWidget(button)
        row.addWidget(export_events)
        row.addStretch(1)
        panel.outer.addLayout(row)
        layout.addWidget(panel)
        layout.addStretch(1)
        return page

    def make_report(self):
        if self.last_results is None:
            QMessageBox.information(self, "No predictions", "Run an inference job first.")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Save investigation report",
            str(get_state_dir() / "outputs" / "reports" / "investigation.html"),
            "HTML report (*.html)",
        )
        if not path:
            return
        try:
            from src.reporting import write_investigation_report
            write_investigation_report(self.last_results, self.last_module, path, explanation=None, evaluation=getattr(self, "last_evaluation", None))
            QMessageBox.information(self, "Report saved", f"HTML and JSON report saved at {path}")
        except Exception as exc:
            self.job_failed(str(exc))

    # ------------------------------------------------------------------
    # Pages 11, 13, 14: Models, Settings, Android Simulator
    # ------------------------------------------------------------------
    def models_page(self) -> QWidget:
        page, layout = self.content_page("Models and Datasets", "Local trained model artifacts, feature schemas, and compatibility boundaries.")
        root = get_bundle_dir()
        rows = []
        for artifact in sorted((root / "outputs" / "models").glob("*.joblib")):
            rows.append([artifact.name, "CICIDS2017 (70 features)", f"{artifact.stat().st_size / 1024 / 1024:.2f} MB", "Schema-Gated (Offline/Feed)"])
        for artifact in sorted((root / "outputs" / "CIC-MalMem-2022" / "models").glob("*.joblib")):
            rows.append([artifact.name, "CIC-MalMem-2022 (52 features)", f"{artifact.stat().st_size / 1024 / 1024:.2f} MB", "Memory-Feature Only"])
        for module in ("NIDS", "MALWARE"):
            bundled = bundled_dataset(module)
            if bundled:
                p = bundled[1]
                rows.append([p.name, f"Bundled Dataset · {module}", f"{p.stat().st_size / 1024 / 1024:.2f} MB", "Offline Benchmark"])
        t = table(["Artifact", "Pipeline", "Size", "Contract"])
        for r in rows:
            self.add_row(t, r)
        feature_path = root / "outputs" / "reports" / "retained_features.json"
        feature_count = len(json.loads(feature_path.read_text(encoding="utf-8"))) if feature_path.exists() else 0
        layout.addWidget(QLabel(f"NIDS Pipeline: {feature_count} retained numeric features · StandardScaler · CICIDS2017"))
        layout.addWidget(QLabel("Malware Pipeline: independent CIC-MalMem-2022 preprocessor & schema (never applied to psutil metadata)"))
        layout.addWidget(t, 1)
        return page

    def settings_page(self) -> QWidget:
        page, layout = self.content_page("Settings and System Information", f"Sentinel {APP_VERSION} · {RESEARCH_TITLE}")
        cfg = load_config()
        panel = PanelFrame("Runtime Environment & Constraints", "Cross-platform desktop/server configuration")
        items = [
            f"Product: Sentinel {APP_VERSION}",
            f"Research Title: {RESEARCH_TITLE}",
            f"Operating Profile: {str(cfg.get('profile', 'desktop')).upper()}",
            f"Bundle Directory: {get_bundle_dir()}",
            f"Writable State Directory: {get_state_dir()}",
            "Event Persistence: SQLite (WAL mode, indexed deduplication)",
            "Packet Capture: Scapy / Npcap (metadata-only unless explicit PCAP selected)",
            "Model Compatibility: CICIDS2017 and CIC-MalMem-2022 remain schema-gated from raw live telemetry",
        ]
        for item in items:
            lbl = QLabel(item)
            lbl.setWordWrap(True)
            panel.outer.addWidget(lbl)
        layout.addWidget(panel)
        layout.addStretch(1)
        return page

    def android_simulator_page(self) -> QWidget:
        page, layout = self.content_page(
            "Android Simulator",
            "Generate real private-LAN phone-to-desktop HTTP traffic to test Sentinel's live bidirectional flow capture and rate rules.",
        )
        note = QLabel(
            "Start Live Flow Analysis on your desktop's Wi-Fi adapter first, then start the Android controller below and open the private link on your phone."
        )
        note.setWordWrap(True)
        note.setObjectName("muted")
        layout.addWidget(note)
        open_capture = QPushButton("Open Live Network Monitoring →")
        open_capture.clicked.connect(lambda: self.navigate(2))
        layout.addWidget(open_capture, alignment=Qt.AlignmentFlag.AlignLeft)

        controls = QHBoxLayout()
        self.start_mobile_button = QPushButton("Start Android Controller")
        self.start_mobile_button.setObjectName("action")
        self.stop_mobile_button = QPushButton("Stop Controller")
        self.stop_mobile_button.setEnabled(False)
        self.copy_mobile_link_button = QPushButton("Copy Phone Link")
        self.copy_mobile_link_button.setEnabled(False)
        self.start_mobile_button.clicked.connect(self.start_mobile_controller)
        self.stop_mobile_button.clicked.connect(self.stop_mobile_controller)
        self.copy_mobile_link_button.clicked.connect(self.copy_mobile_link)
        self.mobile_mode_value = QLabel("OBSERVED TRAFFIC: BENIGN")
        self.mobile_mode_value.setStyleSheet(f"font-size:15pt; font-weight:700; color:{PALETTE['success']};")
        controls.addWidget(self.start_mobile_button)
        controls.addWidget(self.stop_mobile_button)
        controls.addWidget(self.copy_mobile_link_button)
        controls.addWidget(self.mobile_mode_value, 1)
        layout.addLayout(controls)

        self.mobile_link_label = QLabel("Stopped. Start the controller, then open its link in Chrome on the same private Wi-Fi.")
        self.mobile_link_label.setWordWrap(True)
        self.mobile_link_label.setObjectName("muted")
        layout.addWidget(self.mobile_link_label)

        steps = QLabel(
            "Demo sequence: (1) Open Live Network Monitoring, select Wi-Fi, confirm authorization, and start Live Flow Analysis. "
            "(2) Start the Android controller here and open the link on your phone. "
            "(3) Send benign activity (6 flows) or rapid burst (24 flows) and wait ~5s for the 5-second idle timeout."
        )
        steps.setWordWrap(True)
        layout.addWidget(steps)
        self.mobile_events_table = table(["Time", "Phone IP", "Observed State", "Requests / 2 sec"])
        layout.addWidget(self.mobile_events_table, 1)
        return page

    def start_safe_demo(self):
        worker = self.live_workers.get("demo")
        if worker and worker.isRunning():
            return
        self.demo_table.setRowCount(0)
        worker = SafeNidsDemoJob()
        worker.status.connect(self.demo_status.setText)
        worker.record_ready.connect(self.on_demo_record)
        worker.failed.connect(lambda error: self.demo_status.setText(f"Demo error: {error}"))
        worker.finished.connect(self.on_demo_finished)
        self.live_workers["demo"] = worker
        self.start_demo_button.setEnabled(False)
        self.stop_demo_button.setEnabled(True)
        worker.start()

    def stop_safe_demo(self):
        worker = self.live_workers.get("demo")
        if worker and worker.isRunning():
            worker.stop()
        self.stop_demo_button.setEnabled(False)

    def on_demo_record(self, result):
        self.add_row(self.demo_table, [
            time.strftime("%H:%M:%S"), f"{result['index']}/{result['total']}",
            result["reference"], result["prediction"], f"{result['confidence']:.1%}",
            "Yes" if result["correct"] else "No",
        ])

    def on_demo_finished(self):
        self.start_demo_button.setEnabled(True)
        self.stop_demo_button.setEnabled(False)

    def start_mobile_controller(self):
        worker = self.live_workers.get("android")
        if worker and worker.isRunning():
            return
        token = secrets.token_urlsafe(18)
        worker = MobileControllerJob(token, port=8766)
        worker.listening.connect(lambda address: self.on_mobile_controller_started(address, token))
        worker.traffic_observed.connect(self.on_mobile_traffic_observed)
        worker.failed.connect(lambda error: self.mobile_link_label.setText(f"Controller error: {error}"))
        worker.finished.connect(self.on_mobile_controller_finished)
        self.live_workers["android"] = worker
        self.start_mobile_button.setEnabled(False)
        self.stop_mobile_button.setEnabled(True)
        self.mobile_link_label.setText("Starting controller on private network port 8766…")
        worker.start()

    def on_mobile_controller_started(self, address: str, token: str):
        self.mobile_url = f"http://{address}:8766/?key={token}"
        self.mobile_link_label.setText(f"On your Android phone, open this link while on the same Wi-Fi: {self.mobile_url}")
        self.copy_mobile_link_button.setEnabled(True)

    def copy_mobile_link(self):
        if getattr(self, "mobile_url", None):
            QApplication.clipboard().setText(self.mobile_url)
            self.mobile_link_label.setText("Phone link copied. Paste it into Chrome on your Android device.")

    def stop_mobile_controller(self):
        worker = self.live_workers.get("android")
        if worker and worker.isRunning():
            worker.stop()
        self.stop_mobile_button.setEnabled(False)
        self.copy_mobile_link_button.setEnabled(False)
        self.mobile_link_label.setText("Stopping Android controller…")

    def on_mobile_controller_finished(self):
        self.start_mobile_button.setEnabled(True)
        self.stop_mobile_button.setEnabled(False)
        self.copy_mobile_link_button.setEnabled(False)
        self.mobile_link_label.setText("Controller stopped.")

    def on_mobile_traffic_observed(self, event):
        mode = event["mode"]
        color = PALETTE["danger"] if mode == "ATTACK" else PALETTE["success"]
        label = "SUSPICIOUS BURST" if mode == "ATTACK" else "BENIGN"
        self.mobile_mode_value.setText(f"OBSERVED TRAFFIC: {label}")
        self.mobile_mode_value.setStyleSheet(f"font-size:15pt; font-weight:700; color:{color};")
        self.add_row(self.mobile_events_table, [
            time.strftime("%H:%M:%S"), event["peer_ip"], label,
            f"{event['window_count']} / {event['threshold']}",
        ])
        while self.mobile_events_table.rowCount() > 20:
            self.mobile_events_table.removeRow(0)

    @staticmethod
    def add_row(widget: QTableWidget, values: list[Any]):
        row = widget.rowCount()
        widget.insertRow(row)
        for col, value in enumerate(values):
            widget.setItem(row, col, QTableWidgetItem(str(value)))

    def closeEvent(self, event):
        timers = tuple(
            timer for timer in (
                getattr(self, "overview_timer", None),
                getattr(self, "live_chart_timer", None),
                getattr(self, "flow_table_refresh_timer", None),
                getattr(self, "overview_refresh_timer", None),
            ) if timer is not None
        )
        restart_timers = [timer for timer in timers if timer.isActive()]
        for timer in timers:
            timer.stop()

        workers = set(self._active_jobs)
        workers.update(worker for worker in self.live_workers.values() if worker is not None)
        for attr in ("flow_job", "capture_job", "job", "shap_job"):
            worker = getattr(self, attr, None)
            if worker is not None:
                workers.add(worker)

        for worker in workers:
            if worker.isRunning():
                stop = getattr(worker, "stop", None)
                if callable(stop):
                    try:
                        stop()
                    except Exception:
                        LOG.exception("Could not request background worker stop: %s", type(worker).__name__)

        deadline = time.monotonic() + 15.0
        for worker in workers:
            if worker.isRunning():
                remaining_ms = max(0, int((deadline - time.monotonic()) * 1000))
                worker.wait(remaining_ms)

        running = [worker for worker in workers if worker.isRunning()]
        if running:
            for timer in restart_timers:
                timer.start()
            QMessageBox.warning(
                self,
                "Background task still running",
                "Sentinel is waiting for background work to stop. Keep the application open and close it again after the task finishes.",
            )
            event.ignore()
            return

        self._active_jobs.clear()
        event.accept()
