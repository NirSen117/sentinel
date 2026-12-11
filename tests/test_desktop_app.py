import time
from pathlib import Path
from datetime import datetime, timezone
from types import SimpleNamespace
import sys
import types

import pandas as pd
from PySide6.QtWidgets import QApplication, QLabel

from app.window import CaptureJob, Job, LiveFlowEngineJob, PAGES, SentinelWindow, bundled_dataset
from sentinel.capture.packet import PacketView
from sentinel.capture.flow import FlowTracker
from src.malware_pipeline import predict_malware
from src.platform_inference import predict_nids


def test_native_window_starts_with_all_navigation_pages(monkeypatch):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance() or QApplication([])
    window = SentinelWindow()
    assert window.stack.count() == len(PAGES) == 15
    assert len(window.nav_buttons) == 15
    assert all(button is not None for button in window.nav_buttons)
    assert len(window.main_traffic_chart.samples) == 0
    assert len(window.overview_traffic_chart.samples) == 0
    for page in range(window.stack.count()):
        window.navigate(page)
        assert window.stack.currentIndex() == page
    for page in (6, 7):
        text = " ".join(label.text() for label in window.stack.widget(page).findChildren(QLabel))
        assert "Choose labeled CICIDS CSV" not in text
        assert "live" in text.lower()
    android = " ".join(label.text() for label in window.stack.widget(14).findChildren(QLabel))
    assert "5-second idle timeout" in android
    assert "Live Flow Analysis" in android
    endpoint = " ".join(label.text() for label in window.stack.widget(4).findChildren(QLabel))
    assert "CIC-MalMem-2022" in endpoint
    window.close()
    app.processEvents()


def test_event_page_exposes_filtering_and_analyst_workflow(monkeypatch):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance() or QApplication([])
    window = SentinelWindow()
    window.navigate(9)
    assert window.event_search.placeholderText().startswith("Search module")
    assert window.event_status_filter.count() == 5
    assert window.event_severity_filter.count() == 6
    assert window.event_status_edit.count() == 4
    window.close()
    app.processEvents()


def test_dashboard_overview_and_collapsible_navigation(monkeypatch):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance() or QApplication([])
    window = SentinelWindow()
    assert window.windowTitle().startswith("Sentinel V1.2.7")
    assert window.sidebar_collapsed is False
    assert window.sidebar.width() == 256
    assert set(window.overview_metrics.keys()) == {"interfaces", "packets", "flows", "threats", "endpoint", "drift"}
    assert window.security_summary_table.rowCount() >= 6
    assert window.overview_period.count() == 4
    assert window.overview_module.count() == 5
    assert window.overview_severity.count() == 5
    assert len(window.overview_traffic_chart.samples) == 0
    assert len(window.topology_widget.links) == 0

    window.sidebar_toggle.click()
    assert window.sidebar_collapsed is True
    assert all(button.width() == 44 for button in window.nav_buttons)
    window.sidebar_toggle.click()
    assert window.sidebar_collapsed is False
    assert window.nav_buttons[0].text().endswith("Security Overview")
    window.close()
    app.processEvents()


def test_live_network_monitoring_graphs_flows_filters_and_inspection(monkeypatch):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance() or QApplication([])
    window = SentinelWindow()
    window.navigate(2)

    assert set(window.net_cards.keys()) == {"status", "pps", "in_bps", "out_bps", "active_flows", "total_bytes"}
    assert list(window.window_buttons.keys()) == ["30s", "1m", "5m", "15m", "1h"]

    # Window selector & pause/resume buffering without stopping capture
    window.window_buttons["5m"].click()
    assert window.main_traffic_chart.window_label == "5m"
    window.on_flow_engine_event({
        "type": "capture_progress",
        "stats": {
            "packets": 12, "bytes": 2400, "inbound_bytes": 1600, "outbound_bytes": 800,
            "active_flows": 2, "flows": 1, "new_flows": 3, "suspicious_flows": 0,
            "avg_flow_duration": 1.25, "alerts": 0, "capture_errors": 0,
            "protocols": {"TCP": 10, "UDP": 2},
            "protocol_bytes": {"TCP": 2000, "UDP": 400},
            "flow_protocols": {"TCP": 2, "UDP": 1},
        },
        "packets_per_second": 12.0,
        "bytes_per_second": 2400.0,
        "inbound_bps": 1600.0,
        "outbound_bps": 800.0,
        "new_flows_per_second": 3.0,
    })
    assert len(window.main_traffic_chart.samples) == 1
    assert window.main_traffic_chart.samples[-1]["in_bps"] == 1600.0
    assert window.main_traffic_chart.samples[-1]["out_bps"] == 800.0
    assert window.net_cards["pps"].value_label.text() == "12.0"

    window.graph_pause_btn.click()
    assert window.main_traffic_chart.paused is True
    window.on_flow_engine_event({
        "type": "capture_progress",
        "stats": {"packets": 20, "bytes": 4000, "inbound_bytes": 2500, "outbound_bytes": 1500, "active_flows": 2},
        "packets_per_second": 8.0, "bytes_per_second": 1600.0, "inbound_bps": 900.0, "outbound_bps": 700.0,
    })
    assert len(window.main_traffic_chart.samples) == 2
    assert len(window.main_traffic_chart.frozen_snapshot) == 1
    window.graph_pause_btn.click()
    assert window.main_traffic_chart.paused is False

    # Feed real FlowRecords through FlowTracker and deliver flow_summary events
    now = time.time()
    tracker = FlowTracker(idle_timeout=1.0, max_duration=30.0)
    tracker.add_packet(PacketView(now - 2.0, "192.168.1.10", "93.184.216.34", 51000, 443, "TCP", 6, 1200, 0x02, 64))
    tracker.add_packet(PacketView(now - 1.5, "93.184.216.34", "192.168.1.10", 443, 51000, "TCP", 6, 2400, 0x12, 64))
    tracker.add_packet(PacketView(now - 1.8, "192.168.1.10", "8.8.8.8", 53500, 53, "UDP", 17, 120, 0, 64))
    flows = tracker.flush_all()

    for idx, f in enumerate(flows):
        window.on_flow_engine_event({
            "type": "flow_summary",
            "flow": f,
            "direction": "outbound",
            "is_suspicious": idx == 0,
            "stats": {
                "packets": 3, "bytes": 3720, "inbound_bytes": 2400, "outbound_bytes": 1320,
                "active_flows": 0, "flows": 2, "suspicious_flows": 1, "avg_flow_duration": 0.25,
                "protocols": {"TCP": 2, "UDP": 1}, "protocol_bytes": {"TCP": 3600, "UDP": 120},
                "flow_protocols": {"TCP": 1, "UDP": 1},
            },
        })
    assert window.flow_table.rowCount() == 2
    assert len(window.topology_widget.links) == 2

    # Filtering & inspection
    window.flow_proto_filter.setCurrentText("TCP")
    assert window.flow_table.rowCount() == 1
    window.flow_proto_filter.setCurrentText("All Protocols")
    window.flow_ip_filter.setText("8.8.8.8")
    assert window.flow_table.rowCount() == 1
    window.flow_ip_filter.clear()
    window.flow_suspicious_only.setChecked(True)
    assert window.flow_table.rowCount() == 1
    window.flow_table.cellClicked.emit(0, 0)
    assert "Flow ID:" in window.flow_inspect_summary.text()
    assert window.flow_features_table.rowCount() > 10

    # Capture error surfaces explicitly
    window.on_flow_engine_event({"type": "capture_error", "message": "Npcap permission denied"})
    assert not window.capture_error_banner.isHidden()
    assert "Npcap permission denied" in window.capture_error_banner.text()

    # Exercise QPainter rendering paths offscreen
    window.main_traffic_chart.grab()
    window.overview_traffic_chart.grab()
    window.topology_widget.grab()
    window.security_activity_chart.grab()

    window.close()
    app.processEvents()


def test_pcap_capture_uses_bounded_sniff_without_async_stop(monkeypatch, tmp_path):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    import scapy.all

    class Packet:
        def haslayer(self, _layer):
            return False

        def lastlayer(self):
            return SimpleNamespace(name="Raw")

        def __len__(self):
            return 64

    packet = Packet()
    calls = []
    completed = []
    failures = []
    packet_batches = []
    job = CaptureJob("test-interface", 10, tmp_path / "capture.pcap")

    def fake_sniff(**kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            kwargs["prn"](packet)
            return [packet]
        job.stop()
        return []

    monkeypatch.setattr(scapy.all, "sniff", fake_sniff)
    monkeypatch.setattr(scapy.all, "wrpcap", lambda path, packets: None)
    job.completed.connect(completed.append)
    job.failed.connect(failures.append)
    job.packet_batch.connect(packet_batches.append)
    job.run()

    assert failures == []
    assert len(calls) == 2
    assert all(call["timeout"] == 1 and call["store"] is True for call in calls)
    assert completed and completed[0]["packets"] == 1
    assert len(packet_batches) == 1
    assert packet_batches[0]["packets"] == 1
    assert len(packet_batches[0]["rows"]) == 1


def test_live_flow_job_exits_when_capture_worker_stops(monkeypatch):
    events = []
    closed = []

    class FakeEngine:
        def __init__(self, _config, emit):
            self.emit = emit

        def start_capture(self, _interface):
            self.emit({"type": "capture_error", "message": "Npcap unavailable"})
            self.emit({"type": "capture_stopped"})

        def close(self):
            closed.append(True)

    monkeypatch.setitem(sys.modules, "sentinel.engine", SimpleNamespace(DetectionEngine=FakeEngine))
    job = LiveFlowEngineJob("test-interface")
    job.event_received.connect(events.append)
    job.run()

    assert [event["type"] for event in events] == ["capture_error", "capture_stopped"]
    assert closed == [True]


def _completed_flow(flow_id="flow-test-1"):
    now = time.time()
    tracker = FlowTracker(idle_timeout=0.1, max_duration=10.0)
    tracker.add_packet(PacketView(now, "192.168.1.10", "93.184.216.34", 51000, 443, "TCP", 6, 120, 0x02, 64))
    flow = tracker.flush_all()[0]
    return flow.__class__(
        flow_id=flow_id,
        start_timestamp=flow.start_timestamp,
        end_timestamp=flow.end_timestamp,
        src_ip=flow.src_ip,
        dst_ip=flow.dst_ip,
        src_port=flow.src_port,
        dst_port=flow.dst_port,
        protocol=flow.protocol,
        packet_count=flow.packet_count,
        byte_count=flow.byte_count,
        features=flow.features,
    )


def test_flow_batch_preserves_prior_behavioral_and_novelty_alerts(monkeypatch):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    import app.window as window_module

    monkeypatch.setattr(window_module, "save_live_behavior_event", lambda *args, **kwargs: None)
    monkeypatch.setattr(window_module, "save_live_novelty_event", lambda *args, **kwargs: None)
    app = QApplication.instance() or QApplication([])
    window = SentinelWindow()

    for alert_kind in ("behavioral_alert", "novelty_alert"):
        flow = _completed_flow(alert_kind)
        if alert_kind == "behavioral_alert":
            alert = {"type": alert_kind, "flow": flow, "classification": "PORT_SCAN", "severity": "medium"}
        else:
            alert = {
                "type": alert_kind, "flow": flow, "score": 7.0,
                "evidence": {"unusual_features": {"packet_count": 1}},
            }
        window.on_flow_engine_event(alert)
        assert "flow" not in window._live_flow_index[flow.flow_id]

        window.on_flow_engine_event({
            "type": "flow_batch",
            "events": [{
                "type": "flow_summary", "flow": flow, "direction": "outbound",
                "is_suspicious": False, "adaptive_status": {}, "novelty_status": {},
            }],
        })
        entry = window._live_flow_index[flow.flow_id]
        assert entry["flow"] is flow
        assert entry["suspicious"] is True
        assert entry["findings"]
        assert any(item["flow_id"] == flow.flow_id for item in window._live_flows)

    window.refresh_flow_table()
    assert window.flow_table.rowCount() == 2
    window.close()
    app.processEvents()


def test_live_flow_job_flushes_summaries_emitted_during_engine_close(monkeypatch):
    flow = _completed_flow("flush-on-close")
    events = []

    class FakeEngine:
        def __init__(self, _config, emit):
            self.emit = emit

        def start_capture(self, _interface):
            pass

        def close(self):
            self.emit({"type": "flow_summary", "flow": flow})

    monkeypatch.setitem(sys.modules, "sentinel.engine", SimpleNamespace(DetectionEngine=FakeEngine))
    job = LiveFlowEngineJob("test-interface")
    job.stop_event.set()
    job.event_received.connect(events.append)
    job.run()

    batches = [event for event in events if event.get("type") == "flow_batch"]
    assert len(batches) == 1
    assert batches[0]["events"] == [{"type": "flow_summary", "flow": flow}]


def test_tracked_job_remains_referenced_and_close_waits(monkeypatch):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance() or QApplication([])
    window = SentinelWindow()
    job = Job(lambda: time.sleep(0.05))
    window._start_job(job)
    assert job in window._active_jobs
    window.close()
    assert not job.isRunning()
    app.processEvents()


def test_capture_ui_keeps_a_bounded_packet_table(monkeypatch):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance() or QApplication([])
    window = SentinelWindow()
    batch = [{
        "time": "12:00:00", "source": "192.168.1.10", "destination": "1.1.1.1",
        "protocol": "UDP", "bytes": 64,
    } for _ in range(400)]
    window.on_packet_seen(batch)
    assert window.capture_table.rowCount() == 250
    assert window.capture_packet_count == 400
    assert window.capture_byte_count == 400 * 64
    window.close()
    app.processEvents()


def test_desktop_crash_diagnostics_enable_faulthandler_and_exception_hooks(monkeypatch, tmp_path):
    import faulthandler
    import threading
    import app.main as desktop_main

    calls = []
    monkeypatch.setattr(faulthandler, "enable", lambda **kwargs: calls.append(kwargs))
    prior_stream = desktop_main._CRASH_LOG_STREAM
    prior_sys_hook = sys.excepthook
    prior_thread_hook = threading.excepthook
    try:
        log_path = tmp_path / "sentinel-desktop.log"
        desktop_main.install_crash_diagnostics(log_path)
        assert calls and calls[0]["all_threads"] is True
        assert calls[0]["file"].name == str(log_path)
        assert sys.excepthook is not sys.__excepthook__
        assert threading.excepthook is not threading.__excepthook__
    finally:
        if desktop_main._CRASH_LOG_STREAM:
            desktop_main._CRASH_LOG_STREAM.close()
        desktop_main._CRASH_LOG_STREAM = prior_stream
        sys.excepthook = prior_sys_hook
        threading.excepthook = prior_thread_hook


def test_overview_does_not_count_offline_predictions_or_novelty_as_threats(monkeypatch):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    import app.window as window_module

    created = datetime.now(timezone.utc).isoformat()
    def event(module, prediction, severity):
        return {
            "event_id": f"{module}-{prediction}", "module": module,
            "prediction": prediction, "severity": severity, "status": "open",
            "created_utc": created, "last_seen_utc": created, "source_file": "",
            "confidence": None, "occurrence_count": 1,
        }

    events = [
        event("NIDS_LIVE_RULE", "PORT_SCAN", "medium"),
        event("FILE_SCAN", "SUSPICIOUS_FILE", "high"),
        event("NIDS_LIVE_NOVELTY", "LIVE_FLOW_NOVELTY", "medium"),
        event("NIDS", "DDoS", "high"),
        event("NIDS_LIVE_DISTRIBUTION_DRIFT", "FEATURE_DISTRIBUTION_SHIFT", "info"),
    ]
    monkeypatch.setattr(window_module, "list_events", lambda **_kwargs: events)
    app = QApplication.instance() or QApplication([])
    window = SentinelWindow()
    window.refresh_overview_dashboard()

    assert window.overview_metrics["threats"].value_label.text() == "2"
    summary = window.activity_24h_stats.text()
    assert "Detections (24h): 1" in summary
    assert "Suspicious Flows: 1" in summary
    assert "Drift: 1" in summary
    window.close()
    app.processEvents()


def test_bundled_nids_binary_and_multiclass_prediction_smoke():
    root = Path(__file__).resolve().parents[1]
    frame = pd.read_csv(root / "data/processed/cicids2017_sample_100k.csv", nrows=8, low_memory=False)
    for task in ("binary", "multiclass"):
        result = predict_nids(frame, task=task, model_name="LGBMClassifier")
        assert len(result) == len(frame)
        assert "prediction_label" in result
        assert result["prediction_label"].notna().all()


def test_desktop_malware_adapter_smoke():
    root = Path(__file__).resolve().parents[1]
    frame = pd.read_csv(root / "data/CIC-MalMem-2022/raw/Obfuscated-MalMem2022.csv", nrows=8)
    result = predict_malware(frame, task="binary", model_name="LightGBM", source="pretrained")
    assert len(result) == len(frame)
    assert set(result["prediction_label"]).issubset({"Benign", "Malware"})


def test_all_bundled_nids_models_load_or_are_excluded():
    from src.platform_inference import available_nids_models, nids_model_status

    for task in ("binary", "multiclass"):
        statuses = dict(nids_model_status(task))
        available = set(available_nids_models(task))
        assert statuses
        for model_name, error in statuses.items():
            assert (model_name in available) == (not error)
            assert (Path("outputs/models") / f"{model_name}_{task}.joblib").is_file()
        assert "XGBClassifier" not in available
        assert "input stream corrupted" in statuses["XGBClassifier"]


def test_all_bundled_malware_models_load_or_are_excluded():
    from app.window import available_malware_models, malware_model_status

    for task in ("binary", "multiclass"):
        statuses = dict(malware_model_status(task))
        available = set(available_malware_models(task))
        assert statuses
        for model_name, error in statuses.items():
            assert (model_name in available) == (not error)


def test_bundled_dataset_sources_are_available():
    for module in ("NIDS", "MALWARE"):
        source = bundled_dataset(module)
        assert source is not None
        assert source[1].exists()


def test_labeled_nids_dataset_metrics_are_computed():
    root = Path(__file__).resolve().parents[1]
    frame = pd.read_csv(root / "data/processed/cicids2017_sample_100k.csv", nrows=10)
    prediction = pd.DataFrame({"prediction_label": ["BENIGN"] * len(frame)})
    result = SentinelWindow.evaluate_labeled_frame(frame, prediction, "NIDS", "binary")
    assert result is not None
    assert "accuracy" in result and "classification_report" in result
