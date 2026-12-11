import json
import threading
from urllib.error import HTTPError
from urllib.request import Request, urlopen
import time

from src.mobile_controller import create_mobile_server
from src.event_store import list_events, save_live_behavior_event, save_live_drift_event, save_traffic_observation


def test_android_controller_detects_a_real_request_rate_burst():
    received = []
    token = "test-private-token"
    server = create_mobile_server("127.0.0.1", 0, token, received.append)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        with urlopen(f"{base}/?key={token}") as response:
            assert response.status == 200
            assert b"Send rapid burst" in response.read()
        benign = Request(f"{base}/lab/request?key={token}", data=b"", method="POST")
        with urlopen(benign) as response:
            assert json.loads(response.read())["mode"] == "BENIGN"
        burst = Request(f"{base}/lab/request?key={token}", data=b"", method="POST")
        results = []
        for _ in range(10):
            with urlopen(burst) as response:
                results.append(json.loads(response.read()))
        assert results[-1]["mode"] == "ATTACK"
        assert results[-1]["window_count"] >= 10
        assert any(item["transition"] and item["mode"] == "ATTACK" for item in received)
        time.sleep(2.05)
        with urlopen(benign) as response:
            reset = json.loads(response.read())
        assert reset["mode"] == "BENIGN"
        assert reset["transition"] is True
        denied = Request(f"{base}/lab/request", data=b"", method="POST")
        try:
            urlopen(denied)
        except HTTPError as exc:
            assert exc.code == 403
        else:
            raise AssertionError("Controller accepted an unauthenticated request")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_phone_rate_observation_is_saved_with_rule_provenance(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path))
    save_traffic_observation("ATTACK", "192.168.1.44", 12, 2.0, 10)
    event = list_events(limit=1)[0]
    assert event["module"] == "NIDS_TRAFFIC_MONITOR"
    assert event["prediction"] == "SUSPICIOUS_BURST"
    assert event["severity"] == "medium"
    assert event["confidence"] is None
    assert json.loads(event["record_json"])["detection_kind"] == "demo_endpoint_rate_rule"


def test_live_flow_rule_persistence_keeps_model_confidence_empty(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path))
    event_id = save_live_behavior_event(
        "POSSIBLE_PORT_SCAN", "medium", "10.1.0.8:50111", "10.1.0.1:22", "TCP",
        {"distinct_destination_ports": 12, "threshold": 12, "window_seconds": 10}, "flow-1",
    )
    event = next(item for item in list_events(limit=5) if item["event_id"] == event_id)
    details = json.loads(event["record_json"])
    assert event["module"] == "NIDS_LIVE_RULE"
    assert event["prediction"] == "POSSIBLE_PORT_SCAN"
    assert event["confidence"] is None
    assert details["detection_kind"] == "behavioral_rule"
    assert details["evidence"]["threshold"] == 12


def test_live_distribution_drift_signal_is_persisted_without_model_confidence(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path))
    event_id = save_live_drift_event("total_bytes", 3200.0, 9.1, "page_hinkley", 76,
                                     "2026-12-11T00:00:00+00:00")
    event = next(item for item in list_events(limit=5) if item["event_id"] == event_id)
    details = json.loads(event["record_json"])
    assert event["module"] == "NIDS_LIVE_DISTRIBUTION_DRIFT"
    assert event["prediction"] == "FEATURE_DISTRIBUTION_SHIFT"
    assert event["confidence"] is None
    assert details["detection_kind"] == "live_distribution_drift"
