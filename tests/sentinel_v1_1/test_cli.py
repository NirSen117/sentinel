import json

from sentinel.cli import _emit_json


def test_headless_rule_alert_logs_evidence_without_model_confidence(capsys):
    _emit_json({
        "type": "behavioral_alert", "module_id": "nids",
        "classification": "POSSIBLE_PORT_SCAN", "severity": "medium",
        "rule_id": "destination_port_fanout",
        "evidence": {"distinct_destination_ports": 12, "threshold": 12},
    })
    record = json.loads(capsys.readouterr().out)
    assert record["event"] == "behavioral_alert"
    assert record["label"] == "POSSIBLE_PORT_SCAN"
    assert record["detection_kind"] == "behavioral_rule"
    assert record["evidence"]["threshold"] == 12
    assert "confidence" not in record
