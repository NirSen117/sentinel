from types import SimpleNamespace

from sentinel.modules.nids import LiveFlowBehaviorRules
from sentinel.modules.nids import NIDSModule
from sentinel.modules.base import ModuleContext


def flow(timestamp, port, *, source="10.20.0.5", destination="10.20.0.10"):
    return SimpleNamespace(end_timestamp=timestamp, src_ip=source, dst_ip=destination,
                           dst_port=port, protocol="TCP")


def test_high_flow_rate_requires_threshold_and_is_suppressed_during_cooldown():
    rules = LiveFlowBehaviorRules({"flows_per_window": 3, "alert_cooldown_seconds": 5})
    assert rules.observe(flow(100.0, 80)) == []
    assert rules.observe(flow(100.3, 80)) == []
    first = rules.observe(flow(100.6, 80))
    assert len(first) == 1
    assert first[0].classification == "SUSPICIOUS_HIGH_FLOW_RATE"
    assert first[0].evidence["observed_flows"] == 3
    assert rules.observe(flow(101.0, 80)) == []


def test_destination_port_fanout_uses_distinct_ports_and_exposes_evidence():
    rules = LiveFlowBehaviorRules({"flows_per_window": 100, "distinct_destination_ports": 3})
    assert rules.observe(flow(100.0, 22)) == []
    assert rules.observe(flow(101.0, 22)) == []
    findings = rules.observe(flow(102.0, 443))
    assert findings == []
    findings = rules.observe(flow(103.0, 8080))
    assert len(findings) == 1
    assert findings[0].classification == "POSSIBLE_PORT_SCAN"
    assert findings[0].evidence["distinct_destination_ports"] == 3
    assert findings[0].evidence["sample_ports"] == [22, 443, 8080]


def test_stale_flow_window_does_not_keep_triggering_old_sources():
    rules = LiveFlowBehaviorRules({"flows_per_window": 3, "distinct_destination_ports": 3})
    rules.observe(flow(100.0, 22))
    rules.observe(flow(100.2, 443))
    rules.observe(flow(100.4, 8080))
    assert rules.observe(flow(120.0, 80)) == []


def test_nids_module_emits_rule_alert_from_live_flow_contract():
    events = []
    context = ModuleContext(emit=events.append, model_adapters={},
                            config={"nids_rules": {"flows_per_window": 2}})
    module = NIDSModule()
    module.start(context)
    module.on_flow(flow(100.0, 443))
    module.on_flow(flow(100.2, 443))
    findings = [event for event in events if event["type"] == "behavioral_alert"]
    assert len(findings) == 1
    assert findings[0]["classification"] == "SUSPICIOUS_HIGH_FLOW_RATE"
    assert findings[0]["evidence"]["threshold"] == 2
