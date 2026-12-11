"""Network intrusion detection module."""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
import time

from sentinel.modules.base import ModuleContext


@dataclass(frozen=True, slots=True)
class BehaviorFinding:
    rule_id: str
    classification: str
    severity: str
    evidence: dict[str, object]


class LiveFlowBehaviorRules:
    """Bounded rolling-window rules for real, finalized live flow records.

    These rules report suspicious traffic patterns, not trained-model
    predictions or confirmed attacks. State is bounded by each source's
    configured observation window and a maximum number of sources.
    """

    def __init__(self, config: dict | None = None) -> None:
        config = config or {}
        self.rate_window = max(0.5, float(config.get("rate_window_seconds", 2.0)))
        self.rate_threshold = max(2, int(config.get("flows_per_window", 20)))
        self.scan_window = max(self.rate_window, float(config.get("scan_window_seconds", 10.0)))
        self.scan_threshold = max(3, int(config.get("distinct_destination_ports", 12)))
        self.cooldown = max(1.0, float(config.get("alert_cooldown_seconds", 30.0)))
        self.max_sources = max(100, int(config.get("max_tracked_sources", 5000)))
        self._flows: dict[str, deque[tuple[float, str, int, str]]] = defaultdict(deque)
        self._last_emitted: dict[tuple[str, str], float] = {}

    def observe(self, flow: object) -> list[BehaviorFinding]:
        now = float(getattr(flow, "end_timestamp", time.time()))
        source = str(getattr(flow, "src_ip", ""))
        if not source:
            return []
        if source not in self._flows and len(self._flows) >= self.max_sources:
            # Drop the least recently updated source to keep memory bounded.
            oldest = min(self._flows, key=lambda key: self._flows[key][-1][0] if self._flows[key] else 0.0)
            self._flows.pop(oldest, None)
        entries = self._flows[source]
        entries.append((now, str(getattr(flow, "dst_ip", "")),
                        int(getattr(flow, "dst_port", 0)), str(getattr(flow, "protocol", ""))))
        while entries and now - entries[0][0] > self.scan_window:
            entries.popleft()

        recent = [entry for entry in entries if now - entry[0] <= self.rate_window]
        findings: list[BehaviorFinding] = []
        distinct_ports = {entry[2] for entry in entries if entry[2] > 0}
        if len(recent) >= self.rate_threshold:
            findings.append(BehaviorFinding(
                "flow_rate", "SUSPICIOUS_HIGH_FLOW_RATE", "medium",
                {"source_ip": source, "observed_flows": len(recent),
                 "threshold": self.rate_threshold, "window_seconds": self.rate_window},
            ))
        if len(distinct_ports) >= self.scan_threshold:
            findings.append(BehaviorFinding(
                "destination_port_fanout", "POSSIBLE_PORT_SCAN", "medium",
                {"source_ip": source, "distinct_destination_ports": len(distinct_ports),
                 "threshold": self.scan_threshold, "window_seconds": self.scan_window,
                 "sample_ports": sorted(distinct_ports)[:20]},
            ))

        emitted: list[BehaviorFinding] = []
        for finding in findings:
            key = (source, finding.rule_id)
            if now - self._last_emitted.get(key, float("-inf")) >= self.cooldown:
                self._last_emitted[key] = now
                emitted.append(finding)
        # Prune cooldown keys for expired sources/windows.
        if len(self._last_emitted) > self.max_sources * 4:
            cutoff = now - self.cooldown
            self._last_emitted = {key: stamp for key, stamp in self._last_emitted.items() if stamp >= cutoff}
        return emitted


class NIDSModule:
    module_id = "nids"
    display_name = "Network Intrusion Detection"
    description = "Aggregates live packets into bidirectional flows and applies the configured network model."
    input_type = "network_flow"

    def __init__(self) -> None:
        self.context: ModuleContext | None = None
        self.enabled = True
        self.model_status = "No compatible trained model loaded; live behavior rules still inspect observed flows."
        self.behavior_rules = LiveFlowBehaviorRules()

    def start(self, context: ModuleContext) -> None:
        self.context = context
        self.behavior_rules = LiveFlowBehaviorRules(context.config.get("nids_rules", {}))
        adapter = context.model_adapters.get(self.module_id)
        self.model_status = f"Model ready: {adapter.model_name}" if adapter else self.model_status

    def on_packet(self, packet: object) -> None:
        return

    def on_flow(self, flow: object) -> None:
        if not self.enabled or self.context is None:
            return
        for finding in self.behavior_rules.observe(flow):
            self.context.emit({
                "type": "behavioral_alert", "module_id": self.module_id,
                "classification": finding.classification, "severity": finding.severity,
                "rule_id": finding.rule_id, "evidence": finding.evidence, "flow": flow,
            })
        adapter = self.context.model_adapters.get(self.module_id)
        if adapter is None:
            self.context.emit({"type": "flow", "flow": flow})
            return
        prediction = adapter.predict(flow.features)
        self.context.emit({"type": "flow", "flow": flow, "prediction": prediction})
        if prediction.is_alert:
            self.context.emit({"type": "alert", "module_id": self.module_id, "flow": flow,
                               "prediction": prediction})

    def stop(self) -> None:
        self.context = None
