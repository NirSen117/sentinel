"""Unsupervised investigation of unusual live flow records.

The monitor builds a session-local reference from the first completed flows on
the selected interface. Those observations are *not* labeled benign. Later
outliers are investigation leads only; they are never assigned attack labels
or fed into a supervised model.
"""
from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
import math
import statistics
import time
from typing import Any

from sentinel.capture.flow import FlowRecord


class LiveNoveltyMonitor:
    FEATURES = (
        "flow_duration", "total_packets", "total_bytes",
        "flow_packets_per_second", "flow_bytes_per_second",
        "packet_length_mean", "flow_iat_mean", "syn_count",
    )

    def __init__(self, baseline_flows: int = 64, z_threshold: float = 4.5,
                 source_cooldown_seconds: float = 60.0, max_sources: int = 2048):
        if baseline_flows < 16:
            raise ValueError("Live novelty baseline must contain at least 16 flows")
        if z_threshold <= 0 or source_cooldown_seconds < 0 or max_sources < 1:
            raise ValueError("Novelty thresholds and limits must be positive")
        self.baseline_flows = int(baseline_flows)
        self.z_threshold = float(z_threshold)
        self.source_cooldown_seconds = float(source_cooldown_seconds)
        self.max_sources = int(max_sources)
        self._baseline: dict[str, list[float]] = {key: [] for key in self.FEATURES}
        self._reference: dict[str, tuple[float, float]] = {}
        self._cooldowns: dict[str, float] = {}
        self.observations = 0
        self.alert_count = 0

    @staticmethod
    def _value(name: str, raw: Any) -> float:
        value = float(raw or 0.0)
        if not math.isfinite(value):
            value = 0.0
        # Count/rate features are heavy-tailed. Log scaling keeps a single
        # large flow from making the baseline useless for all other flows.
        return math.log1p(max(0.0, value))

    def _build_reference(self) -> None:
        for name, values in self._baseline.items():
            median = statistics.median(values)
            mad = statistics.median(abs(value - median) for value in values)
            # A small floor handles constant or quantized baseline features.
            scale = max(1.4826 * mad, 0.15)
            self._reference[name] = (median, scale)

    def observe(self, flow: FlowRecord, now: float | None = None) -> dict[str, Any] | None:
        """Learn an initial unlabeled baseline, then emit sparse outlier leads."""
        self.observations += 1
        vector = {name: self._value(name, flow.features.get(name, 0.0)) for name in self.FEATURES}
        if len(self._reference) < len(self.FEATURES):
            for name, value in vector.items():
                self._baseline[name].append(value)
            if len(self._baseline[self.FEATURES[0]]) >= self.baseline_flows:
                self._build_reference()
            return None

        deviations = {
            name: abs((value - self._reference[name][0]) / self._reference[name][1])
            for name, value in vector.items()
        }
        unusual = {name: round(score, 2) for name, score in deviations.items()
                   if score >= self.z_threshold}
        # Require multiple independent feature deviations to avoid turning
        # ordinary flow-size variation into a stream of alerts.
        if len(unusual) < 2:
            return None
        source = flow.src_ip
        current = time.monotonic() if now is None else float(now)
        previous = self._cooldowns.get(source)
        if previous is not None and current - previous < self.source_cooldown_seconds:
            return None
        if len(self._cooldowns) >= self.max_sources:
            oldest = min(self._cooldowns, key=self._cooldowns.get)
            del self._cooldowns[oldest]
        self._cooldowns[source] = current
        self.alert_count += 1
        return {
            "type": "novelty_alert",
            "classification": "LIVE_FLOW_NOVELTY",
            "severity": "medium",
            "flow": flow,
            "score": round(max(deviations.values()), 2),
            "evidence": {
                "baseline_flows": self.baseline_flows,
                "observations": self.observations,
                "threshold_robust_z": self.z_threshold,
                "unusual_features": unusual,
                "note": "Unsupervised outlier lead from live flow metadata; not an attack verdict. The unlabeled session baseline is operator-context-dependent.",
            },
            "detected_at": datetime.now(timezone.utc).isoformat(),
        }

    def status(self) -> dict[str, Any]:
        ready = len(self._reference) == len(self.FEATURES)
        return {
            "baseline_ready": ready,
            "baseline_observations": min(self.observations, self.baseline_flows),
            "baseline_required": self.baseline_flows,
            "observations": self.observations,
            "alert_count": self.alert_count,
            "mode": "live_reference_outlier_review",
        }
