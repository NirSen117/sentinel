"""Concept-drift monitoring and guarded adaptation primitives.

Unlabelled observations are used ONLY for drift monitoring. They are never
used as training labels. Model updates require explicit trusted labels.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from math import isfinite
from typing import Any, Iterable


@dataclass(slots=True)
class DriftSignal:
    feature: str
    value: float
    score: float
    detected_at: str
    detector: str = "page_hinkley"


class PageHinkley:
    """Streaming mean-shift detector; emits after sustained deviation."""
    def __init__(self, delta: float = 0.005, threshold: float = 8.0, alpha: float = 0.999):
        self.delta, self.threshold, self.alpha = delta, threshold, alpha
        self.reset()

    def reset(self) -> None:
        self.n = 0
        self.mean = 0.0
        self.cumulative = 0.0
        self.minimum = 0.0

    def update(self, value: float) -> tuple[bool, float]:
        if not isfinite(value):
            return False, 0.0
        self.n += 1
        self.mean += (value - self.mean) / self.n
        self.cumulative = self.alpha * self.cumulative + (value - self.mean - self.delta)
        self.minimum = min(self.minimum, self.cumulative)
        score = self.cumulative - self.minimum
        if self.n >= 30 and score > self.threshold:
            self.reset()
            return True, score
        return False, score


class AdaptiveLearningEngine:
    """Tracks selected live features and gates all supervised updates."""
    DEFAULT_FEATURES = (
        "flow_duration", "total_packets", "total_bytes",
        "flow_packets_per_second", "flow_bytes_per_second",
        "packet_length_mean", "flow_iat_mean",
    )

    def __init__(self, enabled: bool = True, delta: float = 0.005,
                 threshold: float = 8.0, history_size: int = 5000):
        self.enabled = enabled
        self.detectors = {name: PageHinkley(delta, threshold) for name in self.DEFAULT_FEATURES}
        self.history = deque(maxlen=history_size)
        self.signals: deque[DriftSignal] = deque(maxlen=200)
        self.observations = 0
        self.drift_count = 0
        self.last_drift: DriftSignal | None = None
        self.feedback_count = 0

    def observe(self, features: dict[str, Any]) -> list[DriftSignal]:
        if not self.enabled:
            return []
        self.observations += 1
        self.history.append({k: float(v) for k, v in features.items()
                             if isinstance(v, (int, float)) and isfinite(float(v))})
        found = []
        for name, detector in self.detectors.items():
            raw = features.get(name)
            if isinstance(raw, (int, float)) and isfinite(float(raw)):
                # log1p stabilizes heavy-tailed count/rate features.
                import math
                value = math.copysign(math.log1p(abs(float(raw))), float(raw))
                detected, score = detector.update(value)
                if detected:
                    signal = DriftSignal(name, float(raw), float(score),
                        datetime.now(timezone.utc).isoformat())
                    self.signals.append(signal)
                    self.last_drift = signal
                    self.drift_count += 1
                    found.append(signal)
        return found

    def accept_labelled_feedback(self, feature_rows: Iterable[dict[str, Any]],
                                  labels: Iterable[Any], model: Any) -> int:
        """Apply explicit trusted labels only to estimators supporting partial_fit.

        Caller is responsible for authentication, label provenance and holdout
        evaluation before promotion. This method never fabricates labels.
        """
        rows, targets = list(feature_rows), list(labels)
        if not rows or len(rows) != len(targets):
            raise ValueError("Feature rows and trusted labels must be non-empty and aligned")
        if not hasattr(model, "partial_fit"):
            raise TypeError("This model does not support incremental partial_fit updates")
        columns = list(rows[0])
        if any(list(row) != columns for row in rows):
            raise ValueError("All feedback rows must have identical ordered features")
        matrix = [[float(row[col]) for col in columns] for row in rows]
        model.partial_fit(matrix, targets)
        self.feedback_count += len(rows)
        return len(rows)

    def status(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled, "observations": self.observations,
            "drift_count": self.drift_count, "feedback_count": self.feedback_count,
            "last_drift": ({
                "feature": self.last_drift.feature, "value": self.last_drift.value,
                "score": self.last_drift.score, "detected_at": self.last_drift.detected_at,
                "detector": self.last_drift.detector,
            } if self.last_drift else None),
            "recent_signals": [
                {"feature": s.feature, "value": s.value, "score": s.score,
                 "detected_at": s.detected_at, "detector": s.detector}
                for s in list(self.signals)[-20:]
            ],
        }
