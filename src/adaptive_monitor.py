"""Streaming drift monitoring utilities for Sentinel.

A drift alarm is a statistical change signal, not proof of malicious activity.
"""
from __future__ import annotations
from collections import deque
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from typing import Optional

@dataclass
class DriftEvent:
    timestamp_utc: str
    detector: str
    signal: str
    value: float
    note: str = "Distribution/error change; not an attack verdict."

class WindowDriftMonitor:
    """Dependency-free fallback: compares recent and reference window means."""
    def __init__(self, window=100, threshold=0.5):
        if window<10: raise ValueError("window must be >= 10")
        self.window=window; self.threshold=float(threshold)
        self.reference=deque(maxlen=window); self.current=deque(maxlen=window)
        self.events=[]
    def update(self,value:float):
        v=float(value)
        if len(self.reference)<self.window:
            self.reference.append(v); return None
        self.current.append(v)
        if len(self.current)<self.window: return None
        import numpy as np
        a=np.asarray(self.reference,dtype=float); b=np.asarray(self.current,dtype=float)
        scale=float(np.std(a)) or 1.0
        delta=abs(float(np.mean(b)-np.mean(a)))/scale
        if delta>=self.threshold:
            e=DriftEvent(datetime.now(timezone.utc).isoformat(),"window_mean_shift","change",delta)
            self.events.append(e); self.reference.clear(); self.reference.extend(b.tolist()); self.current.clear()
            return asdict(e)
        return None

class ADWINMonitor:
    """River ADWIN adapter. Install river to enable the literature-specified detector."""
    def __init__(self, delta=0.002):
        try:
            from river.drift import ADWIN
        except ImportError as exc:
            raise RuntimeError("Install River with: pip install river") from exc
        self.detector=ADWIN(delta=delta)
    def update(self,value:float):
        self.detector.update(float(value))
        if self.detector.drift_detected:
            return asdict(DriftEvent(datetime.now(timezone.utc).isoformat(),"ADWIN","change",float(value)))
        return None
