"""Bidirectional flow aggregation with bounded, streaming statistics."""
from __future__ import annotations

import math
import uuid
from dataclasses import dataclass, field
from typing import Iterable

from sentinel.capture.packet import PacketView


@dataclass(slots=True)
class OnlineStats:
    count: int = 0
    total: float = 0.0
    total_sq: float = 0.0
    minimum: float = math.inf
    maximum: float = -math.inf

    def add(self, value: float) -> None:
        self.count += 1
        self.total += value
        self.total_sq += value * value
        self.minimum = min(self.minimum, value)
        self.maximum = max(self.maximum, value)

    @property
    def mean(self) -> float:
        return self.total / self.count if self.count else 0.0

    @property
    def std(self) -> float:
        if not self.count:
            return 0.0
        return math.sqrt(max(0.0, self.total_sq / self.count - self.mean * self.mean))

    @property
    def min_value(self) -> float:
        return self.minimum if self.count else 0.0

    @property
    def max_value(self) -> float:
        return self.maximum if self.count else 0.0


@dataclass(slots=True)
class FlowState:
    flow_id: str
    first_packet: PacketView
    last_timestamp: float
    total_packets: int = 0
    total_bytes: int = 0
    fwd_packets: int = 0
    bwd_packets: int = 0
    fwd_bytes: int = 0
    bwd_bytes: int = 0
    fwd_lengths: OnlineStats = field(default_factory=OnlineStats)
    bwd_lengths: OnlineStats = field(default_factory=OnlineStats)
    packet_lengths: OnlineStats = field(default_factory=OnlineStats)
    flow_iat: OnlineStats = field(default_factory=OnlineStats)
    fwd_iat: OnlineStats = field(default_factory=OnlineStats)
    bwd_iat: OnlineStats = field(default_factory=OnlineStats)
    ttl_stats: OnlineStats = field(default_factory=OnlineStats)
    last_fwd_timestamp: float | None = None
    last_bwd_timestamp: float | None = None
    syn_count: int = 0
    ack_count: int = 0
    fin_count: int = 0
    rst_count: int = 0
    psh_count: int = 0
    urg_count: int = 0

    def add(self, packet: PacketView, forward: bool) -> None:
        if self.total_packets:
            self.flow_iat.add(max(0.0, packet.timestamp - self.last_timestamp))
        self.last_timestamp = max(self.last_timestamp, packet.timestamp)
        self.total_packets += 1
        self.total_bytes += packet.length
        self.packet_lengths.add(float(packet.length))
        if packet.ttl:
            self.ttl_stats.add(float(packet.ttl))

        if forward:
            self.fwd_packets += 1
            self.fwd_bytes += packet.length
            self.fwd_lengths.add(float(packet.length))
            if self.last_fwd_timestamp is not None:
                self.fwd_iat.add(max(0.0, packet.timestamp - self.last_fwd_timestamp))
            self.last_fwd_timestamp = packet.timestamp
        else:
            self.bwd_packets += 1
            self.bwd_bytes += packet.length
            self.bwd_lengths.add(float(packet.length))
            if self.last_bwd_timestamp is not None:
                self.bwd_iat.add(max(0.0, packet.timestamp - self.last_bwd_timestamp))
            self.last_bwd_timestamp = packet.timestamp

        flags = packet.tcp_flags
        self.fin_count += bool(flags & 0x01)
        self.syn_count += bool(flags & 0x02)
        self.rst_count += bool(flags & 0x04)
        self.psh_count += bool(flags & 0x08)
        self.ack_count += bool(flags & 0x10)
        self.urg_count += bool(flags & 0x20)

    def to_record(self) -> "FlowRecord":
        first = self.first_packet
        duration = max(0.0, self.last_timestamp - first.timestamp)
        safe_duration = max(duration, 1e-6)
        fwd = self.fwd_lengths
        bwd = self.bwd_lengths
        all_len = self.packet_lengths
        features = {
            "flow_duration": duration,
            "total_fwd_packets": self.fwd_packets,
            "total_bwd_packets": self.bwd_packets,
            "total_fwd_bytes": self.fwd_bytes,
            "total_bwd_bytes": self.bwd_bytes,
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "flow_packets_per_second": self.total_packets / safe_duration,
            "flow_bytes_per_second": self.total_bytes / safe_duration,
            "fwd_packet_length_min": fwd.min_value,
            "fwd_packet_length_max": fwd.max_value,
            "fwd_packet_length_mean": fwd.mean,
            "fwd_packet_length_std": fwd.std,
            "bwd_packet_length_min": bwd.min_value,
            "bwd_packet_length_max": bwd.max_value,
            "bwd_packet_length_mean": bwd.mean,
            "bwd_packet_length_std": bwd.std,
            "packet_length_min": all_len.min_value,
            "packet_length_max": all_len.max_value,
            "packet_length_mean": all_len.mean,
            "packet_length_std": all_len.std,
            "flow_iat_mean": self.flow_iat.mean,
            "flow_iat_std": self.flow_iat.std,
            "flow_iat_min": self.flow_iat.min_value,
            "flow_iat_max": self.flow_iat.max_value,
            "fwd_iat_mean": self.fwd_iat.mean,
            "fwd_iat_std": self.fwd_iat.std,
            "fwd_iat_min": self.fwd_iat.min_value,
            "fwd_iat_max": self.fwd_iat.max_value,
            "bwd_iat_mean": self.bwd_iat.mean,
            "bwd_iat_std": self.bwd_iat.std,
            "bwd_iat_min": self.bwd_iat.min_value,
            "bwd_iat_max": self.bwd_iat.max_value,
            "syn_count": self.syn_count,
            "ack_count": self.ack_count,
            "fin_count": self.fin_count,
            "rst_count": self.rst_count,
            "psh_count": self.psh_count,
            "urg_count": self.urg_count,
            "protocol": first.protocol_number,
            "src_port": first.src_port,
            "dst_port": first.dst_port,
            "ttl_mean": self.ttl_stats.mean,
            "ttl_std": self.ttl_stats.std,
        }
        return FlowRecord(
            flow_id=self.flow_id,
            start_timestamp=first.timestamp,
            end_timestamp=self.last_timestamp,
            src_ip=first.src_ip,
            dst_ip=first.dst_ip,
            src_port=first.src_port,
            dst_port=first.dst_port,
            protocol=first.protocol,
            packet_count=self.total_packets,
            byte_count=self.total_bytes,
            features=features,
        )


@dataclass(frozen=True, slots=True)
class FlowRecord:
    flow_id: str
    start_timestamp: float
    end_timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    packet_count: int
    byte_count: int
    features: dict[str, float | int]

    @property
    def duration_seconds(self) -> float:
        return max(0.0, self.end_timestamp - self.start_timestamp)


class FlowTracker:
    """Tracks forward/reverse packet pairs and expires idle flows."""

    def __init__(self, idle_timeout: float = 5.0, max_duration: float = 120.0) -> None:
        self.idle_timeout = idle_timeout
        self.max_duration = max_duration
        self._flows: dict[tuple, FlowState] = {}
        self.created_count: int = 0

    @staticmethod
    def _endpoint_key(packet: PacketView) -> tuple:
        return (packet.src_ip, packet.src_port), (packet.dst_ip, packet.dst_port), packet.protocol_number

    @staticmethod
    def _reverse_key(packet: PacketView) -> tuple:
        return (packet.dst_ip, packet.dst_port), (packet.src_ip, packet.src_port), packet.protocol_number

    def add_packet(self, packet: PacketView) -> FlowRecord | None:
        key = self._endpoint_key(packet)
        reverse = self._reverse_key(packet)
        state = self._flows.get(key)
        forward = True
        if state is None:
            state = self._flows.get(reverse)
            forward = False
        if state is None:
            state = FlowState(
                flow_id=uuid.uuid4().hex[:12],
                first_packet=packet,
                last_timestamp=packet.timestamp,
            )
            self._flows[key] = state
            self.created_count += 1
            forward = True
        elif packet.timestamp - state.first_packet.timestamp >= self.max_duration:
            record = state.to_record()
            del self._flows[key if self._flows.get(key) is state else reverse]
            fresh = FlowState(
                flow_id=uuid.uuid4().hex[:12],
                first_packet=packet,
                last_timestamp=packet.timestamp,
            )
            self._flows[key] = fresh
            self.created_count += 1
            fresh.add(packet, True)
            return record
        state.add(packet, forward)
        return None

    def expire_idle(self, now: float) -> list[FlowRecord]:
        expired: list[FlowRecord] = []
        for key, state in list(self._flows.items()):
            if now - state.last_timestamp >= self.idle_timeout:
                expired.append(state.to_record())
                del self._flows[key]
        return expired

    def flush_all(self) -> list[FlowRecord]:
        records = [state.to_record() for state in self._flows.values()]
        self._flows.clear()
        return records

    def __len__(self) -> int:
        return len(self._flows)
