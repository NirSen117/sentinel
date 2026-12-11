"""Packet normalization. Scapy is imported lazily by the capture adapter."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any


@dataclass(frozen=True, slots=True)
class PacketView:
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    protocol_number: int
    length: int
    tcp_flags: int = 0
    ttl: int = 0

    @property
    def time_label(self) -> str:
        return datetime.fromtimestamp(self.timestamp, tz=timezone.utc).astimezone().strftime("%H:%M:%S")


def from_scapy(packet: Any) -> PacketView | None:
    """Convert a Scapy packet into a safe metadata-only record; payload is discarded."""
    try:
        from scapy.layers.inet import IP, TCP, UDP, ICMP
        from scapy.layers.inet6 import IPv6
    except ImportError as exc:
        raise RuntimeError("Scapy is not installed. Install the project dependencies with: pip install -e .") from exc

    src_ip = dst_ip = ""
    ttl = 0
    proto_num = 0
    proto = "OTHER"
    src_port = dst_port = 0
    tcp_flags = 0

    if packet.haslayer(IP):
        layer = packet[IP]
        src_ip, dst_ip = str(layer.src), str(layer.dst)
        ttl = int(getattr(layer, "ttl", 0) or 0)
        proto_num = int(getattr(layer, "proto", 0) or 0)
    elif packet.haslayer(IPv6):
        layer = packet[IPv6]
        src_ip, dst_ip = str(layer.src), str(layer.dst)
        ttl = int(getattr(layer, "hlim", 0) or 0)
        proto_num = int(getattr(layer, "nh", 0) or 0)
    else:
        return None

    if packet.haslayer(TCP):
        transport = packet[TCP]
        proto, proto_num = "TCP", 6
        src_port, dst_port = int(transport.sport), int(transport.dport)
        tcp_flags = int(transport.flags)
    elif packet.haslayer(UDP):
        transport = packet[UDP]
        proto, proto_num = "UDP", 17
        src_port, dst_port = int(transport.sport), int(transport.dport)
    elif packet.haslayer(ICMP):
        proto, proto_num = "ICMP", 1
    elif proto_num == 58:
        proto = "ICMPv6"
    else:
        proto = f"IP-{proto_num}"

    try:
        # Exclude link-layer framing so this first-stage feature is based on the
        # network-layer packet, not the Ethernet header/trailer.
        packet_len = int(len(layer))
    except Exception:
        packet_len = 0
    stamp = float(getattr(packet, "time", 0) or 0)
    if stamp <= 0:
        stamp = datetime.now(tz=timezone.utc).timestamp()
    return PacketView(
        timestamp=stamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=proto,
        protocol_number=proto_num,
        length=packet_len,
        tcp_flags=tcp_flags,
        ttl=ttl,
    )
