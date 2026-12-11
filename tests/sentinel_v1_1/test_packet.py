import sys
import types
import unittest
from unittest.mock import patch

from sentinel.capture.packet import from_scapy


class FakeIP:
    src = "198.51.100.4"
    dst = "203.0.113.7"
    ttl = 51
    proto = 6

    def __len__(self):
        return 100


class FakeTCP:
    sport = 51515
    dport = 443
    flags = 0x12


class FakePacket:
    time = 1234.5

    def __len__(self):
        return 114  # Includes a 14-byte Ethernet header.

    def haslayer(self, layer):
        return layer in (FakeIP, FakeTCP)

    def __getitem__(self, layer):
        if layer is FakeIP:
            return FakeIP()
        if layer is FakeTCP:
            return FakeTCP()
        raise KeyError(layer)


class PacketNormalizationTests(unittest.TestCase):
    def test_extracts_metadata_and_uses_network_layer_length(self):
        scapy = types.ModuleType("scapy")
        layers = types.ModuleType("scapy.layers")
        inet = types.ModuleType("scapy.layers.inet")
        inet.IP, inet.TCP = FakeIP, FakeTCP
        inet.UDP = type("FakeUDP", (), {})
        inet.ICMP = type("FakeICMP", (), {})
        inet6 = types.ModuleType("scapy.layers.inet6")
        inet6.IPv6 = type("FakeIPv6", (), {})
        with patch.dict(sys.modules, {
            "scapy": scapy,
            "scapy.layers": layers,
            "scapy.layers.inet": inet,
            "scapy.layers.inet6": inet6,
        }):
            result = from_scapy(FakePacket())
        self.assertEqual(result.src_ip, "198.51.100.4")
        self.assertEqual(result.dst_port, 443)
        self.assertEqual(result.protocol_number, 6)
        self.assertEqual(result.tcp_flags, 0x12)
        self.assertEqual(result.length, 100)


if __name__ == "__main__":
    unittest.main()
