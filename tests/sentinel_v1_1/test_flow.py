import unittest

from sentinel.capture.flow import FlowTracker
from sentinel.capture.packet import PacketView


class FlowTrackerTests(unittest.TestCase):
    def packet(self, timestamp, src, dst, sport, dport, length=60, flags=0, proto=6):
        return PacketView(timestamp, src, dst, sport, dport, "TCP" if proto == 6 else "UDP", proto, length, flags, 64)

    def test_bidirectional_packets_group_into_one_flow(self):
        tracker = FlowTracker(idle_timeout=3, max_duration=30)
        tracker.add_packet(self.packet(100.0, "10.0.0.2", "10.0.0.1", 51515, 443, 60, 0x02))
        tracker.add_packet(self.packet(100.2, "10.0.0.1", "10.0.0.2", 443, 51515, 70, 0x12))
        tracker.add_packet(self.packet(100.4, "10.0.0.2", "10.0.0.1", 51515, 443, 90, 0x10))
        self.assertEqual(len(tracker), 1)
        record = tracker.expire_idle(104.0)[0]
        self.assertEqual(record.packet_count, 3)
        self.assertEqual(record.byte_count, 220)
        self.assertEqual(record.features["total_fwd_packets"], 2)
        self.assertEqual(record.features["total_bwd_packets"], 1)
        self.assertEqual(record.features["syn_count"], 2)
        self.assertEqual(record.features["ack_count"], 2)
        self.assertAlmostEqual(record.features["flow_duration"], 0.4)

    def test_reverse_udp_flow_matches(self):
        tracker = FlowTracker(idle_timeout=1, max_duration=10)
        tracker.add_packet(self.packet(1.0, "192.0.2.1", "192.0.2.2", 53000, 53, 80, proto=17))
        tracker.add_packet(self.packet(1.1, "192.0.2.2", "192.0.2.1", 53, 53000, 100, proto=17))
        record = tracker.flush_all()[0]
        self.assertEqual(record.packet_count, 2)
        self.assertEqual(record.features["protocol"], 17)
        self.assertEqual(record.features["total_bwd_bytes"], 100)

    def test_max_duration_rolls_flow(self):
        tracker = FlowTracker(idle_timeout=100, max_duration=2)
        tracker.add_packet(self.packet(10.0, "a", "b", 1, 2))
        completed = tracker.add_packet(self.packet(12.5, "a", "b", 1, 2))
        self.assertIsNotNone(completed)
        self.assertEqual(completed.packet_count, 1)
        self.assertEqual(len(tracker), 1)
        self.assertEqual(tracker.flush_all()[0].packet_count, 1)


if __name__ == "__main__":
    unittest.main()
