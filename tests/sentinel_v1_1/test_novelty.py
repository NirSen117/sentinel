import unittest

from sentinel.capture.flow import FlowRecord
from sentinel.novelty import LiveNoveltyMonitor


def flow(index: int, *, packets: int = 2, byte_count: int = 120, src: str = "10.0.0.2") -> FlowRecord:
    features = {
        "flow_duration": 1.0,
        "total_packets": packets,
        "total_bytes": byte_count,
        "flow_packets_per_second": packets,
        "flow_bytes_per_second": byte_count,
        "packet_length_mean": 60.0,
        "flow_iat_mean": 0.5,
        "syn_count": 1,
    }
    return FlowRecord(str(index), float(index), float(index + 1), src, "10.0.0.1",
                      50000 + index, 443, "TCP", packets, byte_count, features)


class LiveNoveltyTests(unittest.TestCase):
    def test_first_session_flows_form_unlabeled_reference(self):
        monitor = LiveNoveltyMonitor(baseline_flows=16)
        for index in range(16):
            self.assertIsNone(monitor.observe(flow(index)))
        status = monitor.status()
        self.assertTrue(status["baseline_ready"])
        self.assertEqual(status["observations"], 16)
        self.assertEqual(status["alert_count"], 0)

    def test_live_multifeature_outlier_emits_investigation_lead(self):
        monitor = LiveNoveltyMonitor(baseline_flows=16, source_cooldown_seconds=0)
        for index in range(16):
            monitor.observe(flow(index))
        result = monitor.observe(flow(17, packets=100, byte_count=60000))
        self.assertIsNotNone(result)
        self.assertEqual(result["classification"], "LIVE_FLOW_NOVELTY")
        self.assertIn("unusual_features", result["evidence"])
        self.assertIn("not an attack verdict", result["evidence"]["note"])

    def test_per_source_cooldown_limits_repeated_leads(self):
        monitor = LiveNoveltyMonitor(baseline_flows=16, source_cooldown_seconds=30)
        for index in range(16):
            monitor.observe(flow(index))
        self.assertIsNotNone(monitor.observe(flow(17, packets=100, byte_count=60000), now=100))
        self.assertIsNone(monitor.observe(flow(18, packets=120, byte_count=70000), now=110))


if __name__ == "__main__":
    unittest.main()
