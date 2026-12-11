import tempfile
import threading
import time
from collections import deque
import unittest
from pathlib import Path
from unittest.mock import patch

from sentinel.capture.packet import PacketView
from sentinel.capture.flow import FlowTracker
from sentinel.engine import DetectionEngine


class DetectionEngineTests(unittest.TestCase):
    def test_process_flow_serializes_adaptive_novelty_and_suspicious_state(self):
        with tempfile.TemporaryDirectory() as directory:
            config = {
                "capture": {"interface": "", "idle_timeout_seconds": 1, "max_flow_seconds": 5},
                "modules": {"nids": False, "endpoint_telemetry": False},
                "models": {"nids_dir": "", "endpoint_malware_dir": ""},
            }
            with patch("sentinel.engine.data_home", return_value=Path(directory)):
                engine = DetectionEngine(config, lambda _event: None)
                violations = []

                class LockCheckedDeque(deque):
                    def __contains__(self, item):
                        if not engine._lock._is_owned():
                            violations.append("suspicious flow lookup outside engine lock")
                        return super().__contains__(item)

                class Probe:
                    def observe(self, _flow_or_features):
                        if not engine._lock._is_owned():
                            violations.append("state update outside engine lock")
                        time.sleep(0.02)
                        return [] if self is engine.adaptive else None

                    def status(self):
                        if not engine._lock._is_owned():
                            violations.append("status read outside engine lock")
                        return {}

                engine._suspicious_flow_ids = LockCheckedDeque(maxlen=2000)
                engine.adaptive = Probe()
                engine.novelty = Probe()
                flows = []
                for index in range(2):
                    now = time.time()
                    tracker = FlowTracker(idle_timeout=1, max_duration=5)
                    tracker.add_packet(PacketView(
                        now, f"192.168.1.{10 + index}", "93.184.216.34",
                        51000 + index, 443, "TCP", 6, 120, 0x02, 64,
                    ))
                    flows.extend(tracker.flush_all())

                errors = []
                def process(flow):
                    try:
                        engine._process_flow(flow)
                    except Exception as exc:  # surface worker-thread assertions in the test thread
                        errors.append(exc)

                threads = [threading.Thread(target=process, args=(flow,)) for flow in flows]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join(timeout=2)
                try:
                    self.assertTrue(all(not thread.is_alive() for thread in threads))
                    self.assertEqual(errors, [])
                    self.assertEqual(violations, [])
                finally:
                    engine.close()

    def test_capture_is_marked_active_only_after_worker_start_signal(self):
        with tempfile.TemporaryDirectory() as directory:
            events = []

            class FakeWorker:
                def __init__(self, **kwargs):
                    self.started_callback = kwargs["on_started"]

                def start(self):
                    self.started_callback()

                def stop(self):
                    pass

                @property
                def is_alive(self):
                    return True

            config = {
                "capture": {"interface": "test0", "idle_timeout_seconds": 1, "max_flow_seconds": 5},
                "modules": {"nids": False, "endpoint_telemetry": False},
                "models": {"nids_dir": "", "endpoint_malware_dir": ""},
            }
            with patch("sentinel.engine.data_home", return_value=Path(directory)), \
                 patch("sentinel.engine.ScapyCaptureWorker", FakeWorker):
                engine = DetectionEngine(config, events.append)
                engine.start_capture("test0")
                states = [event for event in events if event.get("type") == "capture_state"]
                self.assertEqual(states[0]["status"], "initializing")
                self.assertFalse(states[0]["running"])
                self.assertEqual(states[1]["status"], "active")
                self.assertTrue(states[1]["running"])
                engine.close()

    def test_idle_flow_expires_without_another_packet(self):
        with tempfile.TemporaryDirectory() as directory:
            events = []
            config = {
                "capture": {"interface": "", "idle_timeout_seconds": 0.15, "max_flow_seconds": 10},
                "modules": {"nids": False, "endpoint_telemetry": False},
                "models": {"nids_dir": "", "endpoint_malware_dir": ""},
            }
            with patch("sentinel.engine.data_home", return_value=Path(directory)):
                engine = DetectionEngine(config, events.append)
                packet = PacketView(time.time(), "11.1.0.2", "11.1.0.1", 50000, 443, "TCP", 6, 64, 0x02, 64)
                engine._on_packet(packet)
                deadline = time.time() + 2.0
                while time.time() < deadline and not any(item.get("type") == "flow_summary" for item in events):
                    time.sleep(0.05)
                self.assertTrue(any(item.get("type") == "flow_summary" for item in events))
                engine.close()

    def test_directional_traffic_and_protocol_stats_are_recorded(self):
        with tempfile.TemporaryDirectory() as directory:
            events = []
            config = {
                "capture": {"interface": "", "idle_timeout_seconds": 5, "max_flow_seconds": 10},
                "modules": {"nids": False, "endpoint_telemetry": False},
                "models": {"nids_dir": "", "endpoint_malware_dir": ""},
            }
            with patch("sentinel.engine.data_home", return_value=Path(directory)):
                engine = DetectionEngine(config, events.append)
                engine._local_ips = {"10.0.0.5", "127.0.0.1"}
                engine._on_packet(PacketView(time.time(), "10.0.0.5", "93.184.216.34", 51000, 443, "TCP", 6, 120, 0x02, 64))
                engine._on_packet(PacketView(time.time(), "93.184.216.34", "10.0.0.5", 443, 51000, "TCP", 6, 300, 0x12, 64))
                engine._on_packet(PacketView(time.time(), "8.8.8.8", "10.0.0.5", 53, 53500, "UDP", 17, 90, 0, 64))
                stats = engine.stats()
                self.assertEqual(stats["outbound_packets"], 1)
                self.assertEqual(stats["inbound_packets"], 2)
                self.assertEqual(stats["outbound_bytes"], 120)
                self.assertEqual(stats["inbound_bytes"], 390)
                self.assertEqual(stats["protocol_bytes"]["TCP"], 420)
                self.assertEqual(stats["protocol_bytes"]["UDP"], 90)
                self.assertEqual(stats["new_flows"], 2)
                engine.close()


if __name__ == "__main__":
    unittest.main()
