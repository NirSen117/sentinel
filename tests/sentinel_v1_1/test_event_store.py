import tempfile
import unittest
from pathlib import Path

from sentinel.event_store import EventStore


class EventStoreTests(unittest.TestCase):
    def test_alert_persists_and_returns_details(self):
        with tempfile.TemporaryDirectory() as directory:
            store = EventStore(Path(directory) / "events.sqlite3")
            row_id = store.add_alert("nids", "high", "DDoS", 0.92,
                                     "10.0.0.2:5000", "10.0.0.1:443", "TCP",
                                     {"flow_id": "abc123"})
            self.assertGreater(row_id, 0)
            result = store.recent_alerts(5)[0]
            self.assertEqual(result["label"], "DDoS")
            self.assertEqual(result["details"]["flow_id"], "abc123")
            store.close()


if __name__ == "__main__":
    unittest.main()
