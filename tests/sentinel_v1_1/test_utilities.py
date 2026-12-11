import unittest

from sentinel.config import _merge, DEFAULT_CONFIG
from sentinel.ui.main_window import format_bytes


class UtilityTests(unittest.TestCase):
    def test_config_merge_keeps_defaults(self):
        config = _merge(DEFAULT_CONFIG, {"capture": {"interface": "eth0"}})
        self.assertEqual(config["capture"]["interface"], "eth0")
        self.assertTrue(config["modules"]["nids"])

    def test_format_bytes(self):
        self.assertEqual(format_bytes(512), "512 B")
        self.assertEqual(format_bytes(1024), "1.0 KB")
        self.assertEqual(format_bytes(1024 * 1024), "1.0 MB")


if __name__ == "__main__":
    unittest.main()
