import unittest
from sentinel.adaptive import AdaptiveLearningEngine, PageHinkley


class AdaptiveTests(unittest.TestCase):
    def test_page_hinkley_detects_sustained_shift(self):
        detector = PageHinkley(delta=0.0, threshold=2.0, alpha=1.0)
        for _ in range(60):
            detected, _ = detector.update(0.0)
        self.assertFalse(detected)
        found = False
        for _ in range(60):
            found, _ = detector.update(5.0)
            if found:
                break
        self.assertTrue(found)

    def test_unlabelled_observations_only_monitor_drift(self):
        engine = AdaptiveLearningEngine(enabled=True, threshold=1000)
        for _ in range(50):
            engine.observe({"total_bytes": 100, "total_packets": 2})
        status = engine.status()
        self.assertEqual(status["observations"], 50)
        self.assertEqual(status["feedback_count"], 0)

    def test_feedback_requires_partial_fit_and_real_labels(self):
        engine = AdaptiveLearningEngine()
        class NotIncremental:
            pass
        with self.assertRaises(TypeError):
            engine.accept_labelled_feedback([{"f": 1.0}], ["benign"], NotIncremental())


if __name__ == "__main__":
    unittest.main()
