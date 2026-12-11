import json
import tempfile
import unittest
from pathlib import Path

import joblib

from sentinel.models import ModelAdapter, ModelCompatibilityError


class TinyClassifier:
    classes_ = ["BENIGN", "ATTACK"]

    def predict_proba(self, data):
        try:
            feature_value = float(data.iloc[0, 0])
        except AttributeError:
            feature_value = float(data[0][0])
        return [[0.15, 0.85]] if abs(feature_value - 12.5) < 1e-8 else [[0.85, 0.15]]


class ModelAdapterTests(unittest.TestCase):
    def test_model_manifest_maps_and_orders_features(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            joblib.dump(TinyClassifier(), root / "classifier.joblib")
            (root / "manifest.json").write_text(json.dumps({
                "module_id": "nids",
                "input_type": "network_flow",
                "artifact": "classifier.joblib",
                "loader": "joblib",
                "feature_columns": ["training_duration"],
                "feature_map": {"training_duration": "flow_duration"},
                "feature_multipliers": {"training_duration": 1000000},
                "benign_labels": ["benign"],
                "threshold": 0.8
            }), encoding="utf-8")
            adapter = ModelAdapter(root)
            # Prediction input is scaled to the model's declared unit.
            result = adapter.predict({"flow_duration": 0.0000125})
            self.assertEqual(result.label, "ATTACK")
            self.assertTrue(result.is_alert)
            self.assertAlmostEqual(result.confidence, 0.85)

    def test_missing_live_feature_is_rejected(self):
        adapter = ModelAdapter.__new__(ModelAdapter)
        from sentinel.models import ModelManifest
        adapter.manifest = ModelManifest(
            module_id="nids", input_type="network_flow", artifact="unused", loader="joblib",
            feature_columns=["f1"], feature_map={"f1": "not_available"}, defaults={},
            benign_labels=["benign"], threshold=0.7, label_map={}, severity_map={}, class_labels=[],
            feature_multipliers={}
        )
        with self.assertRaises(ModelCompatibilityError):
            adapter._make_input({"flow_duration": 2.0})


if __name__ == "__main__":
    unittest.main()
