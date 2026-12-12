from src.explainability import summarize_shap_explanation
from src.malware_pipeline import load_bundled_malware_demo, predict_malware


class _Signal:
    def connect(self, _callback):
        pass


class _QueuedJob:
    def __init__(self, fn):
        self.fn = fn
        self.succeeded = _Signal()
        self.failed = _Signal()


def test_shap_summary_explains_prediction_and_signed_features():
    text = summarize_shap_explanation({
        "predicted_label": "ATTACK",
        "model_name": "LightGBM",
        "source": "bundled CICIDS sample",
        "explained_rows": 4,
        "local_explanations": [{"top_features": [
            {"feature": "Flow_Duration", "shap_value": 2.25},
            {"feature": "Total_Fwd_Packets", "shap_value": -0.5},
        ]}],
    })
    assert "LightGBM classified bundled CICIDS sample as ATTACK" in text
    assert "Flow_Duration: pushed the model output toward the selected class" in text
    assert "Total_Fwd_Packets: pushed the model output away from the selected class" in text
    assert "not causal evidence" in text


def test_shap_summary_handles_missing_attributions():
    text = summarize_shap_explanation({"predicted_label": "Benign", "source": "sample"})
    assert "SHAP returned no local feature contributions" in text


def test_bundled_malware_demo_uses_real_pipeline_on_balanced_small_sample():
    frame = load_bundled_malware_demo(per_class=2)
    assert len(frame) == 4
    assert frame["Class"].str.casefold().value_counts().to_dict() == {"benign": 2, "malware": 2}
    predictions = predict_malware(frame, task="binary", model_name="LightGBM", source="pretrained")
    assert len(predictions) == len(frame)
    assert {"prediction", "prediction_label", "confidence"}.issubset(predictions.columns)


def test_latest_nids_shap_uses_saved_model_and_last_prediction_row(monkeypatch):
    import numpy as np
    from PySide6.QtWidgets import QApplication
    import app.window as desktop

    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance() or QApplication([])
    window = desktop.SentinelWindow()
    window.last_frame = __import__("pandas").DataFrame({"f": [10.0, 20.0]})
    window.last_results = __import__("pandas").DataFrame({"prediction": [0, 1], "prediction_label": ["BENIGN", "ATTACK"]})
    window.last_module = "NIDS"
    window.last_task = "binary"
    window.last_model = "RandomForestClassifier"
    monkeypatch.setattr(desktop, "nids_model_availability", lambda _task: (["RandomForestClassifier"], {}))
    monkeypatch.setattr(desktop, "Job", _QueuedJob)
    jobs = []
    monkeypatch.setattr(window, "_start_job", lambda job, attribute=None: jobs.append(job))
    monkeypatch.setattr("src.platform_inference.nids_features", lambda: ["f"])
    loaded = []

    class Scaler:
        def transform(self, frame):
            return frame.to_numpy()

    class Model:
        def predict(self, values):
            assert values.shape == (1, 1)
            return np.array([1])

    monkeypatch.setattr("joblib.load", lambda path: loaded.append(str(path)) or (Scaler() if "scaler" in str(path) else Model()))
    explained = {}

    def fake_explain(_model, frame, **kwargs):
        explained["frame"] = frame
        explained.update(kwargs)
        return {"feature_importance": [], "local_explanations": [], "explained_rows": 1}

    monkeypatch.setattr("src.explainability.explain_tree_model", fake_explain)
    window.start_shap_explanation("latest")
    result = jobs[0].fn()
    assert any(path.endswith("RandomForestClassifier_binary.joblib") for path in loaded)
    assert explained["frame"]["f"].tolist() == [20.0]
    assert explained["class_index"] == 1
    assert result["predicted_label"] == "ATTACK"
    window.close()
    app.processEvents()

