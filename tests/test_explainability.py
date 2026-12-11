from src.explainability import summarize_shap_explanation
from src.malware_pipeline import load_bundled_malware_demo, predict_malware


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

