"""Inference adapters for the pre-existing CICIDS2017 models and MalMem pipeline."""
from pathlib import Path
from functools import lru_cache
import logging
import json
import joblib
import numpy as np
import pandas as pd
from src.app_paths import get_bundle_dir

ROOT = get_bundle_dir()
MODEL_DIR = ROOT / "outputs/models"
REPORT_DIR = ROOT / "outputs/reports"
NIDS_MODEL_NAMES = (
    "LGBMClassifier", "XGBClassifier", "RandomForestClassifier",
    "ExtraTreesClassifier", "DecisionTreeClassifier", "LogisticRegression",
)
LOG = logging.getLogger(__name__)


@lru_cache(maxsize=2)
def nids_model_status(task: str) -> tuple[tuple[str, str], ...]:
    """Validate trusted bundled estimators once and retain load failures for UI filtering."""
    if task not in ("binary", "multiclass"):
        return ()
    status = []
    for model_name in NIDS_MODEL_NAMES:
        path = MODEL_DIR / f"{model_name}_{task}.joblib"
        if not path.is_file():
            status.append((model_name, "model artifact is missing"))
            continue
        try:
            model = joblib.load(path)
            if not callable(getattr(model, "predict", None)):
                raise TypeError("loaded artifact does not provide predict()")
        except Exception as exc:
            reason = f"{type(exc).__name__}: {exc}"
            LOG.warning("Excluding unavailable NIDS model %s: %s", path.name, reason)
            status.append((model_name, reason))
        else:
            status.append((model_name, ""))
            del model
    return tuple(status)


def available_nids_models(task: str) -> list[str]:
    return [name for name, error in nids_model_status(task) if not error]


def unavailable_nids_models(task: str) -> dict[str, str]:
    return {name: error for name, error in nids_model_status(task) if error}

def nids_features():
    return json.loads((REPORT_DIR / "retained_features.json").read_text(encoding="utf-8"))

def predict_nids(frame: pd.DataFrame, task="binary", model_name="LGBMClassifier"):
    if task not in ("binary", "multiclass"): raise ValueError("task must be binary or multiclass")
    model_path = MODEL_DIR / f"{model_name}_{task}.joblib"
    scaler_path = MODEL_DIR / "fitted_standard_scaler.joblib"
    if not model_path.exists(): raise FileNotFoundError(f"Model artifact missing: {model_path.name}")
    if not scaler_path.exists(): raise FileNotFoundError("Standard scaler artifact is missing.")
    features = nids_features()
    missing = [c for c in features if c not in frame.columns]
    if missing: raise ValueError(f"Input CSV is missing {len(features)} required CICIDS2017 feature columns. Missing examples: {missing[:8]}")
    X = frame[features].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan)
    X = X.fillna(0)
    scaler = joblib.load(scaler_path)
    model = joblib.load(model_path)  # Load only project-generated, trusted model files.
    X_scaled = scaler.transform(X)
    pred = model.predict(X_scaled)
    out = pd.DataFrame({"prediction": pred})
    if task == "binary":
        out["prediction_label"] = out["prediction"].map({0: "BENIGN", 1: "ATTACK"}).fillna("UNKNOWN")
    else:
        mapping = json.loads((REPORT_DIR / "label_mapping.json").read_text(encoding="utf-8"))
        out["prediction_label"] = out["prediction"].astype(str).map(mapping).fillna("UNKNOWN")
    if hasattr(model, "predict_proba"):
        out["confidence"] = model.predict_proba(X_scaled).max(axis=1)
    return out
