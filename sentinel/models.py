"""Model loading and strict feature-to-model adaptation.

Only load trusted model artefacts: joblib/pickle files can execute code while loading.
"""
from __future__ import annotations

import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class ModelCompatibilityError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class ModelPrediction:
    label: str
    confidence: float
    is_alert: bool
    severity: str = "medium"


@dataclass(slots=True)
class ModelManifest:
    module_id: str
    input_type: str
    artifact: str
    loader: str
    feature_columns: list[str]
    feature_map: dict[str, str]
    feature_multipliers: dict[str, float]
    defaults: dict[str, float]
    benign_labels: list[str]
    threshold: float
    label_map: dict[str, str]
    severity_map: dict[str, str]
    class_labels: list[str]

    @classmethod
    def from_file(cls, path: Path) -> "ModelManifest":
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ModelCompatibilityError(f"Cannot read model manifest {path}: {exc}") from exc
        required = ("module_id", "input_type", "artifact", "loader", "feature_columns")
        missing = [key for key in required if key not in raw]
        if missing:
            raise ModelCompatibilityError(f"Manifest is missing required fields: {', '.join(missing)}")
        features = raw["feature_columns"]
        if not isinstance(features, list) or not features or not all(isinstance(item, str) and item for item in features):
            raise ModelCompatibilityError("feature_columns must be a non-empty array of feature names")
        threshold = float(raw.get("threshold", 0.70))
        if not 0.0 <= threshold <= 1.0:
            raise ModelCompatibilityError("threshold must be between 0 and 1")
        multipliers = {str(k): float(v) for k, v in raw.get("feature_multipliers", {}).items()}
        defaults = {str(k): float(v) for k, v in raw.get("defaults", {}).items()}
        if any(not math.isfinite(value) for value in multipliers.values()):
            raise ModelCompatibilityError("feature_multipliers must contain finite numbers")
        if any(not math.isfinite(value) for value in defaults.values()):
            raise ModelCompatibilityError("defaults must contain finite numbers")
        return cls(
            module_id=str(raw["module_id"]),
            input_type=str(raw["input_type"]),
            artifact=str(raw["artifact"]),
            loader=str(raw["loader"]).lower(),
            feature_columns=features,
            feature_map={str(k): str(v) for k, v in raw.get("feature_map", {}).items()},
            feature_multipliers=multipliers,
            defaults=defaults,
            benign_labels=[str(value).lower() for value in raw.get("benign_labels", ["benign", "normal", "0"])],
            threshold=threshold,
            label_map={str(k): str(v) for k, v in raw.get("label_map", {}).items()},
            severity_map={str(k).lower(): str(v).lower() for k, v in raw.get("severity_map", {}).items()},
            class_labels=[str(value) for value in raw.get("class_labels", [])],
        )


class ModelAdapter:
    def __init__(self, model_dir: Path) -> None:
        self.model_dir = model_dir.resolve()
        manifest_path = self.model_dir / "manifest.json"
        self.manifest = ModelManifest.from_file(manifest_path)
        artifact_path = (self.model_dir / self.manifest.artifact).resolve()
        if self.model_dir not in artifact_path.parents:
            raise ModelCompatibilityError("Model artifact must be inside its model directory")
        if not artifact_path.is_file():
            raise ModelCompatibilityError(f"Model artifact not found: {artifact_path}")
        self.model = self._load_artifact(artifact_path, self.manifest.loader)
        self.model_name = artifact_path.name

    @staticmethod
    def _load_artifact(path: Path, loader: str) -> Any:
        if loader in {"joblib", "pickle"}:
            if loader == "pickle":
                import pickle
                with path.open("rb") as handle:
                    return pickle.load(handle)
            try:
                import joblib
            except ImportError as exc:
                raise ModelCompatibilityError("joblib is required: pip install joblib") from exc
            return joblib.load(path)
        if loader == "xgboost_json":
            try:
                import xgboost as xgb
            except ImportError as exc:
                raise ModelCompatibilityError("Install xgboost to load this model") from exc
            model = xgb.XGBClassifier()
            model.load_model(str(path))
            return model
        if loader == "lightgbm_text":
            try:
                import lightgbm as lgb
            except ImportError as exc:
                raise ModelCompatibilityError("Install lightgbm to load this model") from exc
            return lgb.Booster(model_file=str(path))
        raise ModelCompatibilityError(f"Unsupported model loader: {loader}")

    def _make_input(self, row: dict[str, Any]) -> Any:
        values: dict[str, float] = {}
        missing: list[str] = []
        for feature in self.manifest.feature_columns:
            source = self.manifest.feature_map.get(feature, feature)
            if source in row:
                try:
                    value = float(row[source])
                    if not math.isfinite(value):
                        raise ValueError("non-finite feature")
                    value *= self.manifest.feature_multipliers.get(feature, 1.0)
                    values[feature] = value
                except (TypeError, ValueError):
                    missing.append(f"{feature} (invalid value from {source})")
            elif feature in self.manifest.defaults:
                values[feature] = self.manifest.defaults[feature]
            else:
                missing.append(f"{feature} (mapped from {source})")
        if missing:
            raise ModelCompatibilityError(
                "Live feature row does not satisfy model schema. Missing: " + ", ".join(missing)
            )
        # DataFrame preserves training column names for sklearn pipelines when pandas is present.
        try:
            import pandas as pd
            return pd.DataFrame([[values[name] for name in self.manifest.feature_columns]], columns=self.manifest.feature_columns)
        except ImportError:
            return [[values[name] for name in self.manifest.feature_columns]]

    def predict(self, row: dict[str, Any]) -> ModelPrediction:
        model_input = self._make_input(row)
        raw_label: Any
        confidence = 1.0
        if hasattr(self.model, "predict_proba"):
            probabilities = self.model.predict_proba(model_input)
            probability_row = probabilities[0]
            classes = getattr(self.model, "classes_", None)
            best_index = max(range(len(probability_row)), key=lambda index: float(probability_row[index]))
            raw_label = classes[best_index] if classes is not None else best_index
            confidence = float(probability_row[best_index])
        else:
            prediction = self.model.predict(model_input)
            # A LightGBM Booster classifier commonly returns class probabilities
            # directly rather than exposing predict_proba().
            try:
                first = prediction[0]
                if hasattr(first, "__len__") and not isinstance(first, (str, bytes)):
                    best_index = max(range(len(first)), key=lambda index: float(first[index]))
                    confidence = float(first[best_index])
                    raw_label = (self.manifest.class_labels[best_index]
                                 if best_index < len(self.manifest.class_labels) else best_index)
                elif self.manifest.loader == "lightgbm_text":
                    probability = float(first)
                    class_index = 1 if probability >= 0.5 else 0
                    confidence = max(probability, 1.0 - probability)
                    raw_label = (self.manifest.class_labels[class_index]
                                 if class_index < len(self.manifest.class_labels)
                                 else class_index)
                else:
                    raw_label = first
            except (IndexError, TypeError):
                raw_label = prediction
        label_key = str(raw_label)
        label = self.manifest.label_map.get(label_key, label_key)
        is_alert = label.lower() not in self.manifest.benign_labels and confidence >= self.manifest.threshold
        severity = self.manifest.severity_map.get(label.lower(), "high" if is_alert else "info")
        return ModelPrediction(label=label, confidence=confidence, is_alert=is_alert, severity=severity)


def load_model_for(module_id: str, model_dir: str | Path) -> ModelAdapter:
    adapter = ModelAdapter(Path(model_dir))
    if adapter.manifest.module_id != module_id:
        raise ModelCompatibilityError(
            f"Model manifest module_id is '{adapter.manifest.module_id}', expected '{module_id}'"
        )
    return adapter
