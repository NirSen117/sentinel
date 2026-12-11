#!/usr/bin/env python3
"""
Model Training and Experimentation Pipeline for CICIDS2017.
Trains 6 baseline machine learning algorithms for Binary (BENIGN vs ATTACK)
and Multiclass (15 cyberattack classes) intrusion detection:
1. Logistic Regression
2. Decision Tree
3. Random Forest
4. Extra Trees
5. XGBoost
6. LightGBM

Handles class imbalance with balanced weighting, evaluates on test partitions,
serializes trained models, and produces comparative performance tables and charts.
"""

import os
import sys
import time
import json
import logging
import yaml
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedShuffleSplit
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier
from xgboost import XGBClassifier
from lightgbm import LGBMClassifier

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

try:
    from src.evaluation import (
        calculate_metrics,
        plot_binary_roc_curves,
        plot_confusion_matrices,
        plot_metrics_comparison,
        plot_fpr_fnr_tradeoff
    )
except ImportError:
    from evaluation import (
        calculate_metrics,
        plot_binary_roc_curves,
        plot_confusion_matrices,
        plot_metrics_comparison,
        plot_fpr_fnr_tradeoff
    )

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("ModelTraining")


def load_config(config_path="config.yaml"):
    with open(config_path, "r") as f:
        return yaml.safe_load(f)


def get_model(name, task="binary", seed=42):
    """Instantiate model with appropriate hyperparameters and class weights."""
    if name == "LogisticRegression":
        return LogisticRegression(
            max_iter=300,
            class_weight="balanced",
            random_state=seed
        )
    elif name == "DecisionTreeClassifier":
        return DecisionTreeClassifier(
            max_depth=20,
            class_weight="balanced",
            random_state=seed
        )
    elif name == "RandomForestClassifier":
        return RandomForestClassifier(
            n_estimators=100,
            max_depth=20,
            class_weight="balanced",
            n_jobs=-1,
            random_state=seed
        )
    elif name == "ExtraTreesClassifier":
        return ExtraTreesClassifier(
            n_estimators=100,
            max_depth=20,
            class_weight="balanced",
            n_jobs=-1,
            random_state=seed
        )
    elif name == "XGBClassifier":
        # XGBoost handles binary/multiclass objective automatically
        return XGBClassifier(
            n_estimators=100,
            max_depth=6,
            learning_rate=0.1,
            subsample=0.8,
            colsample_bytree=0.8,
            random_state=seed,
            n_jobs=-1,
            eval_metric="logloss" if task == "binary" else "mlogloss"
        )
    elif name == "LGBMClassifier":
        return LGBMClassifier(
            n_estimators=100,
            max_depth=8,
            learning_rate=0.1,
            class_weight="balanced",
            random_state=seed,
            n_jobs=-1,
            verbose=-1
        )
    else:
        raise ValueError(f"Unknown model name: {name}")


def train_and_evaluate_suite(task="binary", config_path="config.yaml"):
    """Train all 6 baseline models for either binary or multiclass task."""
    config = load_config(config_path)
    processed_dir = Path(config["paths"]["processed_dir"])
    reports_dir = Path(config["paths"]["reports_dir"])
    models_dir = Path(config["paths"]["models_dir"])
    metrics_dir = Path(config["paths"]["metrics_dir"])
    graphs_dir = Path(config["paths"]["graphs_dir"])

    models_dir.mkdir(parents=True, exist_ok=True)
    metrics_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)
    graphs_dir.mkdir(parents=True, exist_ok=True)

    logger.info(f"--- Launching Model Training Suite: {task.upper()} Task ---")

    # Load scaled data
    X_train = np.load(processed_dir / "X_train_scaled.npy")
    X_test = np.load(processed_dir / "X_test_scaled.npy")
    
    if task == "binary":
        y_train = np.load(processed_dir / "y_train_binary.npy")
        y_test = np.load(processed_dir / "y_test_binary.npy")
        class_names = ["BENIGN", "ATTACK"]
    else:
        y_train = np.load(processed_dir / "y_train_multi.npy")
        y_test = np.load(processed_dir / "y_test_multi.npy")
        with open(reports_dir / "label_mapping.json") as f:
            mapping = json.load(f)
        class_names = [mapping[str(i)] for i in range(len(mapping))]

    # Stratified subsampling of training set for execution efficiency
    max_train_samples = config["training"].get("max_samples_train", 150000)
    seed = config["project"]["random_seed"]

    if max_train_samples and len(X_train) > max_train_samples:
        logger.info(f"Subsampling training set to {max_train_samples:,} records with stratification...")
        # Use StratifiedShuffleSplit to preserve all classes
        sss = StratifiedShuffleSplit(n_splits=1, train_size=max_train_samples, random_state=seed)
        train_sub_idx, _ = next(sss.split(X_train, y_train))
        X_train_fit = X_train[train_sub_idx]
        y_train_fit = y_train[train_sub_idx]
    else:
        X_train_fit = X_train
        y_train_fit = y_train

    # Subsample test set for faster evaluation if huge
    max_test_samples = 100000
    if len(X_test) > max_test_samples:
        logger.info(f"Subsampling test evaluation set to {max_test_samples:,} records with stratification...")
        sss_test = StratifiedShuffleSplit(n_splits=1, train_size=max_test_samples, random_state=seed)
        test_sub_idx, _ = next(sss_test.split(X_test, y_test))
        X_test_eval = X_test[test_sub_idx]
        y_test_eval = y_test[test_sub_idx]
    else:
        X_test_eval = X_test
        y_test_eval = y_test

    logger.info(f"Training shape: {X_train_fit.shape}, Test evaluation shape: {X_test_eval.shape}")

    model_names = config["training"]["models"]
    results = []
    cms = {}
    roc_data = {}

    for name in model_names:
        logger.info(f"Training [{name}] ({task})...")
        model = get_model(name, task=task, seed=seed)
        start_time = time.time()
        model.fit(X_train_fit, y_train_fit)
        train_time = round(time.time() - start_time, 2)
        logger.info(f"Completed training {name} in {train_time}s")

        # Save model artifact
        model_save_path = models_dir / f"{name}_{task}.joblib"
        joblib.dump(model, model_save_path)

        # Predict
        start_pred = time.time()
        y_pred = model.predict(X_test_eval)
        pred_time = round(time.time() - start_pred, 2)

        # Probabilities for ROC-AUC
        y_prob = None
        if hasattr(model, "predict_proba"):
            try:
                y_prob = model.predict_proba(X_test_eval)
            except Exception as e:
                logger.warning(f"Failed to compute predict_proba for {name}: {e}")

        # Compute all metrics
        metrics = calculate_metrics(y_test_eval, y_pred, y_prob, task_type=task, class_names=class_names)
        metrics["model"] = name
        metrics["task"] = task
        metrics["train_time_sec"] = train_time
        metrics["inference_time_sec"] = pred_time
        
        logger.info(f"[{name}] Acc: {metrics['accuracy']:.4f} | F1-Weighted: {metrics['f1_weighted']:.4f} | "
                    f"FPR: {metrics['false_positive_rate']*100:.2f}% | FNR: {metrics['false_negative_rate']*100:.2f}%")

        results.append(metrics)
        cms[name] = metrics["confusion_matrix"]

        # If binary, record ROC curve points
        if task == "binary" and y_prob is not None:
            prob_pos = y_prob[:, 1] if y_prob.ndim == 2 else y_prob
            from sklearn.metrics import roc_curve
            fpr_curve, tpr_curve, _ = roc_curve(y_test_eval, prob_pos)
            roc_data[name] = {
                "fpr": fpr_curve,
                "tpr": tpr_curve,
                "auc": metrics["roc_auc"] or 0.0
            }

    # Summary DataFrame
    df_metrics = pd.DataFrame([{
        "model": r["model"],
        "accuracy": r["accuracy"],
        "precision": r["precision"],
        "precision_macro": r["precision_macro"],
        "precision_weighted": r["precision_weighted"],
        "recall": r["recall"],
        "recall_macro": r["recall_macro"],
        "recall_weighted": r["recall_weighted"],
        "f1_score": r["f1_score"],
        "f1_macro": r["f1_macro"],
        "f1_weighted": r["f1_weighted"],
        "roc_auc": r["roc_auc"],
        "false_positive_rate": r["false_positive_rate"],
        "false_negative_rate": r["false_negative_rate"],
        "train_time_sec": r["train_time_sec"],
        "inference_time_sec": r["inference_time_sec"]
    } for r in results])

    csv_path = metrics_dir / f"model_comparison_{task}.csv"
    df_metrics.to_csv(csv_path, index=False)
    logger.info(f"Saved {task} performance metrics table to {csv_path}")

    # Save detailed JSON report
    with open(reports_dir / f"model_evaluation_{task}.json", "w") as f:
        json.dump(results, f, indent=2)

    # Generate task-specific plots
    if task == "binary":
        if roc_data:
            plot_binary_roc_curves(roc_data, graphs_dir / "14_binary_roc_curves.png")
        plot_confusion_matrices(cms, class_names, graphs_dir / "15_binary_confusion_matrices.png",
                                title="Binary Classification Confusion Matrices (Actual Counts)")
        plot_metrics_comparison(df_metrics, graphs_dir / "17_binary_models_f1_comparison.png", task="Binary")
        plot_fpr_fnr_tradeoff(df_metrics, graphs_dir / "19_fpr_fnr_tradeoff_comparison.png")
    else:
        plot_confusion_matrices(cms, class_names, graphs_dir / "16_multiclass_confusion_matrices.png",
                                title="Multiclass Normalized Confusion Matrices Across 15 Attack Classes")
        plot_metrics_comparison(df_metrics, graphs_dir / "18_multiclass_models_f1_comparison.png", task="Multiclass")

    return df_metrics


def run_all_training(config_path="config.yaml"):
    """Execute both binary and multiclass training experiments."""
    config = load_config(config_path)
    reports_dir = Path(config["paths"]["reports_dir"])
    metrics_dir = Path(config["paths"]["metrics_dir"])
    
    logger.info("Starting Full Machine Learning Baseline Experiments...")
    
    # 1. Binary Task
    df_binary = train_and_evaluate_suite(task="binary", config_path=config_path)
    
    # 2. Multiclass Task
    df_multi = train_and_evaluate_suite(task="multiclass", config_path=config_path)

    # Master Combined Benchmark Table
    df_binary["Task"] = "Binary"
    df_multi["Task"] = "Multiclass"
    master_df = pd.concat([df_binary, df_multi], ignore_index=True)
    master_df.to_csv(metrics_dir / "master_model_benchmark.csv", index=False)
    
    logger.info("All training and evaluation pipelines executed successfully.")
    return master_df


if __name__ == "__main__":
    run_all_training()
