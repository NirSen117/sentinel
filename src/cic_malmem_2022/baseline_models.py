"""
Baseline Modeling and Evaluation Module for CIC-MalMem-2022.
Trains Logistic Regression, Random Forest, and LightGBM baselines on binary and multiclass tasks.
Evaluates accuracy, macro/weighted precision/recall/F1, per-class metrics, confusion matrices,
FPR/FNR, and generates comparative benchmark graphs and reports.
"""

import os
import sys
import time
import json
import logging
from pathlib import Path
import numpy as np
import pandas as pd
import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns

from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from lightgbm import LGBMClassifier
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, confusion_matrix, classification_report
)

from .config import load_malmem_config

logger = logging.getLogger("CICMalMem2022.Baseline")
if not logger.handlers:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


def evaluate_predictions(y_true, y_pred, y_prob=None, task="binary", class_names=None):
    """Compute comprehensive evaluation metrics for binary or multiclass classification."""
    acc = float(accuracy_score(y_true, y_pred))
    prec_macro = float(precision_score(y_true, y_pred, average="macro", zero_division=0))
    prec_weighted = float(precision_score(y_true, y_pred, average="weighted", zero_division=0))
    rec_macro = float(recall_score(y_true, y_pred, average="macro", zero_division=0))
    rec_weighted = float(recall_score(y_true, y_pred, average="weighted", zero_division=0))
    f1_macro = float(f1_score(y_true, y_pred, average="macro", zero_division=0))
    f1_weighted = float(f1_score(y_true, y_pred, average="weighted", zero_division=0))
    
    cm = confusion_matrix(y_true, y_pred)
    
    # Calculate FPR and FNR
    if task == "binary":
        if cm.shape == (2, 2):
            tn, fp, fn, tp = cm.ravel()
            fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
            fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0
        else:
            fpr, fnr = 0.0, 0.0
            
        roc_auc = None
        if y_prob is not None:
            try:
                # If binary, use probabilities for class 1
                prob_pos = y_prob[:, 1] if y_prob.ndim == 2 else y_prob
                roc_auc = float(roc_auc_score(y_true, prob_pos))
            except Exception:
                roc_auc = None
    else:
        # Multiclass macro FPR / FNR
        fp = cm.sum(axis=0) - np.diag(cm)
        fn = cm.sum(axis=1) - np.diag(cm)
        tp = np.diag(cm)
        tn = cm.sum() - (fp + fn + tp)
        
        with np.errstate(divide="ignore", invalid="ignore"):
            fpr_per_cls = np.where((fp + tn) > 0, fp / (fp + tn), 0.0)
            fnr_per_cls = np.where((fn + tp) > 0, fn / (fn + tp), 0.0)
        fpr = float(np.mean(fpr_per_cls))
        fnr = float(np.mean(fnr_per_cls))
        
        roc_auc = None
        if y_prob is not None:
            try:
                roc_auc = float(roc_auc_score(y_true, y_prob, multi_class="ovr", average="macro"))
            except Exception:
                roc_auc = None

    # Per-class metrics
    clf_rep = classification_report(y_true, y_pred, target_names=class_names, output_dict=True, zero_division=0)
    per_class = {}
    if class_names:
        for name in class_names:
            if name in clf_rep:
                per_class[name] = {
                    "precision": float(clf_rep[name]["precision"]),
                    "recall": float(clf_rep[name]["recall"]),
                    "f1_score": float(clf_rep[name]["f1-score"]),
                    "support": int(clf_rep[name]["support"])
                }
                
    return {
        "accuracy": acc,
        "precision_macro": prec_macro,
        "precision_weighted": prec_weighted,
        "recall_macro": rec_macro,
        "recall_weighted": rec_weighted,
        "f1_macro": f1_macro,
        "f1_weighted": f1_weighted,
        "fpr": fpr,
        "fnr": fnr,
        "roc_auc": roc_auc,
        "confusion_matrix": cm.tolist(),
        "per_class_metrics": per_class
    }


def plot_confusion_matrix(cm, class_names, title, out_path):
    """Plot and save confusion matrix heatmap."""
    fig, ax = plt.subplots(figsize=(7, 6))
    sns.heatmap(
        cm, annot=True, fmt="d", cmap="Blues",
        xticklabels=class_names, yticklabels=class_names,
        cbar=True, ax=ax, linewidths=0.5
    )
    ax.set_title(title, fontsize=12, fontweight="bold", pad=12)
    ax.set_ylabel("True Class", fontsize=11)
    ax.set_xlabel("Predicted Class", fontsize=11)
    plt.tight_layout()
    fig.savefig(out_path, dpi=300)
    plt.close(fig)


def plot_model_comparison(results_df, task_name, out_path):
    """Plot comparison bar chart of baseline models across key metrics."""
    metrics_to_plot = ["accuracy", "f1_macro", "precision_macro", "recall_macro"]
    fig, ax = plt.subplots(figsize=(10, 5))
    
    df_melt = results_df.melt(id_vars="model", value_vars=metrics_to_plot, var_name="metric", value_name="score")
    df_melt["metric"] = df_melt["metric"].map({
        "accuracy": "Accuracy",
        "f1_macro": "Macro F1",
        "precision_macro": "Macro Precision",
        "recall_macro": "Macro Recall"
    })
    
    sns.barplot(data=df_melt, x="metric", y="score", hue="model", palette="Set2", ax=ax, edgecolor="black")
    ax.set_title(f"Baseline Models Comparison ({task_name})", fontsize=13, fontweight="bold")
    ax.set_ylim(0.85, 1.02)
    ax.set_ylabel("Score", fontsize=11)
    ax.set_xlabel("")
    ax.legend(title="Model", frameon=True)
    plt.tight_layout()
    fig.savefig(out_path, dpi=300)
    plt.close(fig)


def plot_feature_importance(model, feature_names, title, out_path, top_n=20):
    """Plot feature importances for tree-based models."""
    if hasattr(model, "feature_importances_"):
        importances = model.feature_importances_
    elif hasattr(model, "coef_"):
        importances = np.abs(model.coef_[0])
    else:
        return
        
    indices = np.argsort(importances)[::-1][:top_n]
    top_features = [feature_names[i] for i in indices]
    top_scores = importances[indices]
    
    fig, ax = plt.subplots(figsize=(10, 6))
    sns.barplot(y=top_features, x=top_scores, palette="viridis", hue=top_features, legend=False, ax=ax, edgecolor="black")
    ax.set_title(f"{title} (Top {top_n} Features)", fontsize=13, fontweight="bold")
    ax.set_xlabel("Importance Score", fontsize=11)
    ax.set_ylabel("Feature", fontsize=11)
    plt.tight_layout()
    fig.savefig(out_path, dpi=300)
    plt.close(fig)


def train_and_evaluate_baselines(config_path=None):
    """
    Train and evaluate baseline tabular models:
    - Logistic Regression
    - Random Forest
    - LightGBM
    On both Binary and Multiclass tasks using validation and test sets.
    """
    cfg = load_malmem_config(config_path) if config_path else load_malmem_config()
    processed_dir = Path(cfg["paths"]["processed_dir"])
    models_dir = Path(cfg["paths"]["models_dir"])
    metrics_dir = Path(cfg["paths"]["metrics_dir"])
    graphs_dir = Path(cfg["paths"]["graphs_dir"])
    
    train_p = processed_dir / "train.parquet"
    val_p = processed_dir / "val.parquet"
    test_p = processed_dir / "test.parquet"
    
    if not (train_p.exists() and test_p.exists()):
        raise FileNotFoundError(f"Processed partitions not found in {processed_dir}. Run pipeline first.")
        
    logger.info("Loading preprocessed partitions...")
    train_df = pd.read_parquet(train_p)
    val_df = pd.read_parquet(val_p)
    test_df = pd.read_parquet(test_p)
    
    with open(processed_dir / "feature_schema.json", "r") as f:
        schema = json.load(f)
    with open(processed_dir / "label_mapping.json", "r") as f:
        label_maps = json.load(f)
        
    feature_names = schema["active_features_list"]
    
    X_train = train_df[feature_names].values
    X_val = val_df[feature_names].values
    X_test = test_df[feature_names].values
    
    random_seed = cfg["project"].get("random_seed", 42)
    n_jobs = cfg["training"].get("n_jobs", -1)
    
    tasks = [
        {
            "name": "Binary Classification (Benign vs Malware)",
            "key": "binary",
            "y_col": "target_binary_int",
            "class_names": ["Benign", "Malware"]
        },
        {
            "name": "Coarse Multiclass Classification (Benign, Spyware, Ransomware, Trojan)",
            "key": "multiclass",
            "y_col": "target_coarse_int",
            "class_names": [k for k, v in sorted(label_maps["coarse_label_map"].items(), key=lambda x: x[1])]
        }
    ]
    
    all_metrics = {}
    comparison_rows = []
    per_class_rows = []
    
    for task_info in tasks:
        task_name = task_info["name"]
        task_key = task_info["key"]
        y_col = task_info["y_col"]
        class_names = task_info["class_names"]
        
        y_train = train_df[y_col].values
        y_val = val_df[y_col].values
        y_test = test_df[y_col].values
        
        logger.info(f"\n{'='*70}\nStarting Task: {task_name}\nClasses: {class_names}\n{'='*70}")
        
        task_metrics = {}
        
        # Define baseline model instances
        model_factories = {
            "LogisticRegression": lambda: LogisticRegression(
                max_iter=1000, class_weight="balanced", random_state=random_seed, solver="lbfgs"
            ),
            "RandomForest": lambda: RandomForestClassifier(
                n_estimators=100, max_depth=15, class_weight="balanced", random_state=random_seed, n_jobs=n_jobs
            ),
            "LightGBM": lambda: LGBMClassifier(
                n_estimators=100, learning_rate=0.1, class_weight="balanced", random_state=random_seed, n_jobs=n_jobs, verbose=-1
            )
        }
        
        for model_name, factory in model_factories.items():
            logger.info(f"Training {model_name} on {task_name}...")
            clf = factory()
            
            start_t = time.time()
            clf.fit(X_train, y_train)
            train_duration = time.time() - start_t
            
            # Predict on Val and Test
            y_pred_val = clf.predict(X_val)
            y_prob_val = clf.predict_proba(X_val) if hasattr(clf, "predict_proba") else None
            
            y_pred_test = clf.predict(X_test)
            y_prob_test = clf.predict_proba(X_test) if hasattr(clf, "predict_proba") else None
            
            val_eval = evaluate_predictions(y_val, y_pred_val, y_prob_val, task=task_key, class_names=class_names)
            test_eval = evaluate_predictions(y_test, y_pred_test, y_prob_test, task=task_key, class_names=class_names)
            
            logger.info(
                f"[{model_name} Test] Acc: {test_eval['accuracy']:.4f} | "
                f"Macro F1: {test_eval['f1_macro']:.4f} | "
                f"FPR: {test_eval['fpr']:.4f} | FNR: {test_eval['fnr']:.4f} | "
                f"Train Time: {train_duration:.2f}s"
            )
            
            # Save Model Checkpoint
            model_save_path = models_dir / f"{model_name.lower()}_{task_key}.joblib"
            joblib.dump(clf, model_save_path)
            
            # Save Confusion Matrix Plot
            cm_plot_path = graphs_dir / f"confusion_matrix_{model_name.lower()}_{task_key}.png"
            plot_confusion_matrix(
                np.array(test_eval["confusion_matrix"]),
                class_names,
                f"Confusion Matrix: {model_name} ({task_name})",
                cm_plot_path
            )
            
            # Feature Importances Plot for tree models
            if model_name in ["RandomForest", "LightGBM"]:
                fi_plot_path = graphs_dir / f"feature_importance_{model_name.lower()}_{task_key}.png"
                plot_feature_importance(clf, feature_names, f"{model_name} Feature Importance ({task_key})", fi_plot_path)
                
            model_result = {
                "model": model_name,
                "task": task_name,
                "train_duration_sec": train_duration,
                "validation": val_eval,
                "test": test_eval
            }
            task_metrics[model_name] = model_result
            
            comparison_rows.append({
                "task": task_key,
                "model": model_name,
                "test_accuracy": test_eval["accuracy"],
                "test_macro_f1": test_eval["f1_macro"],
                "test_weighted_f1": test_eval["f1_weighted"],
                "test_macro_precision": test_eval["precision_macro"],
                "test_macro_recall": test_eval["recall_macro"],
                "test_fpr": test_eval["fpr"],
                "test_fnr": test_eval["fnr"],
                "test_roc_auc": test_eval["roc_auc"],
                "train_time_sec": train_duration
            })
            
            for cls_name, cls_m in test_eval["per_class_metrics"].items():
                per_class_rows.append({
                    "task": task_key,
                    "model": model_name,
                    "class": cls_name,
                    "precision": cls_m["precision"],
                    "recall": cls_m["recall"],
                    "f1_score": cls_m["f1_score"],
                    "support": cls_m["support"]
                })
                
        all_metrics[task_key] = task_metrics
        
        # Save Task Comparison Graph
        task_comp_df = pd.DataFrame([r for r in comparison_rows if r["task"] == task_key])
        task_comp_df["accuracy"] = task_comp_df["test_accuracy"]
        task_comp_df["f1_macro"] = task_comp_df["test_macro_f1"]
        task_comp_df["precision_macro"] = task_comp_df["test_macro_precision"]
        task_comp_df["recall_macro"] = task_comp_df["test_macro_recall"]
        plot_model_comparison(task_comp_df, task_name, graphs_dir / f"model_comparison_{task_key}.png")
        
        # Save Task Specific Metrics JSON
        with open(metrics_dir / f"{task_key}_classification_metrics.json", "w") as f:
            json.dump(task_metrics, f, indent=2)

    # Save Comparison Tables (CSV and Markdown)
    comp_df = pd.DataFrame(comparison_rows)
    comp_df.to_csv(metrics_dir / "baseline_comparison_table.csv", index=False)
    
    per_class_df = pd.DataFrame(per_class_rows)
    per_class_df.to_csv(metrics_dir / "per_class_metrics.csv", index=False)
    
    md_table_path = metrics_dir / "baseline_comparison_table.md"
    _generate_comparison_markdown(comp_df, per_class_df, md_table_path)
    
    logger.info(f"Baseline evaluation completed. Metrics saved to {metrics_dir}")
    return all_metrics, comp_df


def _generate_comparison_markdown(comp_df, per_class_df, out_path):
    """Generate Markdown benchmark report."""
    lines = [
        "# CIC-MalMem-2022 Baseline Model Benchmark Results",
        "",
        "## 1. Summary Performance Metrics (Test Partition)",
        "",
        "| Task | Model | Accuracy | Macro F1 | Weighted F1 | Macro Prec | Macro Rec | FPR | FNR | Train Time (s) |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |"
    ]
    for _, r in comp_df.iterrows():
        lines.append(
            f"| {r['task'].capitalize()} | {r['model']} | {r['test_accuracy']:.4f} | {r['test_macro_f1']:.4f} | "
            f"{r['test_weighted_f1']:.4f} | {r['test_macro_precision']:.4f} | {r['test_macro_recall']:.4f} | "
            f"{r['test_fpr']:.4f} | {r['test_fnr']:.4f} | {r['train_time_sec']:.2f} |"
        )
        
    lines.extend([
        "",
        "## 2. Per-Class Precision, Recall, and F1",
        "",
        "| Task | Model | Class | Precision | Recall | F1-Score | Support |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |"
    ])
    for _, r in per_class_df.iterrows():
        lines.append(
            f"| {r['task'].capitalize()} | {r['model']} | {r['class']} | {r['precision']:.4f} | "
            f"{r['recall']:.4f} | {r['f1_score']:.4f} | {r['support']} |"
        )
        
    lines.extend([
        "",
        "## 3. Class Balance and Methodological Guardrails",
        "- **Binary Task Balance:** Perfectly balanced (50% Benign, 50% Malware in training and testing). "
        "Unlike network traffic datasets (e.g. CICIDS2017) where Benign traffic exceeds 80%, high accuracy here "
        "is not an artifact of majority-class guessing.",
        "- **Multiclass Task Balance:** Benign constitutes 50% of records, while Spyware, Ransomware, and Trojans "
        "each represent ~16.7%. Macro F1 weights all classes equally to ensure minority malware subtypes are assessed accurately.",
        "- **Generalization Guardrails:** Laboratory memory forensics dumps and high accuracy on known obfuscated variants "
        "do NOT imply production readiness, zero-day detection capability, or universal defense against novel unobserved packing "
        "or kernel rootkit techniques.",
        ""
    ])
    with open(out_path, "w") as f:
        f.write("\n".join(lines))


if __name__ == "__main__":
    train_and_evaluate_baselines()
