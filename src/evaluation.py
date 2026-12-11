#!/usr/bin/env python3
"""
Model Evaluation and Performance Reporting Module.
Computes and records Accuracy, Precision, Recall, Macro/Weighted F1, ROC-AUC, FPR, FNR,
Confusion Matrices, and generates comparative benchmark visualizations.
"""

import os
import sys
import json
import logging
import yaml
from pathlib import Path
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, roc_curve, confusion_matrix, classification_report
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("Evaluation")


def calculate_metrics(y_true, y_pred, y_prob=None, task_type="binary", class_names=None):
    """Compute comprehensive performance metrics for binary or multiclass classification."""
    acc = float(accuracy_score(y_true, y_pred))
    
    # Precision, Recall, F1
    prec_macro = float(precision_score(y_true, y_pred, average="macro", zero_division=0))
    prec_weighted = float(precision_score(y_true, y_pred, average="weighted", zero_division=0))
    rec_macro = float(recall_score(y_true, y_pred, average="macro", zero_division=0))
    rec_weighted = float(recall_score(y_true, y_pred, average="weighted", zero_division=0))
    f1_macro = float(f1_score(y_true, y_pred, average="macro", zero_division=0))
    f1_weighted = float(f1_score(y_true, y_pred, average="weighted", zero_division=0))
    
    labels_list = list(range(len(class_names))) if class_names else None
    cm = confusion_matrix(y_true, y_pred, labels=labels_list)
    
    # Calculate FPR and FNR
    if task_type == "binary":
        # cm is [[TN, FP], [FN, TP]]
        tn, fp, fn, tp = cm.ravel()
        fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
        fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0
        prec_binary = float(precision_score(y_true, y_pred, average="binary", zero_division=0))
        rec_binary = float(recall_score(y_true, y_pred, average="binary", zero_division=0))
        f1_binary = float(f1_score(y_true, y_pred, average="binary", zero_division=0))
    else:
        # Multiclass macro FPR / FNR
        fp = cm.sum(axis=0) - np.diag(cm)
        fn = cm.sum(axis=1) - np.diag(cm)
        tp = np.diag(cm)
        tn = cm.sum() - (fp + fn + tp)
        
        with np.errstate(divide="ignore", invalid="ignore"):
            fpr_per_class = np.where((fp + tn) > 0, fp / (fp + tn), 0.0)
            fnr_per_class = np.where((fn + tp) > 0, fn / (fn + tp), 0.0)
        fpr = float(np.mean(fpr_per_class))
        fnr = float(np.mean(fnr_per_class))
        prec_binary = prec_macro
        rec_binary = rec_macro
        f1_binary = f1_macro

    # ROC-AUC calculation
    roc_auc = None
    if y_prob is not None:
        try:
            if task_type == "binary":
                # Ensure y_prob has 1D positive class probability
                prob_pos = y_prob[:, 1] if y_prob.ndim == 2 else y_prob
                roc_auc = float(roc_auc_score(y_true, prob_pos))
            else:
                # Multiclass OvR ROC-AUC
                # Only if all classes are present in y_true
                unique_classes = np.unique(y_true)
                if len(unique_classes) == y_prob.shape[1]:
                    roc_auc = float(roc_auc_score(y_true, y_prob, multi_class="ovr", average="weighted"))
        except Exception as e:
            logger.warning(f"ROC-AUC calculation skipped: {e}")

    # Detailed classification report
    target_names = [class_names[i] for i in range(len(class_names))] if class_names else None
    report_dict = classification_report(
        y_true, y_pred, labels=labels_list, target_names=target_names, output_dict=True, zero_division=0
    )

    return {
        "accuracy": round(acc, 5),
        "precision": round(prec_binary, 5),
        "precision_macro": round(prec_macro, 5),
        "precision_weighted": round(prec_weighted, 5),
        "recall": round(rec_binary, 5),
        "recall_macro": round(rec_macro, 5),
        "recall_weighted": round(rec_weighted, 5),
        "f1_score": round(f1_binary, 5),
        "f1_macro": round(f1_macro, 5),
        "f1_weighted": round(f1_weighted, 5),
        "roc_auc": round(roc_auc, 5) if roc_auc is not None else None,
        "false_positive_rate": round(fpr, 5),
        "false_negative_rate": round(fnr, 5),
        "confusion_matrix": cm.tolist(),
        "classification_report": report_dict
    }


def plot_binary_roc_curves(roc_dict, output_path):
    """Plot overlaid ROC curves for binary classification models."""
    fig, ax = plt.subplots(figsize=(9, 7))
    ax.plot([0, 1], [0, 1], "k--", lw=1.5, label="Random Chance (AUC = 0.500)")
    
    colors = ["#1f77b4", "#ff7f0e", "#2ca02c", "#d62728", "#9467bd", "#8c564b"]
    for i, (name, data) in enumerate(roc_dict.items()):
        fpr = data["fpr"]
        tpr = data["tpr"]
        auc = data["auc"]
        c = colors[i % len(colors)]
        ax.plot(fpr, tpr, color=c, lw=2, label=f"{name} (AUC = {auc:.4f})")
        
    ax.set_xlim([0.0, 1.0])
    ax.set_ylim([0.0, 1.05])
    ax.set_xlabel("False Positive Rate (FPR)", fontweight="bold")
    ax.set_ylabel("True Positive Rate (TPR / Recall)", fontweight="bold")
    ax.set_title("ROC Curves Comparison: Binary Intrusion Detection (BENIGN vs ATTACK)", fontweight="bold", pad=15)
    ax.legend(loc="lower right", frameon=True)
    fig.tight_layout()
    plt.savefig(output_path, dpi=300)
    plt.close()


def plot_confusion_matrices(cms_dict, class_names, output_path, title="Confusion Matrix"):
    """Plot grid of confusion matrix heatmaps."""
    n_models = len(cms_dict)
    cols = min(3, n_models)
    rows = int(np.ceil(n_models / cols))
    
    fig, axes = plt.subplots(rows, cols, figsize=(cols * 5.5, rows * 4.5))
    if n_models == 1:
        axes = np.array([axes])
    axes = axes.flatten()

    for idx, (name, cm) in enumerate(cms_dict.items()):
        ax = axes[idx]
        cm_arr = np.array(cm)
        # Normalize for display
        cm_norm = cm_arr.astype("float") / cm_arr.sum(axis=1)[:, np.newaxis]
        cm_norm = np.nan_to_num(cm_norm)

        if len(class_names) <= 2:
            sns.heatmap(cm_arr, annot=True, fmt="d", cmap="Blues", ax=ax,
                        xticklabels=class_names, yticklabels=class_names, cbar=False)
        else:
            sns.heatmap(cm_norm, annot=False, cmap="viridis", ax=ax,
                        xticklabels=class_names, yticklabels=class_names, cbar=True)
            ax.set_xticklabels(ax.get_xticklabels(), rotation=90, fontsize=7)
            ax.set_yticklabels(ax.get_yticklabels(), rotation=0, fontsize=7)

        ax.set_title(name, fontweight="bold", fontsize=11)
        ax.set_xlabel("Predicted Label", fontweight="bold", fontsize=9)
        ax.set_ylabel("True Label", fontweight="bold", fontsize=9)

    # Hide extra subplots
    for j in range(idx + 1, len(axes)):
        axes[j].axis("off")

    fig.suptitle(title, fontweight="bold", fontsize=15)
    fig.tight_layout()
    plt.savefig(output_path, dpi=300)
    plt.close()


def plot_metrics_comparison(metrics_df, output_path, task="Binary"):
    """Plot grouped bar chart comparing Accuracy, Precision, Recall, and F1 across models."""
    fig, ax = plt.subplots(figsize=(11, 6))
    
    x = np.arange(len(metrics_df))
    width = 0.2
    
    ax.bar(x - 1.5*width, metrics_df["accuracy"], width, label="Accuracy", color="#1f77b4")
    ax.bar(x - 0.5*width, metrics_df["precision"], width, label="Precision (Weighted)", color="#2ca02c")
    ax.bar(x + 0.5*width, metrics_df["recall"], width, label="Recall (Weighted)", color="#ff7f0e")
    ax.bar(x + 1.5*width, metrics_df["f1_weighted"], width, label="F1-Score (Weighted)", color="#d62728")
    
    ax.set_xticks(x)
    ax.set_xticklabels(metrics_df["model"], fontweight="bold", rotation=20)
    ax.set_ylabel("Score", fontweight="bold")
    ax.set_ylim([0.80, 1.02])
    ax.set_title(f"Comparative Model Performance Benchmark ({task} Classification)", fontweight="bold", pad=15)
    ax.legend(loc="lower right", frameon=True)
    
    fig.tight_layout()
    plt.savefig(output_path, dpi=300)
    plt.close()


def plot_fpr_fnr_tradeoff(metrics_df, output_path):
    """Plot False Positive Rate vs False Negative Rate across models."""
    fig, ax = plt.subplots(figsize=(10, 6))
    
    x = np.arange(len(metrics_df))
    width = 0.35
    
    ax.bar(x - width/2, metrics_df["false_positive_rate"] * 100, width, label="False Positive Rate (%)", color="#d62728", alpha=0.9)
    ax.bar(x + width/2, metrics_df["false_negative_rate"] * 100, width, label="False Negative Rate (%)", color="#1f77b4", alpha=0.9)
    
    ax.set_xticks(x)
    ax.set_xticklabels(metrics_df["model"], fontweight="bold", rotation=20)
    ax.set_ylabel("Error Rate (%)", fontweight="bold")
    ax.set_title("Operational Cyberdefense Tradeoff: False Positive Rate vs False Negative Rate", fontweight="bold", pad=15)
    ax.legend(frameon=True)
    
    for i in x:
        fpr_val = metrics_df["false_positive_rate"].iloc[i] * 100
        fnr_val = metrics_df["false_negative_rate"].iloc[i] * 100
        ax.text(i - width/2, fpr_val + 0.05, f"{fpr_val:.2f}%", ha="center", fontsize=8)
        ax.text(i + width/2, fnr_val + 0.05, f"{fnr_val:.2f}%", ha="center", fontsize=8)
        
    fig.tight_layout()
    plt.savefig(output_path, dpi=300)
    plt.close()
