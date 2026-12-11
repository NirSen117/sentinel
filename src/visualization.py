#!/usr/bin/env python3
"""
Visualization Module for CICIDS2017 Dataset.
Generates comprehensive, publication-ready 300 DPI visualizations for dataset overview,
statistical distributions, multicollinearity, dimensionality reduction (PCA, t-SNE),
and feature importances.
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
matplotlib.use("Agg") # Non-interactive backend
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.decomposition import PCA
from sklearn.manifold import TSNE

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("Visualization")

# Set publication style
plt.style.use("seaborn-v0_8-whitegrid" if "seaborn-v0_8-whitegrid" in plt.style.available else "default")
plt.rcParams.update({
    "font.size": 11,
    "axes.labelsize": 12,
    "axes.titlesize": 14,
    "xtick.labelsize": 10,
    "ytick.labelsize": 10,
    "legend.fontsize": 10,
    "figure.titlesize": 16
})


def load_config(config_path="config.yaml"):
    with open(config_path, "r") as f:
        return yaml.safe_load(f)


def plot_dataset_overview(reports_dir, graphs_dir):
    """Plot records per file, missing values, duplicates, and initial class distributions."""
    logger.info("Plotting Dataset Overview charts...")
    
    # 1. Records and Size per CSV file
    file_csv = reports_dir / "inspection_per_file.csv"
    if file_csv.exists():
        df_files = pd.read_csv(file_csv)
        fig, ax1 = plt.subplots(figsize=(12, 6))
        
        # Clean file names for display
        short_names = [f.replace("-WorkingHours", "").replace(".pcap_ISCX.csv", "").replace("-Afternoon", " (PM)").replace("-Morning", " (AM)") 
                       for f in df_files["file_name"]]
        
        color1 = "#2b5c8f"
        color2 = "#d95f02"
        x = np.arange(len(short_names))
        width = 0.35
        
        rects1 = ax1.bar(x - width/2, df_files["records"] / 1000, width, label="Records (Thousands)", color=color1)
        ax1.set_ylabel("Records (x 1,000)", color=color1, fontweight="bold")
        ax1.tick_params(axis="y", labelcolor=color1)
        ax1.set_xticks(x)
        ax1.set_xticklabels(short_names, rotation=35, ha="right", fontsize=9)
        
        ax2 = ax1.twinx()
        rects2 = ax2.bar(x + width/2, df_files["file_size_mb"], width, label="File Size (MB)", color=color2, alpha=0.85)
        ax2.set_ylabel("File Size (MB)", color=color2, fontweight="bold")
        ax2.tick_params(axis="y", labelcolor=color2)
        ax2.grid(False)
        
        plt.title("CICIDS2017: Records and File Size per Capture CSV File", fontweight="bold", pad=15)
        fig.tight_layout()
        plt.savefig(graphs_dir / "01_records_and_size_per_file.png", dpi=300)
        plt.close()

    # 2. Duplicate Records Statistics
    prep_rep_path = reports_dir / "preprocessing_report.json"
    if prep_rep_path.exists():
        with open(prep_rep_path) as f:
            prep_data = json.load(f)
            
        initial = prep_data["statistics"]["initial_records"]
        dups = prep_data["statistics"]["exact_duplicates_dropped"]
        nans = prep_data["statistics"]["records_with_nan_or_inf_dropped"]
        clean = prep_data["statistics"]["final_clean_records"]
        
        fig, ax = plt.subplots(figsize=(8, 6))
        categories = ["Clean Retained Records", "Exact Duplicate Records", "NaN / Inf Records"]
        counts = [clean, dups, nans]
        colors = ["#2ca02c", "#ff7f0e", "#d62728"]
        explode = (0.05, 0.05, 0.15)
        
        wedges, texts, autotexts = ax.pie(
            counts, explode=explode, labels=categories, colors=colors,
            autopct="%1.2f%%", startangle=140, pctdistance=0.75,
            textprops=dict(color="black", fontsize=11)
        )
        for at in autotexts:
            at.set_fontweight("bold")
            
        plt.title(f"CICIDS2017 Data Hygiene Breakdown (Total: {initial:,} records)", fontweight="bold", pad=15)
        fig.tight_layout()
        plt.savefig(graphs_dir / "02_duplicate_and_cleaning_breakdown.png", dpi=300)
        plt.close()

    # 3. Missing and Inf Values per Feature
    feat_summary_path = reports_dir / "inspection_features_summary.csv"
    if feat_summary_path.exists():
        df_feat = pd.read_csv(feat_summary_path)
        dirty_feat = df_feat[(df_feat["null_count"] > 0) | (df_feat["total_inf_count"] > 0)].copy()
        
        fig, ax = plt.subplots(figsize=(9, 4.5))
        if len(dirty_feat) > 0:
            x_pos = np.arange(len(dirty_feat))
            w = 0.35
            ax.bar(x_pos - w/2, dirty_feat["null_count"], w, label="Missing Values (NaN)", color="#e41a1c")
            ax.bar(x_pos + w/2, dirty_feat["total_inf_count"], w, label="Infinite Values (+/- Inf)", color="#377eb8")
            ax.set_xticks(x_pos)
            ax.set_xticklabels(dirty_feat["feature_name"], fontweight="bold")
            ax.set_ylabel("Affected Record Count", fontweight="bold")
            ax.legend(frameon=True)
            for i in x_pos:
                ax.text(i - w/2, dirty_feat["null_count"].iloc[i] + 50, f"{dirty_feat['null_count'].iloc[i]:,}", ha="center", fontsize=9)
                ax.text(i + w/2, dirty_feat["total_inf_count"].iloc[i] + 50, f"{dirty_feat['total_inf_count'].iloc[i]:,}", ha="center", fontsize=9)
        ax.set_title("CICIDS2017: Non-Numeric Anomalies (NaN and Inf Values by Feature)", fontweight="bold", pad=15)
        fig.tight_layout()
        plt.savefig(graphs_dir / "03_missing_and_inf_features.png", dpi=300)
        plt.close()


def plot_class_distributions(reports_dir, graphs_dir):
    """Plot binary and multiclass distributions with counts and percentages."""
    logger.info("Plotting Class Distribution charts...")
    
    clean_dist_path = reports_dir / "clean_class_distribution.csv"
    if not clean_dist_path.exists():
        return

    df_dist = pd.read_csv(clean_dist_path)
    total_samples = df_dist["count"].sum()

    # 1. Multiclass Distribution (Log scale for high dynamic range)
    fig, ax = plt.subplots(figsize=(13, 8))
    df_sorted = df_dist.sort_values(by="count", ascending=True).reset_index(drop=True)
    
    colors = ["#1f77b4" if c == "BENIGN" else "#d62728" for c in df_sorted["class_name"]]
    bars = ax.barh(df_sorted["class_name"], df_sorted["count"], color=colors, edgecolor="black", alpha=0.85)
    
    ax.set_xscale("log")
    ax.set_xlabel("Record Count (Logarithmic Scale)", fontweight="bold")
    ax.set_ylabel("Network Traffic Class", fontweight="bold")
    ax.set_title("CICIDS2017 Clean Multiclass Distribution (15 Distinct Traffic Categories)", fontweight="bold", pad=15)
    
    for bar in bars:
        val = int(bar.get_width())
        pct = (val / total_samples) * 100
        ax.text(val * 1.15, bar.get_y() + bar.get_height() / 4, f"{val:,} ({pct:.3f}%)", va="center", fontsize=9, fontweight="bold")
        
    ax.set_xlim(right=ax.get_xlim()[1] * 3) # Extra headroom for labels
    fig.tight_layout()
    plt.savefig(graphs_dir / "04_multiclass_distribution.png", dpi=300)
    plt.close()

    # 2. Binary Distribution: Benign vs Attacks
    benign_count = df_dist[df_dist["class_name"] == "BENIGN"]["count"].sum()
    attack_count = df_dist[df_dist["class_name"] != "BENIGN"]["count"].sum()
    
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 6))
    
    # Donut chart
    wedges, texts, autotexts = ax1.pie(
        [benign_count, attack_count],
        labels=["BENIGN", "ATTACKS"],
        colors=["#2b5c8f", "#d95f02"],
        autopct="%1.1f%%",
        startangle=140,
        pctdistance=0.75,
        wedgeprops=dict(width=0.4, edgecolor="white", linewidth=2)
    )
    for at in autotexts:
        at.set_fontsize(12)
        at.set_fontweight("bold")
    ax1.set_title("Binary Class Ratio", fontweight="bold")

    # Bar chart
    bars_bin = ax2.bar(["BENIGN", "ATTACKS"], [benign_count, attack_count], color=["#2b5c8f", "#d95f02"], edgecolor="black", width=0.5)
    ax2.set_ylabel("Number of Flow Records", fontweight="bold")
    ax2.set_title("Binary Traffic Counts", fontweight="bold")
    for b in bars_bin:
        y_val = b.get_height()
        pct = (y_val / total_samples) * 100
        ax2.text(b.get_x() + b.get_width() / 2, y_val + 20000, f"{y_val:,}\n({pct:.2f}%)", ha="center", fontweight="bold")
    
    fig.suptitle("CICIDS2017: Binary Classification Ground Truth (BENIGN vs MALICIOUS)", fontweight="bold", fontsize=15)
    fig.tight_layout()
    plt.savefig(graphs_dir / "05_binary_classification_distribution.png", dpi=300)
    plt.close()

    # 3. Attacks Breakdown (Excluding Benign)
    df_attacks = df_dist[df_dist["class_name"] != "BENIGN"].sort_values(by="count", ascending=True)
    fig, ax = plt.subplots(figsize=(11, 7))
    palette = sns.color_palette("flare", n_colors=len(df_attacks))
    bars_atk = ax.barh(df_attacks["class_name"], df_attacks["count"], color=palette, edgecolor="black")
    ax.set_xscale("log")
    ax.set_xlabel("Attack Records (Logarithmic Scale)", fontweight="bold")
    ax.set_ylabel("Attack Category", fontweight="bold")
    ax.set_title("Distribution of Specific Cyberattack Types (14 Attack Classes)", fontweight="bold", pad=15)
    for bar in bars_atk:
        val = int(bar.get_width())
        pct = (val / attack_count) * 100
        ax.text(val * 1.15, bar.get_y() + bar.get_height() / 4, f"{val:,} ({pct:.2f}% of attacks)", va="center", fontsize=9)
    ax.set_xlim(right=ax.get_xlim()[1] * 2.5)
    fig.tight_layout()
    plt.savefig(graphs_dir / "06_multiclass_attacks_breakdown.png", dpi=300)
    plt.close()


def plot_statistical_analysis(sample_df, top_features, graphs_dir):
    """Plot feature histograms, boxplots, violin plots, and correlation heatmaps."""
    logger.info("Plotting Statistical Analysis charts...")
    
    # 1. Feature Distribution Histograms (Top 6 informative features)
    hist_features = [f for f in top_features if f in sample_df.columns][:6]
    fig, axes = plt.subplots(2, 3, figsize=(16, 9))
    axes = axes.flatten()
    
    for i, feat in enumerate(hist_features):
        ax = axes[i]
        # Log1p transform for heavy-tailed flow features
        vals = np.log1p(np.maximum(sample_df[feat].values, 0))
        sns.histplot(vals, kde=True, ax=ax, color="#1f77b4", bins=40)
        ax.set_title(f"Distribution: {feat} (log1p scale)", fontweight="bold", fontsize=11)
        ax.set_xlabel("log1p(Value)")
        ax.set_ylabel("Density")
        
    fig.suptitle("Feature Distributions for Top Invariant Flow Metrics (100k Stratified Sample)", fontweight="bold", fontsize=15)
    fig.tight_layout()
    plt.savefig(graphs_dir / "07_feature_histograms.png", dpi=300)
    plt.close()

    # 2. Box Plots: Class-wise comparison across Top Attack Classes
    box_feat = hist_features[0] if hist_features else "Packet Length Mean"
    major_classes = sample_df["Label"].value_counts().head(6).index
    df_box_sample = sample_df[sample_df["Label"].isin(major_classes)].copy()
    
    fig, ax = plt.subplots(figsize=(12, 6))
    df_box_sample["log_feat"] = np.log1p(np.maximum(df_box_sample[box_feat], 0))
    sns.boxplot(x="Label", y="log_feat", data=df_box_sample, palette="Set2", ax=ax, showmeans=True)
    ax.set_title(f"Class-Wise Comparison: {box_feat} across Top Traffic Classes", fontweight="bold", pad=15)
    ax.set_xlabel("Traffic Category", fontweight="bold")
    ax.set_ylabel(f"log1p({box_feat})", fontweight="bold")
    plt.xticks(rotation=25)
    fig.tight_layout()
    plt.savefig(graphs_dir / "08_classwise_boxplots.png", dpi=300)
    plt.close()

    # 3. Violin Plot: Benign vs Attack Flow Duration and Packet Size
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 6))
    sample_df["Binary_Name"] = sample_df["Binary_Label"].map({0: "BENIGN", 1: "ATTACK"})
    
    if "Flow Duration" in sample_df.columns:
        sample_df["log_flow_dur"] = np.log1p(np.maximum(sample_df["Flow Duration"], 0))
        sns.violinplot(x="Binary_Name", y="log_flow_dur", data=sample_df, palette=["#2b5c8f", "#d95f02"], ax=ax1, inner="quartile")
        ax1.set_title("Flow Duration Distribution (log1p scale)", fontweight="bold")
        ax1.set_xlabel("Class", fontweight="bold")
        ax1.set_ylabel("log1p(Flow Duration (µs))")

    if "Average Packet Size" in sample_df.columns:
        sample_df["log_pkt_size"] = np.log1p(np.maximum(sample_df["Average Packet Size"], 0))
        sns.violinplot(x="Binary_Name", y="log_pkt_size", data=sample_df, palette=["#2b5c8f", "#d95f02"], ax=ax2, inner="quartile")
        ax2.set_title("Average Packet Size Distribution (log1p scale)", fontweight="bold")
        ax2.set_xlabel("Class", fontweight="bold")
        ax2.set_ylabel("log1p(Average Packet Size (Bytes))")

    fig.suptitle("Violin Plots: Benign vs Attack Flow Characteristics", fontweight="bold", fontsize=15)
    fig.tight_layout()
    plt.savefig(graphs_dir / "09_violin_plots_benign_vs_attack.png", dpi=300)
    plt.close()

    # 4. Pearson Correlation Heatmap for Top 20 Informative Features
    top_corr_feats = [f for f in top_features if f in sample_df.columns][:20]
    corr = sample_df[top_corr_feats].corr()
    
    fig, ax = plt.subplots(figsize=(14, 12))
    mask = np.triu(np.ones_like(corr, dtype=bool))
    cmap = sns.diverging_palette(230, 20, as_cmap=True)
    sns.heatmap(corr, mask=mask, cmap=cmap, vmax=1.0, vmin=-1.0, center=0,
                square=True, linewidths=.5, cbar_kws={"shrink": .8}, ax=ax, annot=False)
    ax.set_title("Pearson Feature Correlation Matrix (Top 20 Features by Mutual Information)", fontweight="bold", pad=20)
    fig.tight_layout()
    plt.savefig(graphs_dir / "10_feature_correlation_heatmap.png", dpi=300)
    plt.close()


def plot_advanced_visualizations(sample_df, top_features, reports_dir, graphs_dir):
    """Plot PCA 2D projection, t-SNE 2D projection, and Mutual Information rankings."""
    logger.info("Plotting Advanced Visualizations (PCA, t-SNE, Feature Importance)...")
    
    # 1. Feature Importance: Top 25 Mutual Information Features
    mi_path = reports_dir / "mutual_info_features.csv"
    if mi_path.exists():
        df_mi = pd.read_csv(mi_path).head(25)
        fig, ax = plt.subplots(figsize=(12, 8))
        df_mi_sorted = df_mi.sort_values(by="mutual_info_score", ascending=True)
        colors = sns.color_palette("viridis", n_colors=len(df_mi_sorted))
        bars = ax.barh(df_mi_sorted["feature"], df_mi_sorted["mutual_info_score"], color=colors, edgecolor="black")
        ax.set_xlabel("Mutual Information Score", fontweight="bold")
        ax.set_ylabel("Network Flow Feature", fontweight="bold")
        ax.set_title("Top 25 Network Flow Features Ranked by Mutual Information", fontweight="bold", pad=15)
        for b in bars:
            val = b.get_width()
            ax.text(val + 0.005, b.get_y() + b.get_height() / 4, f"{val:.4f}", va="center", fontsize=9)
        fig.tight_layout()
        plt.savefig(graphs_dir / "11_mutual_info_feature_importance.png", dpi=300)
        plt.close()

    # 2. PCA Two-Dimensional Projection
    # Select clean numeric features
    feat_cols = [c for c in top_features if c in sample_df.columns][:30]
    pca_sample_size = min(15000, len(sample_df))
    logger.info(f"Computing 2D PCA projection on {pca_sample_size} representative samples...")
    sub_df = sample_df.sample(n=pca_sample_size, random_state=42)
    
    from sklearn.preprocessing import StandardScaler
    X_sub = StandardScaler().fit_transform(sub_df[feat_cols].values)
    
    pca = PCA(n_components=2, random_state=42)
    pca_result = pca.fit_transform(X_sub)
    var_exp = pca.explained_variance_ratio_ * 100

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(16, 7))
    
    # PCA colored by Binary Label
    scatter1 = ax1.scatter(
        pca_result[:, 0], pca_result[:, 1],
        c=sub_df["Binary_Label"], cmap="coolwarm", alpha=0.5, s=8, edgecolors="none"
    )
    ax1.set_xlabel(f"PC1 ({var_exp[0]:.1f}% Variance)", fontweight="bold")
    ax1.set_ylabel(f"PC2 ({var_exp[1]:.1f}% Variance)", fontweight="bold")
    ax1.set_title("PCA: Binary Projection (Blue=Benign, Red=Attack)", fontweight="bold")
    ax1.set_xlim(-5, 20)
    ax1.set_ylim(-10, 15)

    # PCA colored by Top 5 Classes
    top_5_classes = sub_df["Label"].value_counts().head(5).index.tolist()
    sub_df_top5 = sub_df.copy()
    sub_df_top5["Plot_Label"] = sub_df_top5["Label"].apply(lambda x: x if x in top_5_classes else "Other Attack")
    
    sns.scatterplot(
        x=pca_result[:, 0], y=pca_result[:, 1],
        hue=sub_df_top5["Plot_Label"], palette="tab10",
        alpha=0.6, s=12, ax=ax2
    )
    ax2.set_xlabel(f"PC1 ({var_exp[0]:.1f}% Variance)", fontweight="bold")
    ax2.set_ylabel(f"PC2 ({var_exp[1]:.1f}% Variance)", fontweight="bold")
    ax2.set_title("PCA: Top Attack Classes Projection", fontweight="bold")
    ax2.legend(bbox_to_anchor=(1.05, 1), loc="upper left", frameon=True)
    ax2.set_xlim(-5, 20)
    ax2.set_ylim(-10, 15)

    fig.suptitle(f"PCA 2D Manifold Decomposition (Total Variance Explained: {sum(var_exp):.1f}%)", fontweight="bold", fontsize=15)
    fig.tight_layout()
    plt.savefig(graphs_dir / "12_pca_2d_projection.png", dpi=300)
    plt.close()

    # 3. t-SNE 2D Projection
    tsne_size = min(4000, len(sample_df))
    logger.info(f"Computing t-SNE 2D manifold projection on {tsne_size} stratified samples...")
    tsne_df = sample_df.groupby("Multi_Label", group_keys=False).apply(
        lambda x: x.sample(n=max(1, int(len(x) * (tsne_size / len(sample_df)))), random_state=42),
        include_groups=True
    ).head(tsne_size)

    X_tsne = StandardScaler().fit_transform(tsne_df[feat_cols].values)
    tsne = TSNE(n_components=2, perplexity=30, random_state=42, n_iter_without_progress=300, max_iter=1000)
    tsne_result = tsne.fit_transform(X_tsne)

    fig, ax = plt.subplots(figsize=(12, 8))
    top_tsne_classes = tsne_df["Label"].value_counts().head(7).index.tolist()
    tsne_df["Plot_Label"] = tsne_df["Label"].apply(lambda x: x if x in top_tsne_classes else "Other")
    
    sns.scatterplot(
        x=tsne_result[:, 0], y=tsne_result[:, 1],
        hue=tsne_df["Plot_Label"], palette="bright",
        alpha=0.7, s=18, ax=ax
    )
    ax.set_title("t-SNE 2D Non-Linear Manifold Embedding (Perplexity=30, N=4,000)", fontweight="bold", pad=15)
    ax.set_xlabel("t-SNE Dimension 1", fontweight="bold")
    ax.set_ylabel("t-SNE Dimension 2", fontweight="bold")
    ax.legend(bbox_to_anchor=(1.02, 1), loc="upper left", frameon=True, title="Traffic Type")
    fig.tight_layout()
    plt.savefig(graphs_dir / "13_tsne_2d_projection.png", dpi=300)
    plt.close()


def generate_all_visualizations(config_path="config.yaml"):
    """Execute complete visualization pipeline."""
    config = load_config(config_path)
    reports_dir = Path(config["paths"]["reports_dir"])
    graphs_dir = Path(config["paths"]["graphs_dir"])
    processed_dir = Path(config["paths"]["processed_dir"])
    graphs_dir.mkdir(parents=True, exist_ok=True)

    logger.info(f"Generating visual analysis plots in {graphs_dir}...")

    # Load 100k sample for fast and high-fidelity statistical plots
    sample_csv = processed_dir / "cicids2017_sample_100k.csv"
    if not sample_csv.exists():
        raise FileNotFoundError(f"Sample dataset not found at {sample_csv}. Run preprocess first.")
    
    sample_df = pd.read_csv(sample_csv)

    # Load top features
    mi_file = reports_dir / "mutual_info_features.json"
    top_features = []
    if mi_file.exists():
        with open(mi_file) as f:
            top_features = json.load(f).get("top_features", [])
    if not top_features:
        # Fallback to general numerical features
        ignore = ["Label", "Binary_Label", "Multi_Label"]
        top_features = [c for c in sample_df.columns if c not in ignore][:25]

    # Run visualization suites
    plot_dataset_overview(reports_dir, graphs_dir)
    plot_class_distributions(reports_dir, graphs_dir)
    plot_statistical_analysis(sample_df, top_features, graphs_dir)
    plot_advanced_visualizations(sample_df, top_features, reports_dir, graphs_dir)

    logger.info("All visualizations generated and saved at 300 DPI successfully.")
    return True


if __name__ == "__main__":
    generate_all_visualizations()
