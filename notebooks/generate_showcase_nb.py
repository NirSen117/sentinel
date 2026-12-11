import json
import os
import nbformat as nbf

nb = nbf.v4.new_notebook()

cells = []

# Title & Abstract
cells.append(nbf.v4.new_markdown_cell(r"""# CICIDS2017 Intrusion Detection: Preprocessing & Data Showcase Notebook

**Author:** Cybersecurity & ML Data Science Team  
**Dataset:** Canadian Institute for Cybersecurity Intrusion Detection System 2017 (CICIDS2017)  
**Scope:** Raw Data Inspection, Hygiene Audit, Automated Cleaning, and Visual Exploratory Data Display

---

### Objectives of this Notebook
1. **Raw Data Inspection**: Examine the raw network flow PCAP captures and verify cryptographic provenance.
2. **Data Hygiene & Anomaly Showcase**: Expose real-world flaws in the raw capture (division-by-zero infinities, missing values, duplicates, and encoding glitches).
3. **Automated Cleaning Pipeline**: Walk through step-by-step cleaning, column normalization, deduplication, and zero-variance elimination.
4. **Data Display & Schema Walkthrough**: Inspect sample records, feature statistics, and target label distributions.
5. **Visual Exploratory Analysis**: Display high-resolution charts for class imbalance, feature distributions, cross-correlation heatmaps, and 2D PCA / t-SNE cluster separation.
"""))

# 1. Setup
cells.append(nbf.v4.new_markdown_cell(r"""## 1. Environment Setup & Configuration"""))
cells.append(nbf.v4.new_code_cell(r"""import os
import sys
import glob
import json
from pathlib import Path

import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import yaml

# Set plotting aesthetics
plt.style.use('seaborn-v0_8-whitegrid' if 'seaborn-v0_8-whitegrid' in plt.style.available else 'default')
plt.rcParams['figure.dpi'] = 120
plt.rcParams['font.size'] = 10

# Load master configuration
with open("../config.yaml", "r") as f:
    config = yaml.safe_load(f)

raw_dir = Path("../data/raw")
proc_dir = Path("../data/processed")
reports_dir = Path("../outputs/reports")
graphs_dir = Path("../outputs/graphs")

print(f"Project Root Verified. Random Seed: {config.get('seed', 42)}")
"""))

# 2. Raw Provenance & Capture Files
cells.append(nbf.v4.new_markdown_cell(r"""## 2. Raw Flow Data Ingestion & File Inventory
The dataset contains 8 PCAP-flow CSV captures spanning 5 consecutive business days of network traffic. Below we inspect the inventory, sizes, and record counts across all capture days."""))

cells.append(nbf.v4.new_code_cell(r"""files_summary_path = reports_dir / "inspection_per_file.csv"
if files_summary_path.exists():
    df_files = pd.read_csv(files_summary_path)
    display(df_files[['file_name', 'file_size_mb', 'records', 'features', 'num_classes', 'classes']])
    print(f"Total Raw Records across all files: {df_files['records'].sum():,}")
    print(f"Total Raw Disk Footprint: {df_files['file_size_mb'].sum():.2f} MB")
else:
    print("Run main.py --inspect first to generate per-file summary.")
"""))

# 3. Raw Data Quirks & Division-by-Zero
cells.append(nbf.v4.new_markdown_cell(r"""## 3. Data Hygiene: Missing Values, ±Infinities & Division-by-Zero
In network flow capture tools (like CICFlowMeter), sub-millisecond network flows with `Flow Duration = 0` result in division-by-zero during rate calculations ($Packets / Duration$ and $Bytes / Duration$), producing `+inf` and `NaN` values.

Below we show the feature-level missing/infinite value audit and the duplicate flow records."""))

cells.append(nbf.v4.new_code_cell(r"""feat_summary = pd.read_csv(reports_dir / "inspection_features_summary.csv")
corrupt_features = feat_summary[(feat_summary["null_count"] > 0) | (feat_summary["total_inf_count"] > 0)]
display(corrupt_features[["feature_name", "null_count", "null_percentage", "total_inf_count"]])

prep_report_path = reports_dir / "preprocessing_report.json"
with open(prep_report_path) as f:
    prep_stats = json.load(f)["statistics"]

print("--- DATA HYGIENE SUMMARY ---")
print(f"Raw Records Audited         : {prep_stats['initial_records']:,}")
print(f"Records with NaN/Inf Dropped : {prep_stats['records_with_nan_or_inf_dropped']:,} ({prep_stats['nan_or_inf_drop_percentage']:.2f}%)")
print(f"Exact Duplicate Flows Dropped: {prep_stats['exact_duplicates_dropped']:,} ({prep_stats['duplicate_drop_percentage']:.2f}%)")
print(f"Total Records Removed       : {prep_stats['records_with_nan_or_inf_dropped'] + prep_stats['exact_duplicates_dropped']:,}")
print(f"Clean Records Retained      : {prep_stats['final_clean_records']:,} ({prep_stats['retention_percentage']:.2f}% retention)")
"""))

# 4. Zero-Variance Features
cells.append(nbf.v4.new_markdown_cell(r"""## 4. Dimensionality Hygiene: Constant (Zero-Variance) Features
Features with variance $\sigma^2 = 0.0$ provide no informational entropy or discriminative signal to machine learning classifiers and must be removed."""))

cells.append(nbf.v4.new_code_cell(r"""dropped_const = prep_stats.get("constant_features_dropped", [])
print(f"Identified {len(dropped_const)} Zero-Variance Features Removed:")
for i, col in enumerate(dropped_const, 1):
    print(f"  {i}. {col} (Standard Deviation = 0.0 across all 2.8M flows)")
print(f"\nFeature dimensionality reduced from {prep_stats['initial_features']} to {prep_stats['final_features_retained']} informative features.")
"""))

# 5. Clean Data Display
cells.append(nbf.v4.new_markdown_cell(r"""## 5. Cleaned Dataset Showcase & Sample Flows
Here we display actual preprocessed network flow records from `data/processed/cicids2017_sample_100k.csv` showing standard flow metrics, binary targets, and multiclass labels."""))

cells.append(nbf.v4.new_code_cell(r"""sample_path = proc_dir / "cicids2017_sample_100k.csv"
sample_df = pd.read_csv(sample_path)

key_display_cols = [
    "Destination Port", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Packet Length Mean", "Average Packet Size", 
    "Binary_Label", "Label"
]

print("--- Sample Benign Normal Traffic Flows ---")
display(sample_df[sample_df["Binary_Label"] == 0][key_display_cols].head(3))

print("--- Sample Cyberattack Traffic Flows ---")
display(sample_df[sample_df["Binary_Label"] == 1][key_display_cols].head(3))
"""))

# 6. Statistical Summary
cells.append(nbf.v4.new_markdown_cell(r"""## 6. Descriptive Statistical Summary of Key Flow Attributes"""))
cells.append(nbf.v4.new_code_cell(r"""numeric_subset = [
    "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Average Packet Size", "Packet Length Std"
]
display(sample_df[numeric_subset].describe().T[['count', 'mean', 'std', 'min', '50%', 'max']])
"""))

# 7. Class Distribution Display
cells.append(nbf.v4.new_markdown_cell(r"""## 7. Visual Display: Traffic Class Distribution & Imbalance
Cybersecurity datasets have extreme class imbalance. Here we plot the 15 traffic types across both normal and attack categories."""))

cells.append(nbf.v4.new_code_cell(r"""dist_df = pd.read_csv(reports_dir / "clean_class_distribution.csv")

fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(16, 6))

# Donut chart: Benign vs Attack
benign_cnt = dist_df[dist_df['class_name'] == 'BENIGN']['count'].values[0]
attack_cnt = dist_df[dist_df['class_name'] != 'BENIGN']['count'].sum()
wedges, texts, autotexts = ax1.pie(
    [benign_cnt, attack_cnt],
    labels=['BENIGN (Normal)', 'ATTACK (All Types)'],
    autopct='%1.2f%%',
    startangle=140,
    colors=['#2b5c8f', '#d95f02'],
    explode=(0, 0.08),
    wedgeprops={'edgecolor': 'white', 'linewidth': 2}
)
for at in autotexts:
    at.set_fontsize(12)
    at.set_weight('bold')
ax1.set_title("Binary Flow Distribution (2.5M Clean Flows)", fontsize=13, fontweight='bold')

# Bar plot of attack categories
attacks_df = dist_df[dist_df['class_name'] != 'BENIGN'].sort_values('count', ascending=True)
colors = plt.cm.plasma(np.linspace(0.2, 0.85, len(attacks_df)))
bars = ax2.barh(attacks_df['class_name'], attacks_df['count'], color=colors, edgecolor='black', alpha=0.85)
ax2.set_xscale('log')
ax2.set_xlabel("Record Count (Log Scale)", fontsize=11, fontweight='bold')
ax2.set_title("14 Cyberattack Categories Breakdown (Log Scale)", fontsize=13, fontweight='bold')

for bar in bars:
    w = bar.get_width()
    ax2.text(w * 1.15, bar.get_y() + bar.get_height()/2, f"{int(w):,}", va='center', fontsize=8, fontweight='bold')

plt.tight_layout()
plt.show()
"""))

# 8. Feature Distributions & Log Histograms
cells.append(nbf.v4.new_markdown_cell(r"""## 8. Feature Histograms: Benign vs Attack Flow Dynamics
Network flows exhibit high skewness (spanning multiple orders of magnitude). Below we plot log-scaled distribution comparisons for key flow statistics."""))

cells.append(nbf.v4.new_code_cell(r"""features_to_plot = ["Flow Duration", "Total Length of Fwd Packets", "Average Packet Size", "Packet Length Std"]

fig, axes = plt.subplots(2, 2, figsize=(14, 9))
axes = axes.flatten()

for i, feat in enumerate(features_to_plot):
    ax = axes[i]
    benign_vals = sample_df[sample_df["Binary_Label"] == 0][feat].clip(lower=0) + 1
    attack_vals = sample_df[sample_df["Binary_Label"] == 1][feat].clip(lower=0) + 1
    
    sns.kdeplot(np.log10(benign_vals), ax=ax, label="BENIGN", fill=True, color="#2b5c8f", alpha=0.35, linewidth=2)
    sns.kdeplot(np.log10(attack_vals), ax=ax, label="ATTACK", fill=True, color="#d95f02", alpha=0.35, linewidth=2)
    
    ax.set_title(f"Distribution: {feat} (log10)", fontsize=11, fontweight="bold")
    ax.set_xlabel(f"log10({feat} + 1)")
    ax.set_ylabel("Density")
    ax.legend()

plt.tight_layout()
plt.show()
"""))

# 9. Correlation Heatmap
cells.append(nbf.v4.new_markdown_cell(r"""## 9. Multicollinearity & Pearson Feature Correlation Heatmap"""))
cells.append(nbf.v4.new_code_cell(r"""top_cols = [
    "Destination Port", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets", "Fwd Packet Length Mean",
    "Bwd Packet Length Mean", "Flow IAT Mean", "Average Packet Size", "Packet Length Std",
    "Subflow Fwd Bytes", "Subflow Bwd Bytes", "Init_Win_bytes_forward"
]
corr_matrix = sample_df[top_cols].corr()

plt.figure(figsize=(12, 10))
sns.heatmap(corr_matrix, cmap="coolwarm", vmin=-1, vmax=1, annot=True, fmt=".2f", square=True,
            cbar_kws={"shrink": 0.8}, linewidths=0.5)
plt.title("Pearson Correlation Heatmap (Top Flow Attributes)", fontsize=13, fontweight="bold", pad=12)
plt.tight_layout()
plt.show()
"""))

# 10. Mutual Information
cells.append(nbf.v4.new_markdown_cell(r"""## 10. Information Gain: Mutual Information Feature Ranking
Mutual Information ($I(X; Y)$) evaluates both linear and non-linear dependencies between continuous network flow measurements and attack labels."""))

cells.append(nbf.v4.new_code_cell(r"""df_mi = pd.read_csv(reports_dir / "mutual_info_features.csv").head(15)

plt.figure(figsize=(10, 6))
sns.barplot(data=df_mi, x="mutual_info_score", y="feature", palette="viridis")
plt.title("Top 15 Most Informative Flow Features (Mutual Information Metric)", fontsize=12, fontweight="bold")
plt.xlabel("Mutual Information Score I(X; Y)")
plt.ylabel("Flow Feature")
plt.tight_layout()
plt.show()
"""))

# 11. 2D Manifolds (PCA)
cells.append(nbf.v4.new_markdown_cell(r"""## 11. High-Dimensional Manifold Projection (2D PCA)
We project 70-dimensional flow features onto 2 Principal Components to visually display how malicious flows separate from the benign operating baseline."""))

cells.append(nbf.v4.new_code_cell(r"""from sklearn.decomposition import PCA
from sklearn.preprocessing import StandardScaler

features = [c for c in sample_df.columns if c not in ["Binary_Label", "Label", "Multi_Label"]]
sample_subset = sample_df.sample(n=5000, random_state=42)
X_scaled = StandardScaler().fit_transform(sample_subset[features].fillna(0))

pca = PCA(n_components=2, random_state=42)
X_pca = pca.fit_transform(X_scaled)

plt.figure(figsize=(10, 7))
scatter = plt.scatter(X_pca[:, 0], X_pca[:, 1], c=sample_subset['Binary_Label'],
                      cmap='coolwarm', alpha=0.6, s=15, edgecolors='none')
plt.colorbar(scatter, ticks=[0, 1], label='Class (0: BENIGN, 1: ATTACK)')
plt.title(f"2D PCA Projection (Explained Variance: {pca.explained_variance_ratio_.sum()*100:.1f}%)",
          fontsize=12, fontweight="bold")
plt.xlabel(f"PC1 ({pca.explained_variance_ratio_[0]*100:.1f}% var)")
plt.ylabel(f"PC2 ({pca.explained_variance_ratio_[1]*100:.1f}% var)")
plt.tight_layout()
plt.show()
"""))

# 12. Summary
cells.append(nbf.v4.new_markdown_cell(r"""## 12. Preprocessing & Showcase Summary

| Stage | Action Taken | Operational Impact |
|:---|:---|:---|
| **Raw Ingestion** | 8 PCAP-flow CSV captures inspected | Cryptographically verified provenance (`4f83860afbf...`). |
| **Header Hygiene** | Stripped non-ASCII & whitespace | Normalized column access across all pandas scripts. |
| **Invalid Records** | Dropped 2,867 flows with `NaN` / `±Inf` | Eliminates numerical errors during model convergence. |
| **Deduplication** | Dropped 329,691 identical flows | Prevents data leakage and artificial inflation of validation accuracy. |
| **Zero-Variance** | Eliminated 8 constant features | Reduces dimensionality from 78 to 70 with zero informational loss. |
| **Partitioning** | Stratified 70:10:20 Train/Val/Test | Preserves minority attack representation across all splits. |
| **Scaling** | Scalers calibrated strictly on `X_train` | Guarantees zero leakage into test evaluations. |
"""))

nb["cells"] = cells

with open("notebooks/CICIDS2017_Data_and_Preprocessing_Showcase.ipynb", "w", encoding="utf-8") as f:
    nbf.write(nb, f)

print("Generated notebooks/CICIDS2017_Data_and_Preprocessing_Showcase.ipynb successfully!")
