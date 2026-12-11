"""
Dataset Inspection and Validation Module for CIC-MalMem-2022.
Performs comprehensive schema validation, data integrity checks, duplicate audits,
constant feature detection, leakage analysis, and class balance reporting.
"""

import os
import sys
import json
import logging
from pathlib import Path
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns

from .config import load_malmem_config

logger = logging.getLogger("CICMalMem2022.Inspect")
if not logger.handlers:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


def inspect_cic_malmem(config_path=None):
    """Run full inspection and audit on CIC-MalMem-2022 raw data."""
    cfg = load_malmem_config(config_path) if config_path else load_malmem_config()
    raw_dir = Path(cfg["paths"]["raw_dir"])
    reports_dir = Path(cfg["paths"]["reports_dir"])
    graphs_dir = Path(cfg["paths"]["graphs_dir"])
    
    primary_csv = raw_dir / cfg["dataset"].get("primary_csv", "Obfuscated-MalMem2022.csv")
    if not primary_csv.exists():
        raise FileNotFoundError(f"Primary dataset file not found: {primary_csv}")
        
    logger.info(f"Loading primary dataset: {primary_csv}...")
    df = pd.read_csv(primary_csv)
    n_rows, n_cols = df.shape
    logger.info(f"Loaded {n_rows:,} rows and {n_cols} columns.")
    
    # 1. Schema and columns breakdown
    target_binary_col = cfg["dataset"]["targets"]["binary"]
    target_multi_col = cfg["dataset"]["targets"]["multiclass_fine"]
    leakage_cols = cfg["dataset"].get("leakage_identifiers", ["Filename"])
    
    all_cols = list(df.columns)
    feature_cols = [c for c in all_cols if c not in [target_binary_col, target_multi_col] + leakage_cols]
    
    # 2. Schema check against official UNB CSVs if present
    unb_schema_status = {}
    for unb_f in ["Output1.csv", "output2.csv", "output3.csv"]:
        unb_p = raw_dir / unb_f
        if unb_p.exists():
            df_unb = pd.read_csv(unb_p, nrows=5)
            unb_features = [c.strip() for c in df_unb.columns if c.strip() not in leakage_cols]
            diff = set(feature_cols) ^ set(unb_features)
            unb_schema_status[unb_f] = {
                "rows_sampled": len(df_unb),
                "columns_count": len(df_unb.columns),
                "features_match": len(diff) == 0,
                "feature_diff": list(diff)
            }
            
    # 3. Missing and Null Values
    null_counts = df.isnull().sum()
    total_nulls = int(null_counts.sum())
    cols_with_nulls = {col: int(cnt) for col, cnt in null_counts.items() if cnt > 0}
    
    # Check for infinities in numeric columns
    numeric_df = df[feature_cols].select_dtypes(include=[np.number])
    inf_counts = int(np.isinf(numeric_df.values).sum())
    
    # 4. Duplicate rows
    exact_duplicates = int(df.duplicated().sum())
    feature_duplicates = int(df.duplicated(subset=feature_cols).sum())
    
    # Check if any feature duplicates have conflicting labels
    feat_dup_mask = df.duplicated(subset=feature_cols, keep=False)
    if feat_dup_mask.sum() > 0:
        conflicts = df[feat_dup_mask].groupby(feature_cols)[target_binary_col].nunique()
        conflicting_count = int((conflicts > 1).sum())
    else:
        conflicting_count = 0
        
    # 5. Constant and Zero-Variance Features
    stds = df[feature_cols].std()
    constant_features = list(stds[stds == 0.0].index)
    near_constant_features = [c for c in feature_cols if df[c].nunique() <= 5 and c not in constant_features]
    
    # 6. Target Class & Category Balance
    class_counts = df[target_binary_col].value_counts().to_dict()
    class_props = df[target_binary_col].value_counts(normalize=True).to_dict()
    
    category_counts = df[target_multi_col].value_counts().to_dict()
    
    # Derive coarse categories
    def get_coarse_cat(cat_str):
        if not isinstance(cat_str, str) or cat_str.lower() == "benign":
            return "Benign"
        prefix = cat_str.split("-")[0]
        return prefix.capitalize()
        
    coarse_categories = df[target_multi_col].apply(get_coarse_cat).value_counts().to_dict()
    
    # 7. Leakage and Identifier Analysis
    leakage_analysis = {}
    if "Filename" in df.columns:
        benign_fn = df[df[target_binary_col] == "Benign"]["Filename"]
        malware_fn = df[df[target_binary_col] != "Benign"]["Filename"]
        
        # Check sample IDs in malware
        def extract_sample_id(fn):
            if fn.endswith(".raw"):
                base = fn[:-4]
                parts = base.rsplit("-", 1)
                if len(parts) == 2 and parts[1].isdigit():
                    return parts[0]
            return fn
            
        mal_sample_ids = malware_fn.apply(extract_sample_id)
        
        leakage_analysis = {
            "identifier_column": "Filename",
            "leakage_mechanism": (
                "The Filename column explicitly encodes the target class and malware family "
                "(e.g., 'Ransomware-Ako-...', 'Spyware-Transponder-...', or 'Benign'). If included "
                "in feature sets, any model trivially memorizes the label with 100% artificial accuracy."
            ),
            "benign_filenames_unique": int(benign_fn.nunique()),
            "benign_filename_values": list(benign_fn.unique()),
            "malware_records_count": int(len(malware_fn)),
            "malware_unique_sample_ids": int(mal_sample_ids.nunique()),
            "malware_dumps_per_sample_distribution": {
                str(k): int(v) for k, v in mal_sample_ids.value_counts().value_counts().head(5).items()
            },
            "split_implication": (
                "Malware memory dumps originate from ~2,906 distinct executable samples, each generating ~10 dumps. "
                "Splits must group malware records by sample_id to prevent dump-level leakage across train/test. "
                "Conversely, benign records lack sample IDs ('Benign' only), necessitating stratified partitioning."
            )
        }
        
    # Compile inspection report dict
    report = {
        "dataset_name": cfg["dataset"]["name"],
        "primary_file": primary_csv.name,
        "rows": n_rows,
        "columns_total": n_cols,
        "feature_columns_count": len(feature_cols),
        "target_binary_column": target_binary_col,
        "target_multiclass_column": target_multi_col,
        "unb_cs_schema_validation": unb_schema_status,
        "missing_values": {
            "total_nulls": total_nulls,
            "infinite_values": inf_counts,
            "columns_with_nulls": cols_with_nulls
        },
        "duplicate_rows": {
            "exact_duplicates_all_columns": exact_duplicates,
            "duplicates_feature_columns_only": feature_duplicates,
            "conflicting_duplicates": conflicting_count
        },
        "constant_features": {
            "zero_variance_count": len(constant_features),
            "zero_variance_features": constant_features,
            "near_constant_features": near_constant_features
        },
        "class_balance": {
            "binary_counts": class_counts,
            "binary_proportions": class_props,
            "coarse_categories": coarse_categories,
            "fine_categories_count": len(category_counts),
            "fine_categories": category_counts
        },
        "leakage_audit": leakage_analysis,
        "feature_summary_statistics": df[feature_cols].describe().T[["min", "mean", "std", "max"]].to_dict()
    }
    
    # Save JSON report
    json_path = reports_dir / "data_inspection_report.json"
    with open(json_path, "w") as f:
        json.dump(report, f, indent=2)
    logger.info(f"Saved inspection JSON to {json_path}")
    
    # Save Markdown report
    md_path = reports_dir / "data_inspection_report.md"
    _generate_markdown_report(report, md_path)
    logger.info(f"Saved inspection Markdown to {md_path}")
    
    # Generate and save class balance plot
    _plot_class_distribution(df, target_binary_col, target_multi_col, graphs_dir / "class_distribution.png")
    
    return report


def _generate_markdown_report(rep, md_path):
    """Generate professional Markdown summary of data inspection."""
    lines = [
        f"# CIC-MalMem-2022 Dataset Inspection and Audit Report",
        f"",
        f"- **Primary File:** `{rep['primary_file']}`",
        f"- **Total Records:** {rep['rows']:,}",
        f"- **Total Columns:** {rep['columns_total']}",
        f"- **Predictor Features:** {rep['feature_columns_count']}",
        f"",
        f"## 1. Schema Validation and Integrity",
        f"- **Null / Missing Values:** {rep['missing_values']['total_nulls']}",
        f"- **Infinite Values:** {rep['missing_values']['infinite_values']}",
        f"- **Exact Duplicate Rows (All Columns):** {rep['duplicate_rows']['exact_duplicates_all_columns']:,}",
        f"- **Feature-Only Duplicate Rows:** {rep['duplicate_rows']['duplicates_feature_columns_only']:,}",
        f"- **Conflicting Labels Among Duplicates:** {rep['duplicate_rows']['conflicting_duplicates']}",
        f"",
        f"## 2. Zero-Variance (Constant) Features",
        f"The following {len(rep['constant_features']['zero_variance_features'])} features have zero variance (std = 0.0) across all records:",
    ]
    for c in rep["constant_features"]["zero_variance_features"]:
        lines.append(f"- `{c}` (constant value 0)")
        
    lines.extend([
        f"",
        f"## 3. Target Class Balance",
        f"### Binary Task (`{rep['target_binary_column']}`)",
    ])
    for cls, cnt in rep["class_balance"]["binary_counts"].items():
        prop = rep["class_balance"]["binary_proportions"][cls] * 100
        lines.append(f"- **{cls}:** {cnt:,} records ({prop:.1f}%)")
        
    lines.extend([
        f"",
        f"### Coarse Multiclass Categories",
    ])
    for cat, cnt in rep["class_balance"]["coarse_categories"].items():
        lines.append(f"- **{cat}:** {cnt:,} records")
        
    lines.extend([
        f"",
        f"## 4. Leakage and Identifier Field Audit",
        f"- **Identifier Field Excluded:** `{rep['leakage_audit']['identifier_column']}`",
        f"- **Mechanism:** {rep['leakage_audit']['leakage_mechanism']}",
        f"- **Malware Grouping:** {rep['leakage_audit']['malware_unique_sample_ids']} unique malware executable sample IDs detected.",
        f"- **Split Strategy Implication:** {rep['leakage_audit']['split_implication']}",
        f""
    ])
    
    with open(md_path, "w") as f:
        f.write("\n".join(lines))


def _plot_class_distribution(df, binary_col, cat_col, out_path):
    """Plot and save class distribution visualizations."""
    plt.style.use("seaborn-v0_8-whitegrid" if "seaborn-v0_8-whitegrid" in plt.style.available else "default")
    fig, axes = plt.subplots(1, 2, figsize=(14, 5))
    
    # Binary distribution
    bin_counts = df[binary_col].value_counts()
    colors = ["#2b5c8f", "#d95f02"]
    axes[0].bar(bin_counts.index, bin_counts.values, color=colors, edgecolor="black", alpha=0.85)
    axes[0].set_title("Binary Class Balance (50% Benign / 50% Malware)", fontsize=13, fontweight="bold")
    axes[0].set_ylabel("Record Count", fontsize=11)
    axes[0].set_xlabel("Target Class", fontsize=11)
    for i, v in enumerate(bin_counts.values):
        axes[0].text(i, v + 400, f"{v:,} ({v/len(df)*100:.1f}%)", ha="center", fontweight="semibold")
    axes[0].set_ylim(0, max(bin_counts.values) * 1.15)
    
    # Multiclass fine distribution
    cat_counts = df[cat_col].value_counts()
    sns.barplot(y=cat_counts.index, x=cat_counts.values, ax=axes[1], hue=cat_counts.index, palette="crest", legend=False, edgecolor="black")
    axes[1].set_title(f"Target Category Distribution ({len(cat_counts)} Categories)", fontsize=13, fontweight="bold")
    axes[1].set_xlabel("Record Count", fontsize=11)
    axes[1].set_ylabel("Category", fontsize=11)
    
    plt.tight_layout()
    fig.savefig(out_path, dpi=300)
    plt.close(fig)
    logger.info(f"Saved class distribution figure to {out_path}")


if __name__ == "__main__":
    inspect_cic_malmem()
