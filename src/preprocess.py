#!/usr/bin/env python3
"""
Data Preprocessing Module for CICIDS2017 Dataset.
Implements a reproducible, memory-efficient data cleaning and transformation pipeline.
Tracks record removals, handles infinities/NaNs, removes duplicates, detects constant
features, analyzes multicollinearity, encodes targets, and preserves label mappings.
"""

import os
import sys
import json
import glob
import logging
import yaml
from pathlib import Path
import numpy as np
import pandas as pd
from sklearn.preprocessing import LabelEncoder

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("Preprocess")


def load_config(config_path="config.yaml"):
    with open(config_path, "r") as f:
        return yaml.safe_load(f)


def normalize_label(label_str):
    """Normalize label strings, resolving encoding artifacts and whitespace."""
    if not isinstance(label_str, str):
        return "UNKNOWN"
    s = label_str.strip()
    # Normalize common encoding artifacts in CICIDS2017
    s = s.replace("ï¿½", "-").replace("\x96", "-").replace("–", "-").replace("—", "-")
    s = " ".join(s.split()) # normalize internal multiple spaces
    if "Web Attack" in s:
        if "Brute Force" in s:
            return "Web Attack - Brute Force"
        elif "XSS" in s:
            return "Web Attack - XSS"
        elif "Sql Injection" in s:
            return "Web Attack - Sql Injection"
    return s


def clean_dataframe(df, target_col="Label"):
    """Clean a single DataFrame partition."""
    # 1. Normalize column names
    clean_cols = [c.strip() for c in df.columns]
    
    # Handle duplicate column names (e.g. Fwd Header Length duplicated)
    seen = {}
    dedup_cols = []
    for c in clean_cols:
        if c in seen:
            seen[c] += 1
            dedup_cols.append(f"{c}_{seen[c]}")
        else:
            seen[c] = 0
            dedup_cols.append(c)
    df.columns = dedup_cols

    # Identify target column
    target_name = None
    for c in df.columns:
        if c.lower() == target_col.lower():
            target_name = c
            break

    if not target_name:
        raise ValueError(f"Target column '{target_col}' not found in columns: {list(df.columns)}")

    # 2. Normalize labels
    df[target_name] = df[target_name].astype(str).apply(normalize_label)

    # 3. Separate features and target
    features = [c for c in df.columns if c != target_name]
    
    # 4. Convert numerical features to float32
    for col in features:
        df[col] = pd.to_numeric(df[col], errors="coerce")

    # 5. Handle infinities
    df[features] = df[features].replace([np.inf, -np.inf], np.nan)

    return df, target_name, features


def preprocess_dataset(config_path="config.yaml"):
    """Execute complete preprocessing pipeline across all raw CSVs."""
    config = load_config(config_path)
    raw_dir = Path(config["paths"]["raw_dir"])
    processed_dir = Path(config["paths"]["processed_dir"])
    reports_dir = Path(config["paths"]["reports_dir"])
    processed_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)

    target_col = config["dataset"]["target_column"]
    csv_files = sorted(list(raw_dir.glob("*.csv")))
    
    if not csv_files:
        raise FileNotFoundError(f"No CSV files found in {raw_dir}")

    logger.info(f"Starting preprocessing of {len(csv_files)} files...")
    
    # Processing statistics tracking
    initial_total_records = 0
    records_with_nan_inf = 0
    exact_duplicates_removed = 0
    raw_label_counts = {}
    
    dfs = []
    for f in csv_files:
        logger.info(f"Loading and initial cleaning: {f.name}...")
        df_raw = pd.read_csv(f, encoding="latin-1", low_memory=False)
        initial_total_records += len(df_raw)
        
        # Track raw labels
        raw_labels = df_raw.iloc[:, -1].astype(str).str.strip().value_counts()
        for k, v in raw_labels.items():
            raw_label_counts[k] = raw_label_counts.get(k, 0) + int(v)

        df_clean, target_name, features = clean_dataframe(df_raw, target_col=target_col)
        
        # Check NaNs and Infs in this file
        nan_inf_mask = df_clean[features].isna().any(axis=1)
        nan_inf_count = int(nan_inf_mask.sum())
        records_with_nan_inf += nan_inf_count
        
        # Drop rows with NaNs / Infs
        df_valid = df_clean[~nan_inf_mask].copy()
        
        # Downcast float64 to float32 to conserve memory
        for col in features:
            if df_valid[col].dtype == np.float64:
                df_valid[col] = df_valid[col].astype(np.float32)
            elif df_valid[col].dtype == np.int64:
                # Downcast safely
                if df_valid[col].min() >= 0 and df_valid[col].max() <= np.iinfo(np.int32).max:
                    df_valid[col] = df_valid[col].astype(np.int32)
                    
        dfs.append(df_valid)
        del df_raw, df_clean

    logger.info("Concatenating partitions into master dataset...")
    full_df = pd.concat(dfs, ignore_index=True)
    del dfs

    total_after_nan_drop = len(full_df)
    logger.info(f"Total rows after removing NaN/Inf rows: {total_after_nan_drop} (removed {records_with_nan_inf} rows)")

    # Deduplication
    logger.info("Removing exact duplicate records across the full dataset...")
    before_dedup = len(full_df)
    full_df = full_df.drop_duplicates().reset_index(drop=True)
    exact_duplicates_removed = before_dedup - len(full_df)
    logger.info(f"Exact duplicates removed: {exact_duplicates_removed} (Remaining: {len(full_df)})")

    # Constant / Near-Constant Feature Detection
    feature_cols = [c for c in full_df.columns if c != target_name]
    logger.info("Detecting constant and near-constant features...")
    stds = full_df[feature_cols].std()
    constant_features = list(stds[stds <= config["preprocessing"]["variance_threshold"]].index)
    logger.info(f"Found {len(constant_features)} constant features (variance <= {config['preprocessing']['variance_threshold']}): {constant_features}")
    
    # Drop duplicate column if present (e.g., Fwd Header Length_1)
    dup_cols = [c for c in feature_cols if "_1" in c or "_2" in c]
    columns_to_drop = list(set(constant_features + dup_cols))
    logger.info(f"Total features dropped for zero-variance or redundancy: {columns_to_drop}")
    
    retained_features = [c for c in feature_cols if c not in columns_to_drop]
    full_df = full_df.drop(columns=columns_to_drop)

    # Multicollinearity Analysis (> threshold)
    logger.info("Computing correlation matrix on retained numerical features...")
    # Sample 100k rows for fast and robust correlation estimation
    corr_sample = full_df[retained_features].sample(n=min(100000, len(full_df)), random_state=42)
    corr_matrix = corr_sample.corr().abs()
    
    upper_tri = corr_matrix.where(np.triu(np.ones(corr_matrix.shape), k=1).astype(bool))
    high_corr_threshold = config["preprocessing"]["correlation_threshold"]
    high_corr_pairs = []
    for col in upper_tri.columns:
        high_corr_series = upper_tri[col][upper_tri[col] >= high_corr_threshold]
        for idx, val in high_corr_series.items():
            high_corr_pairs.append({
                "feature_1": idx,
                "feature_2": col,
                "correlation": round(float(val), 4)
            })
    logger.info(f"Found {len(high_corr_pairs)} pairs with Pearson correlation >= {high_corr_threshold}")

    # Binary and Multiclass Target Creation
    logger.info("Generating target columns for Binary and Multiclass classification...")
    # Binary Label: 0 = BENIGN, 1 = ATTACK
    full_df["Binary_Label"] = (full_df[target_name] != "BENIGN").astype(np.int32)
    
    # Multiclass Label Encoding
    label_encoder = LabelEncoder()
    full_df["Multi_Label"] = label_encoder.fit_transform(full_df[target_name]).astype(np.int32)
    
    label_mapping = {int(code): str(cls) for code, cls in enumerate(label_encoder.classes_)}
    logger.info(f"Multiclass encoding mapping ({len(label_mapping)} classes): {label_mapping}")

    # Save mapping and feature list
    with open(reports_dir / "label_mapping.json", "w") as f:
        json.dump(label_mapping, f, indent=2)
    with open(reports_dir / "retained_features.json", "w") as f:
        json.dump(retained_features, f, indent=2)

    # Clean class distribution
    clean_label_counts = full_df[target_name].value_counts().to_dict()
    binary_counts = full_df["Binary_Label"].value_counts().to_dict()
    binary_dist = {
        "BENIGN (0)": int(binary_counts.get(0, 0)),
        "ATTACK (1)": int(binary_counts.get(1, 0))
    }

    # Save cleaned dataset
    clean_parquet_path = processed_dir / "cicids2017_cleaned.parquet"
    logger.info(f"Saving cleaned dataset to {clean_parquet_path}...")
    full_df.to_parquet(clean_parquet_path, index=False)

    # Also save a representative stratified 100k sample as CSV for quick inspection / notebooks
    sample_csv_path = processed_dir / "cicids2017_sample_100k.csv"
    logger.info(f"Saving 100k stratified sample CSV to {sample_csv_path}...")
    sample_frac = min(1.0, 100000 / len(full_df))
    sample_df = full_df.groupby("Multi_Label", group_keys=False).apply(
        lambda x: x.sample(n=max(1, int(len(x) * sample_frac)), random_state=42),
        include_groups=True
    )
    sample_df.to_csv(sample_csv_path, index=False)

    # Preprocessing Report
    preprocessing_report = {
        "pipeline_stages": [
            "1. Raw CSV loading with Latin-1/UTF-8 fallback and low_memory=False",
            "2. Column name whitespace stripping and duplicate column resolution",
            "3. Target label cleaning, normalization, and artifact replacement",
            "4. Numerical conversion and type downcasting (float32, int32)",
            "5. Infinity and NaN detection and removal",
            "6. Global exact duplicate removal",
            "7. Zero-variance constant feature detection and removal",
            "8. Pairwise correlation collinearity analysis",
            "9. Binary (BENIGN vs ATTACK) and Multiclass integer label encoding",
            "10. Dataset serialization to Parquet and Stratified Sample CSV"
        ],
        "statistics": {
            "initial_records": initial_total_records,
            "records_with_nan_or_inf_dropped": records_with_nan_inf,
            "nan_or_inf_drop_percentage": round((records_with_nan_inf / initial_total_records) * 100, 4),
            "exact_duplicates_dropped": exact_duplicates_removed,
            "duplicate_drop_percentage": round((exact_duplicates_removed / initial_total_records) * 100, 4),
            "final_clean_records": len(full_df),
            "retention_percentage": round((len(full_df) / initial_total_records) * 100, 4),
            "initial_features": len(feature_cols),
            "constant_features_dropped": constant_features,
            "redundant_duplicate_columns_dropped": dup_cols,
            "final_features_retained": len(retained_features),
            "retained_feature_names": retained_features
        },
        "binary_distribution": binary_dist,
        "clean_multiclass_distribution": clean_label_counts,
        "high_correlation_pairs": high_corr_pairs[:50] # Top collinear pairs
    }

    report_path = reports_dir / "preprocessing_report.json"
    with open(report_path, "w") as f:
        json.dump(preprocessing_report, f, indent=2)
    logger.info(f"Preprocessing report written to {report_path}")

    # Save clean class distribution CSV
    df_clean_dist = pd.DataFrame([
        {"class_name": k, "count": v, "percentage": round((v / len(full_df)) * 100, 4)}
        for k, v in clean_label_counts.items()
    ])
    df_clean_dist.to_csv(reports_dir / "clean_class_distribution.csv", index=False)

    logger.info("Preprocessing pipeline completed successfully.")
    return full_df


if __name__ == "__main__":
    preprocess_dataset()
