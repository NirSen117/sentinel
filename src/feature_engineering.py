#!/usr/bin/env python3
"""
Feature Engineering and Scaling Module for CICIDS2017 Dataset.
Performs leak-free stratified train/test/validation splitting, fits scalers
(StandardScaler, MinMaxScaler, RobustScaler) exclusively on training partitions,
computes mutual information feature importance, compares scaler behaviors,
and saves transformed datasets, indices, and fitted model artifacts.
"""

import os
import sys
import json
import logging
import yaml
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, MinMaxScaler, RobustScaler
from sklearn.feature_selection import mutual_info_classif

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("FeatureEngineering")


def load_config(config_path="config.yaml"):
    with open(config_path, "r") as f:
        return yaml.safe_load(f)


def run_feature_engineering(config_path="config.yaml"):
    """Execute feature scaling, selection, and partitioning."""
    config = load_config(config_path)
    processed_dir = Path(config["paths"]["processed_dir"])
    reports_dir = Path(config["paths"]["reports_dir"])
    models_dir = Path(config["paths"]["models_dir"])
    
    processed_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)
    models_dir.mkdir(parents=True, exist_ok=True)

    parquet_path = processed_dir / "cicids2017_cleaned.parquet"
    if not parquet_path.exists():
        raise FileNotFoundError(f"Cleaned dataset not found at {parquet_path}. Run preprocess first.")

    logger.info(f"Loading cleaned dataset from {parquet_path}...")
    df = pd.read_parquet(parquet_path)
    logger.info(f"Loaded dataset with shape: {df.shape}")

    # Separate target columns and feature columns
    target_col = config["dataset"]["target_column"]
    ignore_cols = [target_col, "Binary_Label", "Multi_Label"]
    feature_cols = [c for c in df.columns if c not in ignore_cols]
    
    X = df[feature_cols].values
    y_binary = df["Binary_Label"].values
    y_multi = df["Multi_Label"].values
    
    logger.info(f"Total features: {len(feature_cols)}, Total records: {len(df)}")

    # Stratified Train/Val/Test Split
    test_size = config["feature_engineering"]["test_size"]
    val_size = config["feature_engineering"]["val_size"]
    seed = config["project"]["random_seed"]

    logger.info(f"Performing stratified 80:20 train/test split with random_seed={seed}...")
    all_indices = np.arange(len(df))
    
    # Split train+val vs test (80:20)
    train_val_idx, test_idx, y_train_val_multi, y_test_multi = train_test_split(
        all_indices, y_multi, test_size=test_size, stratify=y_multi, random_state=seed
    )

    # Split train vs val (e.g. 10% of total from train_val)
    relative_val_size = val_size / (1.0 - test_size)
    train_idx, val_idx, _, _ = train_test_split(
        train_val_idx, y_train_val_multi, test_size=relative_val_size, stratify=y_train_val_multi, random_state=seed
    )

    logger.info(f"Split sizes -> Train: {len(train_idx)} ({len(train_idx)/len(df)*100:.1f}%), "
                f"Val: {len(val_idx)} ({len(val_idx)/len(df)*100:.1f}%), "
                f"Test: {len(test_idx)} ({len(test_idx)/len(df)*100:.1f}%)")

    # Save indices for absolute reproducibility
    np.save(processed_dir / "train_indices.npy", train_idx)
    np.save(processed_dir / "val_indices.npy", val_idx)
    np.save(processed_dir / "test_indices.npy", test_idx)

    X_train_raw = X[train_idx]
    X_val_raw = X[val_idx]
    X_test_raw = X[test_idx]

    # Save raw target splits
    np.save(processed_dir / "y_train_binary.npy", y_binary[train_idx])
    np.save(processed_dir / "y_val_binary.npy", y_binary[val_idx])
    np.save(processed_dir / "y_test_binary.npy", y_binary[test_idx])
    
    np.save(processed_dir / "y_train_multi.npy", y_multi[train_idx])
    np.save(processed_dir / "y_val_multi.npy", y_multi[val_idx])
    np.save(processed_dir / "y_test_multi.npy", y_multi[test_idx])

    # Fit Scalers Exclusively on Train Partition
    logger.info("Fitting StandardScaler, MinMaxScaler, and RobustScaler on X_train only...")
    std_scaler = StandardScaler()
    std_scaler.fit(X_train_raw)
    joblib.dump(std_scaler, models_dir / "fitted_standard_scaler.joblib")

    minmax_scaler = MinMaxScaler()
    minmax_scaler.fit(X_train_raw)
    joblib.dump(minmax_scaler, models_dir / "fitted_minmax_scaler.joblib")

    robust_scaler = RobustScaler()
    robust_scaler.fit(X_train_raw)
    joblib.dump(robust_scaler, models_dir / "fitted_robust_scaler.joblib")

    # Scaler Comparison Analysis on a sample
    logger.info("Comparing scaler statistics on feature distributions...")
    sample_size = min(50000, len(X_train_raw))
    sample_raw = X_train_raw[:sample_size]
    sample_std = std_scaler.transform(sample_raw)
    sample_minmax = minmax_scaler.transform(sample_raw)
    sample_robust = robust_scaler.transform(sample_raw)

    scaler_comp = []
    for i, col in enumerate(feature_cols[:15]):  # Top 15 features for concise comparison
        scaler_comp.append({
            "feature": col,
            "raw_mean": round(float(np.mean(sample_raw[:, i])), 3),
            "raw_std": round(float(np.std(sample_raw[:, i])), 3),
            "raw_min": round(float(np.min(sample_raw[:, i])), 3),
            "raw_max": round(float(np.max(sample_raw[:, i])), 3),
            "std_mean": round(float(np.mean(sample_std[:, i])), 3),
            "std_std": round(float(np.std(sample_std[:, i])), 3),
            "minmax_min": round(float(np.min(sample_minmax[:, i])), 3),
            "minmax_max": round(float(np.max(sample_minmax[:, i])), 3),
            "robust_median": round(float(np.median(sample_robust[:, i])), 3),
            "robust_iqr": round(float(np.percentile(sample_robust[:, i], 75) - np.percentile(sample_robust[:, i], 25)), 3)
        })
    df_scaler_comp = pd.DataFrame(scaler_comp)
    df_scaler_comp.to_csv(reports_dir / "scaler_comparison.csv", index=False)
    logger.info(f"Scaler comparison table written to {reports_dir / 'scaler_comparison.csv'}")

    # Transform partitions using primary scaler (StandardScaler)
    logger.info("Transforming train, val, and test partitions with StandardScaler...")
    X_train_scaled = std_scaler.transform(X_train_raw).astype(np.float32)
    X_val_scaled = std_scaler.transform(X_val_raw).astype(np.float32)
    X_test_scaled = std_scaler.transform(X_test_raw).astype(np.float32)

    # Save scaled partitions in memory-mapped / compressed npz
    logger.info("Saving scaled feature partitions to data/processed/...")
    np.save(processed_dir / "X_train_scaled.npy", X_train_scaled)
    np.save(processed_dir / "X_val_scaled.npy", X_val_scaled)
    np.save(processed_dir / "X_test_scaled.npy", X_test_scaled)

    # Mutual Information Feature Selection on Stratified Sample
    mi_sample_size = min(50000, len(X_train_raw))
    logger.info(f"Computing Mutual Information scores for feature selection on {mi_sample_size} training samples...")
    # Subsample stratified
    mi_idx, _, mi_y, _ = train_test_split(
        np.arange(len(X_train_raw)), y_multi[train_idx],
        train_size=mi_sample_size, stratify=y_multi[train_idx], random_state=seed
    )
    mi_X = X_train_raw[mi_idx]
    mi_scores = mutual_info_classif(mi_X, mi_y, discrete_features=False, random_state=seed)

    mi_df = pd.DataFrame({
        "feature": feature_cols,
        "mutual_info_score": np.round(mi_scores, 5)
    }).sort_values(by="mutual_info_score", ascending=False).reset_index(drop=True)
    
    mi_df.to_csv(reports_dir / "mutual_info_features.csv", index=False)
    
    top_k = config["feature_engineering"]["mutual_info_top_k"]
    top_features = mi_df.head(top_k)["feature"].tolist()
    logger.info(f"Top {top_k} features by Mutual Information: {top_features}")

    with open(reports_dir / "mutual_info_features.json", "w") as f:
        json.dump({
            "top_k": top_k,
            "top_features": top_features,
            "all_scores": mi_df.to_dict(orient="records")
        }, f, indent=2)

    # Save feature engineering metadata
    fe_metadata = {
        "random_seed": seed,
        "test_size": test_size,
        "val_size": val_size,
        "total_records": len(df),
        "train_records": len(train_idx),
        "val_records": len(val_idx),
        "test_records": len(test_idx),
        "num_features": len(feature_cols),
        "feature_names": feature_cols,
        "fitted_scalers": [
            "fitted_standard_scaler.joblib",
            "fitted_minmax_scaler.joblib",
            "fitted_robust_scaler.joblib"
        ],
        "top_mutual_info_features": top_features
    }
    with open(reports_dir / "feature_engineering_metadata.json", "w") as f:
        json.dump(fe_metadata, f, indent=2)

    logger.info("Feature engineering and scaling pipeline completed successfully.")
    return True


if __name__ == "__main__":
    run_feature_engineering()
