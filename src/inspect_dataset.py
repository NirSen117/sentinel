#!/usr/bin/env python3
"""
Dataset Inspection Module for CICIDS2017 Dataset.
Performs memory-efficient comprehensive inspection across all CSV files.
Outputs JSON and CSV inspection reports detailing records, schema, nulls, infinities,
duplicates, class distributions, and label inconsistencies.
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

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("InspectDataset")


def load_config(config_path="config.yaml"):
    with open(config_path, "r") as f:
        return yaml.safe_load(f)


def inspect_file(file_path, target_col="Label", chunksize=100000):
    """Inspect a single CSV file in chunks to measure records, nulls, infs, types, and labels."""
    file_path = Path(file_path)
    file_size_mb = file_path.stat().st_size / (1024 * 1024)
    
    # Read first line to inspect raw columns
    sample = pd.read_csv(file_path, nrows=5, encoding="latin-1")
    raw_columns = list(sample.columns)
    clean_columns = [c.strip() for c in raw_columns]
    
    # Deduplicate column names if needed (e.g., duplicate Fwd Header Length)
    seen = {}
    dedup_clean_columns = []
    for c in clean_columns:
        if c in seen:
            seen[c] += 1
            dedup_clean_columns.append(f"{c}_{seen[c]}")
        else:
            seen[c] = 0
            dedup_clean_columns.append(c)

    # Find the target column index/name
    target_clean = None
    for c in clean_columns:
        if c.lower() == target_col.lower():
            target_clean = c
            break

    total_rows = 0
    total_memory_bytes = 0
    null_counts = {col: 0 for col in dedup_clean_columns}
    pos_inf_counts = {col: 0 for col in dedup_clean_columns}
    neg_inf_counts = {col: 0 for col in dedup_clean_columns}
    class_distribution = {}
    col_dtypes = {}
    
    # Process in chunks
    for chunk in pd.read_csv(file_path, chunksize=chunksize, encoding="latin-1", low_memory=False):
        chunk.columns = dedup_clean_columns
        total_rows += len(chunk)
        total_memory_bytes += chunk.memory_usage(deep=True).sum()
        
        # Target distribution
        if target_clean and target_clean in chunk.columns:
            labels = chunk[target_clean].astype(str).str.strip().value_counts()
            for lbl, cnt in labels.items():
                class_distribution[lbl] = class_distribution.get(lbl, 0) + int(cnt)

        # Numerical checks
        num_cols = chunk.select_dtypes(include=[np.number]).columns
        for col in chunk.columns:
            null_cnt = int(chunk[col].isna().sum())
            null_counts[col] += null_cnt
            col_dtypes[col] = str(chunk[col].dtype)
            
            if col in num_cols:
                pos_inf = int(np.isposinf(chunk[col]).sum())
                neg_inf = int(np.isneginf(chunk[col]).sum())
                pos_inf_counts[col] += pos_inf
                neg_inf_counts[col] += neg_inf

    return {
        "file_name": file_path.name,
        "file_size_mb": round(file_size_mb, 2),
        "total_records": total_rows,
        "total_columns": len(dedup_clean_columns),
        "memory_mb": round(total_memory_bytes / (1024 * 1024), 2),
        "raw_columns": raw_columns,
        "clean_columns": dedup_clean_columns,
        "column_dtypes": col_dtypes,
        "null_counts": null_counts,
        "pos_inf_counts": pos_inf_counts,
        "neg_inf_counts": neg_inf_counts,
        "class_distribution": class_distribution,
    }


def inspect_dataset(config_path="config.yaml"):
    """Run full dataset inspection and save reports."""
    config = load_config(config_path)
    raw_dir = Path(config["paths"]["raw_dir"])
    reports_dir = Path(config["paths"]["reports_dir"])
    reports_dir.mkdir(parents=True, exist_ok=True)
    
    target_col = config["dataset"]["target_column"]
    csv_files = sorted(list(raw_dir.glob("*.csv")))
    
    if not csv_files:
        logger.error(f"No CSV files found in {raw_dir}. Run download first.")
        return None

    logger.info(f"Found {len(csv_files)} CSV files to inspect.")
    
    file_reports = []
    overall_class_distribution = {}
    overall_null_counts = {}
    overall_pos_inf = {}
    overall_neg_inf = {}
    total_records = 0
    total_file_size_mb = 0
    total_memory_mb = 0
    
    for f in csv_files:
        logger.info(f"Inspecting {f.name}...")
        rep = inspect_file(f, target_col=target_col, chunksize=config["preprocessing"]["chunk_size"])
        file_reports.append(rep)
        
        total_records += rep["total_records"]
        total_file_size_mb += rep["file_size_mb"]
        total_memory_mb += rep["memory_mb"]
        
        # Accumulate class counts
        for lbl, cnt in rep["class_distribution"].items():
            overall_class_distribution[lbl] = overall_class_distribution.get(lbl, 0) + cnt
            
        # Accumulate nulls and infs
        for col, cnt in rep["null_counts"].items():
            overall_null_counts[col] = overall_null_counts.get(col, 0) + cnt
        for col, cnt in rep["pos_inf_counts"].items():
            overall_pos_inf[col] = overall_pos_inf.get(col, 0) + cnt
        for col, cnt in rep["neg_inf_counts"].items():
            overall_neg_inf[col] = overall_neg_inf.get(col, 0) + cnt

    # Estimate duplicates across files by reading chunks or hash sets
    logger.info("Computing exact duplicate records statistics...")
    exact_duplicates = 0
    # We will sample or check full hash set for duplicate counting
    import hashlib
    row_hashes = set()
    total_duplicates_found = 0
    
    for f in csv_files:
        for chunk in pd.read_csv(f, chunksize=config["preprocessing"]["chunk_size"], encoding="latin-1", dtype=str):
            # Normalize whitespace in columns
            chunk.columns = [c.strip() for c in chunk.columns]
            # Create row hash
            hashes = pd.util.hash_pandas_object(chunk, index=False)
            for h in hashes:
                if h in row_hashes:
                    total_duplicates_found += 1
                else:
                    row_hashes.add(h)
    
    logger.info(f"Total exact duplicate rows found: {total_duplicates_found} out of {total_records} ({total_duplicates_found / total_records * 100:.2f}%)")

    # Construct feature summary table
    feature_summary = []
    all_features = sorted(list(overall_null_counts.keys()))
    for feat in all_features:
        feature_summary.append({
            "feature_name": feat,
            "null_count": overall_null_counts.get(feat, 0),
            "null_percentage": round((overall_null_counts.get(feat, 0) / total_records) * 100, 4),
            "pos_inf_count": overall_pos_inf.get(feat, 0),
            "neg_inf_count": overall_neg_inf.get(feat, 0),
            "total_inf_count": overall_pos_inf.get(feat, 0) + overall_neg_inf.get(feat, 0),
        })
    df_features = pd.DataFrame(feature_summary)
    df_features.to_csv(reports_dir / "inspection_features_summary.csv", index=False)

    # Construct per-file summary table
    file_summary = []
    for rep in file_reports:
        file_summary.append({
            "file_name": rep["file_name"],
            "file_size_mb": rep["file_size_mb"],
            "records": rep["total_records"],
            "features": rep["total_columns"],
            "memory_mb": rep["memory_mb"],
            "num_classes": len(rep["class_distribution"]),
            "classes": ", ".join(rep["class_distribution"].keys())
        })
    df_files = pd.DataFrame(file_summary)
    df_files.to_csv(reports_dir / "inspection_per_file.csv", index=False)

    # Class distribution table
    class_dist_list = [
        {"class_label": k, "count": v, "percentage": round((v / total_records) * 100, 4)}
        for k, v in sorted(overall_class_distribution.items(), key=lambda x: x[1], reverse=True)
    ]
    df_classes = pd.DataFrame(class_dist_list)
    df_classes.to_csv(reports_dir / "inspection_class_distribution.csv", index=False)

    # Overall inspection report JSON
    inspection_report = {
        "summary": {
            "total_csv_files": len(csv_files),
            "total_records": total_records,
            "unique_records": total_records - total_duplicates_found,
            "exact_duplicate_records": total_duplicates_found,
            "duplicate_percentage": round((total_duplicates_found / total_records) * 100, 4),
            "total_raw_file_size_mb": round(total_file_size_mb, 2),
            "total_memory_consumption_mb": round(total_memory_mb, 2),
            "total_features": len(all_features),
            "target_column": target_col,
            "unique_classes_count": len(overall_class_distribution),
        },
        "class_distribution": overall_class_distribution,
        "files": file_reports,
        "features_with_nulls": {k: v for k, v in overall_null_counts.items() if v > 0},
        "features_with_infinities": {k: v for k, v in (overall_pos_inf | overall_neg_inf).items() if v > 0}
    }

    with open(reports_dir / "inspection_report.json", "w") as f:
        json.dump(inspection_report, f, indent=2)

    logger.info(f"Inspection complete. Reports saved in {reports_dir}")
    return inspection_report


if __name__ == "__main__":
    inspect_dataset()
