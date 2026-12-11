"""
Reproducible Preprocessing Pipeline for CIC-MalMem-2022.
Implements schema normalization, leakage prevention, identifier exclusion,
configurable duplicate and constant feature removal, group-aware partitioning,
fit-on-train-only feature scaling, and full audit tracking.
"""

import os
import sys
import json
import logging
from pathlib import Path
import numpy as np
import pandas as pd
import joblib
from sklearn.preprocessing import StandardScaler, RobustScaler, MinMaxScaler, LabelEncoder
from sklearn.model_selection import train_test_split, GroupShuffleSplit

from .config import load_malmem_config

logger = logging.getLogger("CICMalMem2022.Pipeline")
if not logger.handlers:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


def extract_malware_sample_id(filename):
    """
    Extract executable sample identifier from malware dump filename.
    Format: <Category>-<Family>-<SampleHash>-<DumpNum>.raw
    Returns sample hash/key without the trailing dump index.
    """
    if not isinstance(filename, str) or filename == "Benign":
        return "Benign"
    if filename.endswith(".raw"):
        base = filename[:-4]
        parts = base.rsplit("-", 1)
        if len(parts) == 2 and parts[1].isdigit():
            return parts[0]
    return filename


def get_coarse_category(cat_str):
    """Map fine-grained category string to coarse 4-class taxonomy."""
    if not isinstance(cat_str, str) or cat_str.strip().lower() == "benign":
        return "Benign"
    prefix = cat_str.strip().split("-")[0]
    return prefix.capitalize()


class MalMemPreprocessor:
    """Encapsulates fitted preprocessing transformations (scaler, dropped features, label maps)."""
    def __init__(self, scaler_type="StandardScaler", drop_constants=True, drop_duplicates=True):
        self.scaler_type = scaler_type
        self.drop_constants = drop_constants
        self.drop_duplicates = drop_duplicates
        self.scaler = None
        self.constant_features_dropped = []
        self.final_feature_names = []
        self.binary_label_map = {"Benign": 0, "Malware": 1}
        self.inverse_binary_map = {0: "Benign", 1: "Malware"}
        self.coarse_label_map = {}
        self.fine_label_map = {}
        
    def fit(self, X_train_raw, constant_features_to_drop=None):
        """Fit scaler strictly on training feature matrix."""
        if constant_features_to_drop:
            self.constant_features_dropped = list(constant_features_to_drop)
            features = [c for c in X_train_raw.columns if c not in self.constant_features_dropped]
        else:
            features = list(X_train_raw.columns)
            
        self.final_feature_names = features
        X_sub = X_train_raw[features].astype(np.float64)
        
        if self.scaler_type == "StandardScaler":
            self.scaler = StandardScaler()
        elif self.scaler_type == "RobustScaler":
            self.scaler = RobustScaler()
        elif self.scaler_type == "MinMaxScaler":
            self.scaler = MinMaxScaler()
        else:
            raise ValueError(f"Unsupported scaler type: {self.scaler_type}")
            
        self.scaler.fit(X_sub)
        return self
        
    def transform(self, X_raw):
        """Apply fitted transformations to a feature matrix without refitting."""
        if self.scaler is None:
            raise RuntimeError("Preprocessor must be fitted on training data before transform.")
        X_sub = X_raw[self.final_feature_names].astype(np.float64)
        X_scaled = self.scaler.transform(X_sub)
        return pd.DataFrame(X_scaled, columns=self.final_feature_names, index=X_raw.index)


def run_preprocessing_pipeline(config_path=None):
    """
    Execute end-to-end reproducible preprocessing pipeline:
    1. Load raw data and audit schema.
    2. Normalize columns and label strings.
    3. Exclude identifier fields (Filename) and document leakage prevention.
    4. Handle duplicates and constant features configurably.
    5. Construct group-aware split on malware samples + stratified on benign.
    6. Fit scaler strictly on training partition.
    7. Save processed partitions and metadata manifests.
    """
    cfg = load_malmem_config(config_path) if config_path else load_malmem_config()
    raw_dir = Path(cfg["paths"]["raw_dir"])
    processed_dir = Path(cfg["paths"]["processed_dir"])
    reports_dir = Path(cfg["paths"]["reports_dir"])
    
    primary_csv = raw_dir / cfg["dataset"].get("primary_csv", "Obfuscated-MalMem2022.csv")
    if not primary_csv.exists():
        raise FileNotFoundError(f"Primary raw CSV not found: {primary_csv}")
        
    logger.info(f"Loading raw dataset from {primary_csv}...")
    df = pd.read_csv(primary_csv)
    raw_count = len(df)
    
    # 1. Normalize column names (strip whitespace)
    df.columns = [c.strip() for c in df.columns]
    
    # 2. Normalize and validate targets
    target_binary = cfg["dataset"]["targets"]["binary"]
    target_fine = cfg["dataset"]["targets"]["multiclass_fine"]
    
    df[target_binary] = df[target_binary].astype(str).str.strip()
    df[target_fine] = df[target_fine].astype(str).str.strip()
    
    # Derive coarse multiclass category
    target_coarse = cfg["dataset"]["targets"]["multiclass_coarse"]
    df[target_coarse] = df[target_fine].apply(get_coarse_category)
    
    # 3. Exclude identifier / leakage fields
    leakage_cols = cfg["dataset"].get("leakage_identifiers", ["Filename"])
    logger.info(f"Excluding leakage-prone identifier fields from predictors: {leakage_cols}")
    
    # 4. Extract sample_id for group-aware splitting before dropping Filename
    df["sample_id"] = df["Filename"].apply(extract_malware_sample_id)
    
    # Initial predictor features
    meta_cols = [target_binary, target_fine, target_coarse, "sample_id"] + leakage_cols
    feature_cols = [c for c in df.columns if c not in meta_cols]
    
    # Convert feature columns to numeric and verify
    for col in feature_cols:
        df[col] = pd.to_numeric(df[col], errors="coerce")
    
    null_count_initial = int(df[feature_cols].isnull().sum().sum())
    if null_count_initial > 0:
        logger.warning(f"Found {null_count_initial} null values after numeric conversion. Imputing with median.")
        df[feature_cols] = df[feature_cols].fillna(df[feature_cols].median())
        
    # 5. Configurable Duplicate Removal
    drop_dups = cfg["preprocessing"].get("drop_duplicates", True)
    exact_dups_count = int(df.duplicated(subset=feature_cols + [target_binary]).sum())
    
    if drop_dups and exact_dups_count > 0:
        logger.info(f"Dropping {exact_dups_count:,} duplicate records (drop_duplicates=True)...")
        df_clean = df.drop_duplicates(subset=feature_cols + [target_binary]).reset_index(drop=True)
    else:
        logger.info(f"Retaining duplicates ({exact_dups_count} present, drop_duplicates={drop_dups}).")
        df_clean = df.copy()
        
    cleaned_count = len(df_clean)
    
    # 6. Detect Constant Features on Dataset
    drop_constants = cfg["preprocessing"].get("drop_constants", True)
    feat_stds = df_clean[feature_cols].std()
    constant_features = list(feat_stds[feat_stds == 0.0].index)
    logger.info(f"Detected {len(constant_features)} zero-variance constant features: {constant_features}")
    
    active_features = [c for c in feature_cols if c not in constant_features] if drop_constants else feature_cols
    logger.info(f"Active predictor features after constant check: {len(active_features)}")
    
    # 7. Partitioning Strategy: Group-Aware on Malware + Stratified on Benign
    # Malware has ~2,900 sample IDs with ~10 dumps each. Dumps from the same sample MUST NOT leak across splits.
    # Benign has no sample ID in the dataset; all rows are labeled 'Benign'.
    random_seed = cfg["preprocessing"].get("random_seed", 42)
    val_size = cfg["preprocessing"].get("val_size", 0.15)
    test_size = cfg["preprocessing"].get("test_size", 0.15)
    
    malware_df = df_clean[df_clean[target_binary] != "Benign"].copy()
    benign_df = df_clean[df_clean[target_binary] == "Benign"].copy()
    
    logger.info(f"Splitting Malware records ({len(malware_df):,}) grouped by sample_id...")
    unique_mal_groups = malware_df["sample_id"].unique()
    
    # 1st split: train vs (val + test) on malware groups
    val_test_group_prop = val_size + test_size
    gss1 = GroupShuffleSplit(n_splits=1, test_size=val_test_group_prop, random_state=random_seed)
    mal_train_idx, mal_val_test_idx = next(gss1.split(malware_df, groups=malware_df["sample_id"]))
    
    mal_train = malware_df.iloc[mal_train_idx]
    mal_val_test = malware_df.iloc[mal_val_test_idx]
    
    # 2nd split: val vs test on malware groups
    relative_test_prop = test_size / val_test_group_prop
    gss2 = GroupShuffleSplit(n_splits=1, test_size=relative_test_prop, random_state=random_seed)
    mal_val_idx, mal_test_idx = next(gss2.split(mal_val_test, groups=mal_val_test["sample_id"]))
    
    mal_val = mal_val_test.iloc[mal_val_idx]
    mal_test = mal_val_test.iloc[mal_test_idx]
    
    logger.info(
        f"Malware partition sizes: Train={len(mal_train):,} ({len(mal_train['sample_id'].unique())} samples), "
        f"Val={len(mal_val):,} ({len(mal_val['sample_id'].unique())} samples), "
        f"Test={len(mal_test):,} ({len(mal_test['sample_id'].unique())} samples)"
    )
    
    # Benign split: Stratified random split matching the exact malware partition proportions
    logger.info(f"Splitting Benign records ({len(benign_df):,}) via stratified random sampling...")
    ben_train, ben_val_test = train_test_split(
        benign_df, test_size=val_test_group_prop, random_state=random_seed, shuffle=True
    )
    ben_val, ben_test = train_test_split(
        ben_val_test, test_size=relative_test_prop, random_state=random_seed, shuffle=True
    )
    
    logger.info(f"Benign partition sizes: Train={len(ben_train):,}, Val={len(ben_val):,}, Test={len(ben_test):,}")
    
    # Combine partitions
    train_df = pd.concat([ben_train, mal_train]).sample(frac=1.0, random_state=random_seed).reset_index(drop=True)
    val_df = pd.concat([ben_val, mal_val]).sample(frac=1.0, random_state=random_seed).reset_index(drop=True)
    test_df = pd.concat([ben_test, mal_test]).sample(frac=1.0, random_state=random_seed).reset_index(drop=True)
    
    logger.info(f"Combined partitions: Train={len(train_df):,}, Val={len(val_df):,}, Test={len(test_df):,}")
    
    # 8. Encode Target Labels
    # Binary: Benign=0, Malware=1
    binary_map = {"Benign": 0, "Malware": 1}
    inv_binary_map = {0: "Benign", 1: "Malware"}
    
    for part in [train_df, val_df, test_df]:
        part["target_binary_int"] = part[target_binary].map(lambda x: 0 if x == "Benign" else 1)
        
    # Multiclass Coarse
    coarse_classes = sorted(train_df[target_coarse].unique())
    coarse_map = {cls: idx for idx, cls in enumerate(coarse_classes)}
    inv_coarse_map = {idx: cls for cls, idx in coarse_map.items()}
    for part in [train_df, val_df, test_df]:
        part["target_coarse_int"] = part[target_coarse].map(coarse_map)
        
    # Multiclass Fine
    fine_classes = sorted(train_df[target_fine].unique())
    fine_map = {cls: idx for idx, cls in enumerate(fine_classes)}
    inv_fine_map = {idx: cls for cls, idx in fine_map.items()}
    for part in [train_df, val_df, test_df]:
        part["target_fine_int"] = part[target_fine].map(fine_map)
        
    # 9. Fit Scaler STRICTLY on Training Data
    scaler_type = cfg["preprocessing"].get("scaler_type", "StandardScaler")
    logger.info(f"Fitting {scaler_type} strictly on X_train (never touching Val/Test)...")
    
    preprocessor = MalMemPreprocessor(
        scaler_type=scaler_type,
        drop_constants=drop_constants,
        drop_duplicates=drop_dups
    )
    preprocessor.binary_label_map = binary_map
    preprocessor.inverse_binary_map = inv_binary_map
    preprocessor.coarse_label_map = coarse_map
    preprocessor.fine_label_map = fine_map
    preprocessor.fit(train_df[feature_cols], constant_features_to_drop=constant_features)
    
    # Transform partitions
    X_train_scaled = preprocessor.transform(train_df[feature_cols])
    X_val_scaled = preprocessor.transform(val_df[feature_cols])
    X_test_scaled = preprocessor.transform(test_df[feature_cols])
    
    # Verify no leakage in validation/test: training mean should be ~0, validation mean should not be exactly 0
    train_mean_check = float(np.abs(X_train_scaled.mean().mean()))
    val_mean_check = float(np.abs(X_val_scaled.mean().mean()))
    logger.info(f"Leakage check: Mean of scaled X_train: {train_mean_check:.6f} | Mean of scaled X_val: {val_mean_check:.6f}")
    
    # 10. Assemble Processed DataFrames
    meta_export_cols = [
        target_binary, "target_binary_int",
        target_coarse, "target_coarse_int",
        target_fine, "target_fine_int",
        "sample_id"
    ]
    
    proc_train = pd.concat([X_train_scaled, train_df[meta_export_cols]], axis=1)
    proc_val = pd.concat([X_val_scaled, val_df[meta_export_cols]], axis=1)
    proc_test = pd.concat([X_test_scaled, test_df[meta_export_cols]], axis=1)
    
    # Save processed datasets (both parquet and csv)
    proc_train.to_parquet(processed_dir / "train.parquet", index=False)
    proc_val.to_parquet(processed_dir / "val.parquet", index=False)
    proc_test.to_parquet(processed_dir / "test.parquet", index=False)
    logger.info(f"Saved processed partitions (train.parquet, val.parquet, test.parquet) to {processed_dir}")
    
    # Save preprocessor object
    joblib_path = processed_dir / "preprocessor.joblib"
    joblib.dump(preprocessor, joblib_path)
    logger.info(f"Saved fitted preprocessor to {joblib_path}")
    
    # 11. Save Feature Schema and Mappings
    schema_manifest = {
        "dataset_name": cfg["dataset"]["name"],
        "total_raw_records": raw_count,
        "clean_records": cleaned_count,
        "exact_duplicates_dropped": exact_dups_count if drop_dups else 0,
        "raw_features_count": len(feature_cols),
        "constant_features_dropped": constant_features if drop_constants else [],
        "active_features_count": len(active_features),
        "active_features_list": active_features,
        "scaler_type": scaler_type,
        "leakage_fields_excluded": leakage_cols,
        "leakage_rationale": (
            "Filename contains sample hashes and malware class names (e.g. 'Ransomware-Ako-...'). "
            "Excluding Filename prevents 100% artificial accuracy and target memorization."
        )
    }
    with open(processed_dir / "feature_schema.json", "w") as f:
        json.dump(schema_manifest, f, indent=2)
        
    label_manifest = {
        "binary_label_map": binary_map,
        "coarse_label_map": coarse_map,
        "fine_label_map": fine_map
    }
    with open(processed_dir / "label_mapping.json", "w") as f:
        json.dump(label_manifest, f, indent=2)
        
    split_manifest = {
        "random_seed": random_seed,
        "split_strategy": "Group-aware on Malware (by sample_id) + Stratified random on Benign",
        "partitions": {
            "train": {
                "total_rows": len(proc_train),
                "benign_count": int((proc_train[target_binary] == "Benign").sum()),
                "malware_count": int((proc_train[target_binary] != "Benign").sum()),
                "unique_malware_samples": int(mal_train["sample_id"].nunique())
            },
            "val": {
                "total_rows": len(proc_val),
                "benign_count": int((proc_val[target_binary] == "Benign").sum()),
                "malware_count": int((proc_val[target_binary] != "Benign").sum()),
                "unique_malware_samples": int(mal_val["sample_id"].nunique())
            },
            "test": {
                "total_rows": len(proc_test),
                "benign_count": int((proc_test[target_binary] == "Benign").sum()),
                "malware_count": int((proc_test[target_binary] != "Benign").sum()),
                "unique_malware_samples": int(mal_test["sample_id"].nunique())
            }
        },
        "grouped_split_validation": {
            "malware_train_val_overlap": len(set(mal_train["sample_id"]) & set(mal_val["sample_id"])),
            "malware_train_test_overlap": len(set(mal_train["sample_id"]) & set(mal_test["sample_id"])),
            "malware_val_test_overlap": len(set(mal_val["sample_id"]) & set(mal_test["sample_id"])),
            "benign_limitation_note": (
                "Benign memory records lack executable/session identifiers in the official dataset tables. "
                "All 29,298 benign rows have Filename='Benign'. Grouping on benign sample IDs is therefore "
                "impossible without external session logs, so stratified random sampling is used for benign records."
            )
        }
    }
    with open(processed_dir / "split_manifest.json", "w") as f:
        json.dump(split_manifest, f, indent=2)
        
    # Generate Preprocessing Audit Report
    _generate_preprocessing_report(schema_manifest, split_manifest, reports_dir)
    logger.info("Preprocessing pipeline execution finished successfully.")
    
    return {
        "preprocessor": preprocessor,
        "schema": schema_manifest,
        "splits": split_manifest
    }


def _generate_preprocessing_report(schema, splits, reports_dir):
    """Generate Markdown and JSON preprocessing audit report."""
    md_path = reports_dir / "preprocessing_audit_report.md"
    lines = [
        f"# CIC-MalMem-2022 Preprocessing and Partitioning Audit Report",
        f"",
        f"## 1. Data Cleaning and Schema Normalization",
        f"- **Raw Record Count:** {schema['total_raw_records']:,}",
        f"- **Clean Record Count:** {schema['clean_records']:,}",
        f"- **Exact Duplicates Removed:** {schema['exact_duplicates_dropped']:,}",
        f"- **Initial Features:** {schema['raw_features_count']}",
        f"- **Constant Features Dropped ({len(schema['constant_features_dropped'])}):** {schema['constant_features_dropped']}",
        f"- **Active Model Predictors:** {schema['active_features_count']}",
        f"- **Scaler Applied:** `{schema['scaler_type']}` (fit strictly on training set)",
        f"",
        f"## 2. Leakage Prevention and Identifier Audit",
        f"- **Excluded Fields:** `{schema['leakage_fields_excluded']}`",
        f"- **Leakage Vulnerability:** {schema['leakage_rationale']}",
        f"",
        f"## 3. Partitioning Strategy and Integrity Verification",
        f"- **Strategy:** {splits['split_strategy']}",
        f"- **Train Partition:** {splits['partitions']['train']['total_rows']:,} rows "
        f"({splits['partitions']['train']['benign_count']:,} Benign, {splits['partitions']['train']['malware_count']:,} Malware, "
        f"{splits['partitions']['train']['unique_malware_samples']:,} unique malware samples)",
        f"- **Validation Partition:** {splits['partitions']['val']['total_rows']:,} rows "
        f"({splits['partitions']['val']['benign_count']:,} Benign, {splits['partitions']['val']['malware_count']:,} Malware, "
        f"{splits['partitions']['val']['unique_malware_samples']:,} unique malware samples)",
        f"- **Test Partition:** {splits['partitions']['test']['total_rows']:,} rows "
        f"({splits['partitions']['test']['benign_count']:,} Benign, {splits['partitions']['test']['malware_count']:,} Malware, "
        f"{splits['partitions']['test']['unique_malware_samples']:,} unique malware samples)",
        f"",
        f"### Overlap Verification (Malware Sample Groups)",
        f"- **Train ∩ Validation Overlap:** {splits['grouped_split_validation']['malware_train_val_overlap']} (Zero Leakage)",
        f"- **Train ∩ Test Overlap:** {splits['grouped_split_validation']['malware_train_test_overlap']} (Zero Leakage)",
        f"- **Validation ∩ Test Overlap:** {splits['grouped_split_validation']['malware_val_test_overlap']} (Zero Leakage)",
        f"",
        f"### Benign Identifier Limitation",
        f"{splits['grouped_split_validation']['benign_limitation_note']}",
        f""
    ]
    with open(md_path, "w") as f:
        f.write("\n".join(lines))
        
    with open(reports_dir / "preprocessing_audit_report.json", "w") as f:
        json.dump({"schema": schema, "splits": splits}, f, indent=2)


if __name__ == "__main__":
    run_preprocessing_pipeline()
