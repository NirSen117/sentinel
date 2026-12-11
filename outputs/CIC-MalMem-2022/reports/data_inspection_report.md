# CIC-MalMem-2022 Dataset Inspection and Audit Report

- **Primary File:** `Obfuscated-MalMem2022.csv`
- **Total Records:** 58,596
- **Total Columns:** 58
- **Predictor Features:** 55

## 1. Schema Validation and Integrity
- **Null / Missing Values:** 0
- **Infinite Values:** 0
- **Exact Duplicate Rows (All Columns):** 534
- **Feature-Only Duplicate Rows:** 569
- **Conflicting Labels Among Duplicates:** 0

## 2. Zero-Variance (Constant) Features
The following 3 features have zero variance (std = 0.0) across all records:
- `pslist.nprocs64bit` (constant value 0)
- `handles.nport` (constant value 0)
- `svcscan.interactive_process_services` (constant value 0)

## 3. Target Class Balance
### Binary Task (`Class`)
- **Benign:** 29,298 records (50.0%)
- **Malware:** 29,298 records (50.0%)

### Coarse Multiclass Categories
- **Benign:** 29,298 records
- **Spyware:** 10,020 records
- **Ransomware:** 9,791 records
- **Trojan:** 9,487 records

## 4. Leakage and Identifier Field Audit
- **Identifier Field Excluded:** `Filename`
- **Mechanism:** The Filename column explicitly encodes the target class and malware family (e.g., 'Ransomware-Ako-...', 'Spyware-Transponder-...', or 'Benign'). If included in feature sets, any model trivially memorizes the label with 100% artificial accuracy.
- **Malware Grouping:** 2906 unique malware executable sample IDs detected.
- **Split Strategy Implication:** Malware memory dumps originate from ~2,906 distinct executable samples, each generating ~10 dumps. Splits must group malware records by sample_id to prevent dump-level leakage across train/test. Conversely, benign records lack sample IDs ('Benign' only), necessitating stratified partitioning.
