# CIC-MalMem-2022 Preprocessing and Partitioning Audit Report

## 1. Data Cleaning and Schema Normalization
- **Raw Record Count:** 58,596
- **Clean Record Count:** 58,027
- **Exact Duplicates Removed:** 569
- **Initial Features:** 55
- **Constant Features Dropped (3):** ['pslist.nprocs64bit', 'handles.nport', 'svcscan.interactive_process_services']
- **Active Model Predictors:** 52
- **Scaler Applied:** `StandardScaler` (fit strictly on training set)

## 2. Leakage Prevention and Identifier Audit
- **Excluded Fields:** `['Filename']`
- **Leakage Vulnerability:** Filename contains sample hashes and malware class names (e.g. 'Ransomware-Ako-...'). Excluding Filename prevents 100% artificial accuracy and target memorization.

## 3. Partitioning Strategy and Integrity Verification
- **Strategy:** Group-aware on Malware (by sample_id) + Stratified random on Benign
- **Train Partition:** 40,609 rows (20,461 Benign, 20,148 Malware, 2,034 unique malware samples)
- **Validation Partition:** 8,724 rows (4,385 Benign, 4,339 Malware, 436 unique malware samples)
- **Test Partition:** 8,694 rows (4,385 Benign, 4,309 Malware, 436 unique malware samples)

### Overlap Verification (Malware Sample Groups)
- **Train ∩ Validation Overlap:** 0 (Zero Leakage)
- **Train ∩ Test Overlap:** 0 (Zero Leakage)
- **Validation ∩ Test Overlap:** 0 (Zero Leakage)

### Benign Identifier Limitation
Benign memory records lack executable/session identifiers in the official dataset tables. All 29,298 benign rows have Filename='Benign'. Grouping on benign sample IDs is therefore impossible without external session logs, so stratified random sampling is used for benign records.
