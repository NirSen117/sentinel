# CIC-MalMem-2022 Baseline Model Benchmark Results

## 1. Summary Performance Metrics (Test Partition)

| Task | Model | Accuracy | Macro F1 | Weighted F1 | Macro Prec | Macro Rec | FPR | FNR | Train Time (s) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Binary | LogisticRegression | 0.9985 | 0.9985 | 0.9985 | 0.9985 | 0.9985 | 0.0011 | 0.0019 | 0.31 |
| Binary | RandomForest | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.0000 | 0.41 |
| Binary | LightGBM | 0.9998 | 0.9998 | 0.9998 | 0.9998 | 0.9998 | 0.0005 | 0.0000 | 0.34 |
| Multiclass | LogisticRegression | 0.7336 | 0.5978 | 0.7343 | 0.6079 | 0.6038 | 0.0793 | 0.3962 | 8.69 |
| Multiclass | RandomForest | 0.8413 | 0.7587 | 0.8418 | 0.7598 | 0.7620 | 0.0473 | 0.2380 | 0.47 |
| Multiclass | LightGBM | 0.8584 | 0.7842 | 0.8584 | 0.7837 | 0.7850 | 0.0424 | 0.2150 | 0.89 |

## 2. Per-Class Precision, Recall, and F1

| Task | Model | Class | Precision | Recall | F1-Score | Support |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Binary | LogisticRegression | Benign | 0.9982 | 0.9989 | 0.9985 | 4385 |
| Binary | LogisticRegression | Malware | 0.9988 | 0.9981 | 0.9985 | 4309 |
| Binary | RandomForest | Benign | 1.0000 | 1.0000 | 1.0000 | 4385 |
| Binary | RandomForest | Malware | 1.0000 | 1.0000 | 1.0000 | 4309 |
| Binary | LightGBM | Benign | 1.0000 | 0.9995 | 0.9998 | 4385 |
| Binary | LightGBM | Malware | 0.9995 | 1.0000 | 0.9998 | 4309 |
| Multiclass | LogisticRegression | Benign | 1.0000 | 0.9989 | 0.9994 | 4385 |
| Multiclass | LogisticRegression | Ransomware | 0.4497 | 0.4180 | 0.4333 | 1507 |
| Multiclass | LogisticRegression | Spyware | 0.5909 | 0.4225 | 0.4927 | 1600 |
| Multiclass | LogisticRegression | Trojan | 0.3912 | 0.5757 | 0.4658 | 1202 |
| Multiclass | RandomForest | Benign | 1.0000 | 0.9995 | 0.9998 | 4385 |
| Multiclass | RandomForest | Ransomware | 0.6916 | 0.6264 | 0.6574 | 1507 |
| Multiclass | RandomForest | Spyware | 0.7520 | 0.6975 | 0.7237 | 1600 |
| Multiclass | RandomForest | Trojan | 0.5958 | 0.7246 | 0.6539 | 1202 |
| Multiclass | LightGBM | Benign | 1.0000 | 0.9998 | 0.9999 | 4385 |
| Multiclass | LightGBM | Ransomware | 0.7123 | 0.6768 | 0.6941 | 1507 |
| Multiclass | LightGBM | Spyware | 0.7435 | 0.7538 | 0.7486 | 1600 |
| Multiclass | LightGBM | Trojan | 0.6791 | 0.7097 | 0.6941 | 1202 |

## 3. Class Balance and Methodological Guardrails
- **Binary Task Balance:** Perfectly balanced (50% Benign, 50% Malware in training and testing). Unlike network traffic datasets (e.g. CICIDS2017) where Benign traffic exceeds 80%, high accuracy here is not an artifact of majority-class guessing.
- **Multiclass Task Balance:** Benign constitutes 50% of records, while Spyware, Ransomware, and Trojans each represent ~16.7%. Macro F1 weights all classes equally to ensure minority malware subtypes are assessed accurately.
- **Generalization Guardrails:** Laboratory memory forensics dumps and high accuracy on known obfuscated variants do NOT imply production readiness, zero-day detection capability, or universal defense against novel unobserved packing or kernel rootkit techniques.
