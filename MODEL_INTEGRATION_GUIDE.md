# Sentinel model integration guide

## CICIDS2017 network model

Sentinel ships CICIDS2017 estimators, the fitted scaler, retained feature names, and label metadata under `outputs/`. Dataset benchmarks use the retained schema and preprocessing pipeline. Live packet capture produces Sentinel's own bidirectional flow summary; it does not currently reproduce CICFlowMeter semantics for all 70 training features. Do not enable learned CICIDS inference on this live flow schema until feature definitions, directionality, units, ordering, preprocessing, and reference predictions have passed parity checks.

For external compatible analysis, publish finalized feature records using the retained feature schema into the configured NIDS feed directory. Avoid changing a file after it is processed. Benchmark outputs and feature-feed predictions must be identified separately from direct packet-rule findings.

## CIC-MalMem2022 endpoint model

The bundled MalMem pipeline expects memory-dump-derived features and its fitted preprocessor. Ordinary process name, PID, CPU, memory-size, or network-connection metadata is not a substitute. Sentinel has no live memory acquisition/parser, so the model remains an offline dataset or compatible external-feature-feed model.

## Artifact trust

Joblib/pickle models can execute code while loading. Only load artifacts from a trusted source. Keep user-installed runtime models in the writable Sentinel data directory and verify their manifest, expected input schema, model task, and preprocessing contract before enabling inference.

Unlabeled observations are not training labels. Candidate training and promotion require trusted labels, leakage-safe holdout evaluation, shadow comparison, version registration, and rollback support; Sentinel does not automatically train on or promote from live traffic.
