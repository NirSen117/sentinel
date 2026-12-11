# Explainability and operations

## SHAP explanations
Install with `pip install -r requirements-explainability.txt`. The adapter uses TreeExplainer on the exact matrix consumed by the estimator. NIDS explanations must use the 70 retained CICIDS2017 features in recorded order after the saved StandardScaler transform. Multiclass explanations require a class index. Global importance is mean absolute SHAP; local explanations show signed contributions. SHAP values explain model output and are not causal evidence. Unsupported model/version combinations must be reported, not replaced with invented explanations.

## Event and audit store
`src/event_store.py` persists prediction events and status changes in SQLite at `data/sentinel_events.db`. This is a single-instance research store, not a high-availability or multi-tenant enterprise event platform.

## Operational pipeline
1. Import authorized flow records from CICFlowMeter/Zeek exports mapped to the retained schema.
2. Validate schema and numeric values.
3. Run NIDS or malware inference independently.
4. Persist prediction metadata and analyst review state.
5. Export records for analyst review or a separately configured SIEM.

No raw packet capture, endpoint memory acquisition, malware execution, automatic blocking or SIEM connector is implemented. A live sensor requires authorization, flow aggregation, buffering, backpressure, clock synchronization, access controls and retention policies.

## Enterprise hardening
Before multi-user deployment add TLS, OIDC/SSO, RBAC, tenant isolation, upload limits, rate limits, timeouts, non-root execution, secrets management, backups, audit export, patching and vulnerability scanning. Validate calibration, false-positive rates, drift, throughput and independent datasets. Only load trusted joblib artifacts because they use pickle-based serialization.
