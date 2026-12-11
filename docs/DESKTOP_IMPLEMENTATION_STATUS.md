# Sentinel desktop implementation status

Updated 2026-12-11. This status separates repository evidence from planned or environment-dependent work.

## Baseline inventory

- Existing CICIDS2017 binary and multiclass model artifacts, fitted scalers, label mapping, and retained 70-feature list are present under `outputs/`.
- The authoritative CICIDS source is `C:\Users\Niran\Desktop\Project\CICIDS2017-Analysis`; it contains raw CSVs, cleaned Parquet, sampled data, train/validation/test indices, scaled X arrays, labels, reports, scalers, and trained models. Sentinel's matching LightGBM binary model was verified byte-identical by SHA-256.
- Independent CIC-MalMem-2022 schema, fitted preprocessor, binary/multiclass model artifacts, metrics, and a raw CSV are present under `data/` and `outputs/`.
- Existing Python modules provide inference, model training, SHAP explanation helpers, SQLite event persistence, reporting, drift replay, novelty evaluation, and optional Scapy lab scripts.
- The previous executable launcher defaulted to a Streamlit process and opened a browser app window. The previous PyInstaller spec bundled web dependencies.
- PySide6 is installed in the inspected environment. A Windows folder build succeeds; the final UI launches from `dist/Sentinel/Sentinel.exe` and contains the two bundled labeled datasets. The intermediate `build/Sentinel/Sentinel.exe` is incomplete and must not be launched.

## Implementation plan and progress

| Stage | Scope | Status |
|---|---|---|
| 1 | Inventory code, models, schemas, documentation, and gaps | Complete |
| 2 | PySide6 native shell, navigation, dark theme, worker-thread inference | Implemented; native window startup verified |
| 3 | Live NIDS and offline benchmark | Live NIC flows now pass through bounded flow-rate and destination-port fan-out rules with evidence persisted in event history. A separate finalized-file feed accepts CICIDS 70-feature rows; bundled data remains an offline benchmark. |
| 4 | Independent MalMem live feature-feed scoring and offline benchmark | Live feed folder watch implemented for finalized files matching the independent MalMem feature schema; an authorized memory-feature collector is not included. Bundled dataset remains an offline benchmark. |
| 5 | Local SHAP explanations and charts | Explainable AI page plots bundled CICIDS model importance and one record's signed contributions; latest binary NIDS results can also be explained. SHAP is bundled. |
| 6 | V1.1 live bidirectional flow engine and concept drift | Integrated in the native Live Network Monitoring page; actual capture requires Npcap/permissions. Flow telemetry and Page-Hinkley drift run without a supervised live classifier until a schema-compatible artifact is supplied. |
| 7 | SQLite event history and report generation | Partial; history and latest-batch reports work, filtering/status editing incomplete |
| 8 | Remove web dependency from normal desktop launch | Implemented; legacy web modes remain optional |
| 9 | Windows folder build, version metadata, icon, dependency manifest | Implemented; Windows build succeeds and final distribution starts |
| 10 | Tests, Windows smoke test, prediction parity, limitations | 29 tests pass; full local dataset inference succeeds; integrated Windows package starts with Python runtime and live engine bundled; real NIC capture and packaged prediction parity pending |

## Feature status

### Implemented in the repository

- CICIDS2017 inference with 70 ordered features, saved StandardScaler, binary/multiclass classifiers, CSV input, confidence where available, and CSV export.
- Separate CIC-MalMem-2022 trained inference artifacts and preprocessing schema; CSV inference and export.
- Bundled TreeSHAP charts for balanced CICIDS sample explanations and latest compatible binary NIDS inference; the helper also supports transformed MalMem features.
- SQLite prediction history, audit records, and HTML/JSON report writer.
- Offline River prequential replay script and Isolation Forest novelty evaluation.
- Scapy Android/Linux and localhost lab scripts that save PCAP and basic summaries.
- The packaged desktop build includes the CICIDS2017 labeled 100k sample and CIC-MalMem-2022 labeled raw CSV; inference pages select them by default and report labeled-dataset metrics.
- Live monitoring UI has bounded PCAP capture and a separate V1.1 flow engine with bidirectional flow extraction, drift telemetry, and strict manifest-based model compatibility. A real capture has not been run; Npcap and suitable permissions are required.
- The live flow engine applies streaming high-flow-rate and destination-port fan-out rules to completed NIC flows. Rule findings are stored as behavioral evidence with no fabricated model confidence. Actual NIC capture remains to be verified.

### Requires refactoring or remains incomplete

- Live packet/session history is not yet persisted to SQLite; the active capture table and PCAP are available per session.
- SQLite event page displays and sorts history; event status changes and advanced filtering are not exposed.
- Several research pages describe existing workflows rather than embedding a complete operator workflow.
- Dataset evaluation reports and confusion matrix visualization are not exposed in the native GUI.
- SHAP is a required part of the Windows desktop build; the Explainable AI page draws charts using the bundled runtime and sample data.
- V1.1 live flow monitoring does not yet have a compatible CICIDS live model because its feature extractor differs from the training pipeline; behavioral rules and drift monitoring are available independently.

### Cannot be claimed without additional work or validation

- Verified PCAP-to-CICIDS 70-feature extraction and learned-model inference on captured traffic. Live flow analysis provides telemetry, explicit behavioral-rule findings, and drift until feature parity is verified.
- Production-grade model efficacy, zero-day detection, or automatic blocking.
- Same-record prediction parity through the packaged executable (source-level binary/multiclass smoke tests pass).
- Malware performance on arbitrary third-party data; metrics apply only to supplied data/model evaluation.

## Preservation and data boundaries

No existing model, dataset, schema, or research module was deleted or replaced. Desktop inference delegates to `src.platform_inference` and `src.malware_pipeline`. The native launcher is a separate entry path; explicit legacy UI/API modes remain available for compatibility.
