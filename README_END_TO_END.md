# Sentinel — End-to-end build and operator guide

Sentinel is a modular research platform: CICIDS2017 network-flow intrusion detection and CIC-MalMem-2022 memory-feature malware classification remain separate pipelines, joined by an operator workspace, event store, reporting and API layer.

## Capabilities included
- NIDS binary and 15-class inference using the supplied trained CICIDS2017 models and retained 70-feature contract.
- Malware model training from a user-supplied CIC-MalMem-2022 CSV, preprocessing fitted inside a scikit-learn Pipeline, stratified holdout evaluation where class counts permit, saved model and metadata, and inference.
- SHAP TreeExplainer support for tree NIDS estimators and pipeline-aware malware tree estimators.
- Prediction event persistence, analyst status updates, audit entries, data-quality checks, PSI drift screening, CSV prediction export, HTML/JSON investigation report writer, Streamlit operator UI, FastAPI inference endpoints and CLI.
- Native PySide6 desktop UI with bundled CICIDS2017/MalMem datasets and authorized Scapy packet capture page.
- Docker Compose for repeatable local/private-server packaging.

## Quick start (Python 3.12 recommended)
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements-platform.txt
pip install -r requirements-explainability.txt
./start_local.sh  # Linux/macOS\n# Windows: double-click start_local.bat
```

## NIDS inference
In the desktop UI, the bundled CICIDS2017 labeled 100k sample is selected by default; click **Process local dataset** for binary or multiclass scoring and local reference-label metrics. You can also choose an external CSV. NIDS CSVs must include the 70 retained CICIDS2017 feature columns, in any column order:
```bash
python scripts/sentinel.py quality path/to/flows.csv
python scripts/sentinel.py nids path/to/flows.csv --task binary --model LGBMClassifier
python scripts/sentinel.py nids path/to/flows.csv --task multiclass --model XGBClassifier
```
The input must contain the original numeric flow features. The application applies the saved scaler and model.

## Malware workflow
Download CIC-MalMem-2022 from its official source and use its labelled CSV:
```bash
python scripts/sentinel.py train-malware path/to/Obfuscated-MalMem2022.csv --target Category --model ExtraTrees
python scripts/sentinel.py malware path/to/unlabelled_feature_rows.csv
```
Check the dataset's actual target column before specifying it. The training pipeline records the split, class-wise report, confusion matrix and macro metrics. Do not report synthetic or unverified scores as CIC-MalMem results.

## SHAP
In the UI, run a prediction then open its SHAP panel. NIDS explanations use the same scaled features passed to the model. Malware explanations transform input through the fitted preprocessing stage before explaining the tree classifier. For multiclass, choose the class index to explain. SHAP explains model output attribution, not causation.

## REST API
```bash
uvicorn api:app --host 127.0.0.1 --port 8000
```
Endpoints: `GET /health`, `GET /modules`, `POST /predict/nids`, `POST /predict/malware`. The API is intentionally not exposed publicly by default. Put it behind TLS, authentication, authorization, upload-size limits and rate limits before remote access.

## Live network operation — explicit boundary
The desktop UI can capture authorized packets on a selected Scapy interface, display packet/byte counts and five-tuple endpoints, and save a PCAP. Capture requires Npcap on Windows and suitable operator privileges. This is packet monitoring only: it does not run Zeek/CICFlowMeter, collect endpoint memory, or turn packets into model verdicts. The existing supervised NIDS model requires the 70 CICIDS2017 flow features. Until a PCAP-to-feature pipeline is implemented and validated for feature names, units, direction, and statistics, captured traffic must not be passed to that model. The labeled bundled CICIDS dataset is available for local supervised inference. Endpoint memory acquisition remains a separate authorized collector producing the MalMem schema.

## Security and deployment checklist
- Use TLS, OIDC/SSO and RBAC; the included local prototype does not implement multi-user identity.
- Restrict uploaded file size, row count, columns, time and memory use.
- Restrict access to SQLite database and model artifacts. Only load trusted joblib files.
- Add tenant isolation, durable database, backup, retention, alert deduplication and SIEM integration before enterprise use.
- Validate on temporally separated and external datasets, calibrate confidence, measure throughput and false-positive burden, and monitor drift.
- Treat outputs as analyst leads, not automatic proof of malicious activity.

## Tests
```bash
pip install pytest
pytest -q
python -m compileall -q app.py api.py src scripts
```\n
\n## One-click launchers\nSee [LAUNCHING_SENTINEL.md](LAUNCHING_SENTINEL.md). `start_local.sh` and `start_local.bat` create/use `.venv`, install both `requirements-platform.txt` and `requirements-explainability.txt`, and launch the UI.\n\n\n## Linux local intrusion demonstration\nSee [docs/LOCAL_INTRUSION_LAB_LINUX.md](docs/LOCAL_INTRUSION_LAB_LINUX.md). Run `python scripts/local_intrusion_lab.py capture` for localhost-only PCAP capture and `python scripts/local_intrusion_lab.py model-demo` for repeatable inference on the bundled CICIDS2017 sample. These are separate tracks; PCAP-to-feature extraction is not automated in this release.\n

## Android phone + Linux live traffic lab
See [docs/ANDROID_LINUX_LIVE_DEMO.md](docs/ANDROID_LINUX_LIVE_DEMO.md). Run `python scripts/mobile_lab.py serve` on Linux, open the laptop's private LAN URL on Android Chrome, and capture the phone traffic with the optional Scapy command. The PCAP-derived 5-tuple summary is not model input; use CICIDS2017 sample inference separately until feature parity is validated.
