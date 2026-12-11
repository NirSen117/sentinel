# Sentinel — Modular Cyber Defence Platform

A unified local/private-server UI for two separate ML detectors.

## Modules
- **NIDS:** existing CICIDS2017 binary and multiclass models; StandardScaler + 70 retained flow features.
- **Malware:** integrated pre-trained CIC-MalMem-2022 models (`LightGBM`, `RandomForest`, `LogisticRegression` for binary and 4-class `Benign`/`Ransomware`/`Spyware`/`Trojan` tasks; `StandardScaler` preprocessor + 52 active memory features), plus optional custom CSV training via `scripts/train_malware.py` or `run_malmem_pipeline.py`.

## Local setup
```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements-platform.txt
streamlit run app.py
```
UI: http://localhost:8501

Optional API:
```bash
uvicorn api:app --host 127.0.0.1 --port 8000
```

## Malware model training
```bash
python scripts/train_malware.py --csv data/raw/CIC-MalMem-2022.csv --target Category --model ExtraTrees
```
The target column is dataset-version dependent. Inspect the CSV and set the correct label field. The trainer saves a pipeline and holdout metrics under `outputs/`.

## Docker
```bash
docker compose up --build -d
```
The UI listens on 8501 and API on 8000. The example compose file is intended for a private network. Add TLS, authentication, RBAC, secrets management, audit logging and network restrictions before enterprise exposure.

## Existing research pipeline
The original CLI remains available:
```bash
python main.py --help
python main.py --all
```
Do not run `--all` unless the raw CICIDS2017 data is available and you intend to rebuild the pipeline.

## Scope boundaries
This version supports offline CSV inference. It does not capture live packets, execute malware, block traffic, or provide a production SOC workflow. See `AI_AGENT_HANDOFF.md` for the next steps and operating constraints.
