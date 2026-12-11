# Sentinel enhanced research build

This package retains the supplied CICIDS2017 artifacts and separate CIC-MalMem-2022 training pipeline. Added: bundled TreeSHAP explanation charts for NIDS, SQLite prediction event/audit persistence, analyst case status workflow, and operations/security guidance.

## Install/run
`pip install -r requirements-platform.txt`
The desktop build bundles SHAP. On **Explainable AI**, choose a tree model and select **Explain bundled CICIDS sample** to draw global mean absolute SHAP importance and signed contribution charts for one record. No CSV is needed. After a binary NIDS benchmark, **Explain latest NIDS result** uses the most recent batch. These charts explain the trained model output, not live-flow rules, and feature attribution is not causal proof.
`streamlit run app.py`

## Evidence boundaries
NIDS model benchmark files are retained from the source repository and are not independently re-trained in this packaging step. CIC-MalMem-2022 dataset/model was absent; train it with `python scripts/train_malware.py --csv <dataset.csv> --target Category`. No malware performance claims are made until that training completes. SHAP support is wired into NIDS tree models; explainability for the malware pipeline and non-tree NIDS models remains future work. This is a research prototype, not a production SOC platform.
