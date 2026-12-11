# Research specification implementation status

This matrix maps the uploaded 31-page research specification to the current repository. It is intentionally conservative.

| Research component | Current implementation status |
|---|---|
| CICIDS2017 supervised baselines | Existing trained binary/multiclass models and 70-feature contract |
| SHAP / TreeSHAP | Existing model explanation functions and dashboard panels |
| Android-to-Linux traffic generation | Added mobile web controller with benign and bounded suspicious HTTP burst |
| Scapy packet capture | Added optional peer-filtered capture and PCAP output |
| Packet-to-CICIDS feature extraction | Not complete; 5-tuple summary is not the 70-feature schema |
| Online adaptation | Added River Hoeffding Adaptive Tree + ADWIN chronological replay script with configurable label delay |
| Drift interpretation | Drift events are explicitly statistical signals, not attack labels |
| Novelty detection | Added Isolation Forest benign-only fit and held-out evaluation script |
| CIC-MalMem-2022 malware | Separate train/score pipeline exists; real dataset/model must be supplied and validated |
| Phishing | Separate optional modality; not implemented in the current network-flow classifier |
| Temporal / cross-dataset validation | Experimental work remains; harmonization and chronological splits are required |
| Adversarial robustness / few-shot learning | Research experiments remain; not claimed as implemented |
| Explanation stability / fidelity | SHAP output exists; systematic stability/fidelity experiments remain |
| Automated response | Deferred; human-approved response should precede blocking |
| Edge/on-prem deployment measurements | Local prototype exists; full throughput, memory, CPU and end-to-end latency study remains |

## New experimental commands

River streaming replay:
```bash
python scripts/stream_replay.py --csv data/processed/cicids2017_sample_100k.csv --label Binary_Label --delay 25
```
This preserves input row order and simulates 25-sample label delay. It is offline replay, not a live online sensor.

Isolation Forest novelty baseline:
```bash
python scripts/novelty_demo.py --csv data/processed/cicids2017_sample_100k.csv --label Binary_Label
```
It fits only on benign training rows and evaluates on held-out benign plus attack records. Anomaly scores are not proof of maliciousness or zero-day detection.

For Android/Scapy instructions, see `ANDROID_LINUX_LIVE_DEMO.md`.
