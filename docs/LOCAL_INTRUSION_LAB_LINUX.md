# Sentinel local intrusion demonstration (Linux, no VMs)

This lab runs entirely on the same Linux laptop. It has two independent tracks:
1. **Live local traffic capture**: generates HTTP requests and bounded connection probes to `127.0.0.1` and records a PCAP on the loopback interface.
2. **NIDS model demonstration**: scores actual labelled records from the CICIDS2017 sample already bundled with this repository.

These tracks are intentionally separate. The local PCAP is not automatically converted into CICIDS2017-compatible flow features, and it is not directly accepted by the NIDS model.

## 1. Install system capture tool

On Debian/Ubuntu:
```bash
sudo apt update
sudo apt install -y tcpdump wireshark
```
Wireshark is optional; tcpdump is required for capture. If prompted about non-superusers capturing packets, the safest simple option for this lab is to run the capture script with sudo permission when prompted.

## 2. Start Sentinel

From the `SentinelModular` project directory:
```bash
./start_local.sh
```
Open `http://localhost:8501`.

## 3. Track A — generate and capture live localhost traffic

Open another terminal in the same project directory:
```bash
sudo -v
source .venv/bin/activate
python scripts/local_intrusion_lab.py capture
```
The script:
- starts a temporary HTTP server bound only to `127.0.0.1:8765`;
- makes eight HTTP GET requests to that server;
- makes 20 bounded TCP connection attempts to `127.0.0.1` ports 8750–8769;
- captures only traffic matching `host 127.0.0.1` on Linux loopback interface `lo`;
- shuts down the server and capture process.

Output:
- `outputs/captures/sentinel_localhost_demo.pcap`
- `outputs/captures/sentinel_localhost_demo.json`

Inspect the capture:
```bash
wireshark outputs/captures/sentinel_localhost_demo.pcap
```
or:
```bash
tcpdump -nn -r outputs/captures/sentinel_localhost_demo.pcap
```

**Safety scope:** the script hard-codes localhost and does not accept a target IP or hostname. Do not modify it to scan public or third-party systems.

## 4. Track B — run the trained Sentinel NIDS model

In the activated project environment:
```bash
python scripts/local_intrusion_lab.py model-demo
```
This selects up to 10 BENIGN and 10 ATTACK rows from the repository's bundled `data/processed/cicids2017_sample_100k.csv`, removes the reference labels before inference, and scores the feature rows using the existing `LGBMClassifier` binary model. It saves:
- `outputs/demo/sentinel_cicids2017_demo_predictions.csv`
- `outputs/demo/sentinel_cicids2017_demo_report.html`

The output includes the model prediction and, separately, the sample's reference label and agreement indicator. This is a dataset-backed repeatable model demonstration, not a claim that the local PCAP was classified.

You can also use the Streamlit interface:
- Select **Local intrusion lab** in the sidebar for the commands and output locations.
- Select **Network intrusion detection** and upload `outputs/demo/sentinel_cicids2017_demo_predictions.csv` only if you want to re-score it. Prefer uploading the original feature CSV instead: `outputs/demo` predictions CSV includes extra prediction/reference columns, which the model ignores only if required feature columns are present.

## 5. Optional PCAP-to-flow integration

For a true packet-to-model pipeline, install and run a flow extractor such as CICFlowMeter on the PCAP, then verify that its output matches all 70 retained feature names and the exact preprocessing conventions used during CICIDS2017 training. A flow extractor's output may have different names, units, direction conventions, or statistics. Do not upload it to Sentinel until the schema and feature parity are validated.

Sentinel currently accepts feature CSVs; it does not automatically parse PCAP files or run CICFlowMeter. The PCAP is useful for showing live packet capture in Wireshark. The bundled CICIDS2017 sample is the reliable fallback for demonstrating the existing trained model.

## 6. Troubleshooting

- `tcpdump is not installed`: install it with `sudo apt install tcpdump`.
- `Permission denied`: run `sudo -v` first, then rerun the capture command from a terminal.
- No PCAP output: check that `tcpdump` can capture on `lo`.
- Missing model/scaler: confirm that `outputs/models/` contains the supplied model artefacts and run the script from the extracted project directory.
- Wrong Python environment: activate `.venv` created by `start_local.sh`.

## Presentation sequence

1. Show Sentinel running in the browser.
2. Run `capture` and open the PCAP in Wireshark; point out HTTP requests and localhost connection attempts.
3. Run `model-demo`; show BENIGN/ATTACK predictions and the generated report.
4. Explain that live capture and model scoring are two distinct tracks in this build. A future integration step is validated PCAP-to-CICFlowMeter-to-70-feature inference.
