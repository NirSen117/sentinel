# Android phone + Linux laptop live demonstration

This module implements a phone-to-laptop demonstration without virtual machines.

## Architecture and scope

- Android Chrome opens a mobile-friendly page served by the Linux laptop.
- The **Send benign traffic** control sends six ordinary HTTP requests from the phone.
- The **Simulate suspicious request burst** control sends 24 rapid HTTP requests from the phone.
- Scapy on Linux can capture packets from the phone's private LAN IP and save a PCAP.
- A small 5-tuple packet summary is also exported.

Important research boundary:
- These are real packets sent by the Android device, but the browser's burst is a controlled traffic-pattern simulation, not a real exploit or a raw forged attack packet.
- The packet summary is not the 70-feature CICIDS2017 schema. It must not be sent to the trained CICIDS2017 model.
- The existing supervised model is still demonstrated separately with CICIDS2017 feature records.
- The project document specifies CICFlowMeter/Zeek/Scapy as telemetry options. Full parity with the original CICFlowMeter feature definitions is a separate validation task.

## 1. Install optional live dependencies on Ubuntu

Activate the existing project environment first:
```bash
source .venv/bin/activate
python -m pip install -r requirements-live.txt
```
If Scapy capture requires OS libraries:
```bash
sudo apt update
sudo apt install -y libpcap-dev
```

## 2. Find the laptop's Wi-Fi interface and LAN IP

```bash
ip -br addr
ip route
```
Typical interface names include `wlan0`, `wlp2s0` or `wlp3s0`. Record:
- Wi-Fi interface, e.g. `wlp2s0`
- Laptop private IPv4, e.g. `192.168.1.10`

Find the phone's IP in Android Wi-Fi network details. Both devices must be on the same trusted Wi-Fi network. Guest Wi-Fi/client isolation can prevent communication.

## 3. Start the mobile controller on Linux

From the project directory:
```bash
source .venv/bin/activate
python scripts/mobile_lab.py serve --host 0.0.0.0 --port 8766
```
Allow the port only on the private network if the firewall is enabled:
```bash
sudo ufw allow from 192.168.1.0/24 to any port 8766 proto tcp
```
Replace the subnet with your actual LAN subnet. Do not expose/port-forward this service to the public internet.

On Android Chrome open:
```text
http://LAPTOP_PRIVATE_IP:8766/
```
Tap **Send benign traffic**, then **Simulate suspicious request burst**. The server records labelled simulation events in `outputs/mobile_lab/mobile_traffic_events.jsonl`.

## 4. Capture packets with Scapy

In another terminal, identify the phone IP and Wi-Fi interface, then run:
```bash
sudo .venv/bin/python scripts/mobile_lab.py capture --iface wlp2s0 --phone-ip 192.168.1.25 --duration 90
```
Change the interface and phone IP to your actual values. Start capture before tapping the phone buttons. Output:
- `outputs/mobile_lab/android_phone_capture.pcap`
- `outputs/mobile_lab/android_phone_capture.flow_summary.csv`

The flow summary contains packet counts and bytes by 5-tuple only. It is not CICFlowMeter-compatible model input.

## 5. Optional Android Termux TCP-connect pattern

Install Termux from its official F-Droid/GitHub distribution. Copy `scripts/android_termux_probe.py` to the phone, then:
```bash
pkg update
pkg install python
python android_termux_probe.py --target LAPTOP_PRIVATE_IP
```
This attempts connections to a fixed, small allowlist of common ports on the specified private IPv4 target. It does not send raw IP packets and does not exploit services. Run only against your own laptop.

## 6. Demonstrate the existing trained model separately

```bash
source .venv/bin/activate
python scripts/local_intrusion_lab.py model-demo
```
This uses the bundled CICIDS2017 sample and the existing LightGBM model. It is a reproducible dataset-backed ML demonstration, not a prediction on the Android PCAP.

## 7. Relation to the research methodology

The uploaded research specification defines:
- CICIDS2017 supervised baselines and leakage-conscious evaluation;
- TreeSHAP local/global explanations;
- streaming adaptation with ADWIN and online learners;
- anomaly scoring for held-out attack families;
- temporal/cross-dataset/adversarial evaluation;
- separate CIC-MalMem-2022 malware and optional phishing modalities.

This update adds the Android traffic source and Scapy capture foundation plus a River ADWIN adapter. It does not yet claim a complete online Hoeffding Adaptive Tree pipeline, validated CICFlowMeter 70-feature conversion, cross-dataset validation, or production-grade edge deployment. Those require separate implementation and experiments.
