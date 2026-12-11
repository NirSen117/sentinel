# Sentinel architecture

## Native live monitoring path

```mermaid
flowchart LR
  NIC[Authorized host interface] --> CAP[Scapy / Npcap capture worker]
  CAP --> META[Metadata-only packet records]
  META --> FLOW[Bidirectional streaming FlowTracker]
  FLOW --> RULES[Rolling-window NIDS behavior rules]
  FLOW --> DRIFT[Page-Hinkley feature drift]
  FLOW -. when exact manifest is compatible .-> MODEL[Trusted model adapter]
  RULES --> EVENT[Local event history]
  MODEL --> EVENT
  DRIFT --> UI[Native PySide6 console]
  EVENT --> UI
  HOST[psutil process/socket telemetry] --> UI
  ANDROID[Token-protected phone HTTP test] --> EVENT
  DATA[Offline CICIDS / MalMem benchmarks] --> BENCH[Separate training-schema inference]
  BENCH --> SHAP[Bundled TreeSHAP explanation charts]
  BENCH --> EVENT
```

The capture worker does not read a dataset, and capture errors are surfaced. Payloads are not used by the flow extractor. An explicit bounded PCAP capture action is separate from the metadata-only flow monitor.

## Model boundaries

- CICIDS2017 uses the exact 70 retained training columns, fitted StandardScaler, class ordering, and label mapping recorded by the research pipeline at `C:\Users\Niran\Desktop\Project\CICIDS2017-Analysis`.
- CIC-MalMem-2022 uses an independent memory-feature schema and fitted preprocessing pipeline. Its models do not accept ordinary process metadata.
- Live flows use the custom schema in `docs/v1.1/FEATURE_SCHEMA.md`. It is not certified as a CICFlowMeter-compatible 70-feature extractor. The learned CICIDS models therefore remain on the benchmark/compatible feed path.
- The live behavioral detector is a transparent rolling-window rule engine. It reports rule IDs, counts, thresholds, and time windows; it does not return model confidence or a confirmed attack label.
- Drift signals indicate statistical distribution change, not maliciousness. Unlabelled data is not used for model training.

## Module responsibilities

| Component | Responsibility |
|---|---|
| `app/window.py` | PySide6 navigation, workers, live capture/flow controls, benchmark/SHAP views, events |
| `sentinel/capture/packet.py` | Convert Scapy packets into metadata-only packet values |
| `sentinel/capture/scapy_adapter.py` | Interface capture, worker lifecycle, capture errors |
| `sentinel/capture/flow.py` | Bounded bidirectional flow state and observed feature summaries |
| `sentinel/modules/nids.py` | Streaming flow-rate and destination-port fan-out rules plus optional compatible model inference |
| `sentinel/adaptive.py` | Page-Hinkley live flow-feature drift and trusted-label safeguards |
| `sentinel/models.py` | Trusted artifact loading, manifest and strict feature mapping |
| `src/platform_inference.py` | CICIDS feature order, fitted scaler and NIDS dataset/feed inference |
| `src/malware_pipeline.py` | Independent CIC-MalMem preprocessing/model inference |
| `src/explainability.py` | Selected-model explanations when SHAP supports the model/input |
| `src/event_store.py` | Desktop SQLite events/audit rows for research inference and live rules |
| `sentinel/event_store.py` | V1.1 core SQLite alerts for engine module findings |
| `src/mobile_controller.py` | Token-protected private-LAN phone traffic-rate test |

## Deployment status

The PySide6 desktop bundle exists under `dist/Sentinel`. Capture requires Npcap and appropriate authorization/privileges on Windows. The V1.1 headless CLI and Linux service/package still require integration and target-system verification. Installer state is tracked in `INSTALLER_STATUS.md`.
