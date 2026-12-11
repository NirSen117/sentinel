# Sentinel technical audit and implementation plan

**Audit date:** 2026-12-11  
**Audited application:** `SentinelModular` in the current workspace. The user's research and training source of truth is `C:\Users\Niran\Desktop\Project\CICIDS2017-Analysis`; the reusable live-engine baseline is `Sentinel_V1.1.0`.

## User request and scope

The requested outcome is a real live-first Sentinel application, not a CSV-only NIDS front end or a disconnected prototype. This audit follows the supplied V1.1.0 development specification while keeping its requirements distinct from descriptive claims in older project documents. Existing data and artifacts were inspected before assuming their availability.

## Evidence-based audit

| Area | Repository evidence | Status / gap |
|---|---|---|
| Native desktop | `app/main.py`, `app/window.py`, PySide6 pages, Windows `dist/Sentinel/Sentinel.exe` | Implemented; native desktop launches. The top-level legacy Streamlit app/API remain in the repo but are not the desktop launch path. |
| Live packet capture | Scapy interface enumeration, `ScapyCaptureWorker`, Npcap instructions and operator authorization gate | Implemented in source; NIC capture itself has not been verified in this audit. Capture is environment/privilege dependent. |
| Live flow extraction | `sentinel/capture/packet.py`, `flow.py`, `engine.py`; bidirectional metadata-only flow windows and idle expiry | Implemented; custom 45-feature flow schema is not certified as CICFlowMeter parity. |
| CICIDS training/preprocessing source | `C:\Users\Niran\Desktop\Project\CICIDS2017-Analysis` contains the raw archive and eight raw CICIDS CSVs, cleaned 2.5M-row Parquet, 100k labeled sample, train/validation/test indices, scaled X arrays, y arrays, feature/report metadata, and model artifacts | Present at the corrected path. The in-app `SentinelModular` copy has the model/scaler/report artifacts and demo sample, but not the full multi-gigabyte preprocessing matrices. All 15 estimator/scaler files shipped in the app were SHA-256 compared and are byte-for-byte identical to the corresponding artifacts in the research repository. |
| Trained NIDS models | 12 CICIDS2017 binary/multiclass joblib estimators, three fitted scalers, retained feature list and label metadata in both `CICIDS2017-Analysis\outputs` and app `outputs/` | Available and used in dataset inference/SHAP. They are not compatible with the custom live-flow feature output without a verified 70-feature extractor and preprocessing parity. |
| Trained MalMem models | Six binary/multiclass artifacts under `outputs/CIC-MalMem-2022/models`, fitted preprocessor/schema, and raw/processed dataset files | Available and used in dataset inference/SHAP. These are memory-feature models, not ordinary process telemetry models. |
| Endpoint monitoring | psutil process/socket snapshots plus rule-based host/file checks | Partial. It is polling-based, platform-dependent, and does not collect CIC-MalMem memory-dump features. No compatible live endpoint classifier is configured. |
| Live feature feeds | Watcher consumes finalized NIDS 70-feature or MalMem schema CSV files | Functional for an external compatible producer, but it is file-fed batch inference, not native packet/endpoint feature extraction. It should not be the user's default live-NIDS route. |
| Android test | Private-LAN token-protected phone page sends real HTTP requests; server measures request rate and persists state transitions | Implemented as a bounded live receiver/rate-rule test. It does not create an exploit, label itself with a phone-provided class, or represent a CICIDS model result. |
| Explainability | SHAP helpers for supported tree models and chosen task/model/class; transformed MalMem features | Implemented for dataset/feature-feed inference where supported; not available for custom live flows without a compatible trained model. |
| Drift/adaptation | Page-Hinkley on live custom flow features; trusted-label guard API | Adaptive Detection now reads the live flow stream and no longer opens a CSV picker. It reports drift, not attacks; candidate holdout validation, model registry, promotion and rollback remain incomplete, and no autonomous model updates are claimed. |
| Unknown threat investigation | Session-local robust outlier monitor on live custom-flow statistics | Learns from the first 64 unlabeled flows in the capture session and emits sparse investigation leads afterward. It is not a trained attack classifier; the baseline may include unusual traffic and is not automatically labeled benign. |
| Alerts/storage | Local SQLite event history for classifier, host, file and Android rule events; separate V1.1 SQLite flow alert store | Partial. Event sources are not yet unified in one operator workflow and filters/retention are limited. |
| Headless server/service | Legacy API/CLI/build scripts and V1.1 CLI/systemd template | Partial and fragmented. The native desktop is verified; a complete supported headless deployment profile and target Linux service installation are not verified. |
| Plugins/modules | V1.1 module contract and local plugin manager | Foundation only. Plugin trust and lifecycle policy need hardening and broader tests. |
| Packaging | Windows PyInstaller folder build and Inno Setup configuration; Linux packaging scripts/config | Windows PyInstaller app and Inno Setup installer are generated; installer passed silent install/uninstall smoke test. Linux `.deb` and target Linux install/removal tests remain ungenerated/unverified. |
| Research experiments | Offline stream replay, novelty evaluation and reports | Partial. Controlled drift evaluation and static-vs-drift-vs-adaptation experiment suite with leakage controls/results are not complete. |
| Documentation | README, handoff, implementation matrices | Previously contradictory: old handoff calls the app CSV-only and says models/data absent; current build docs describe later desktop/live work. This audit corrects the source-of-truth docs and records the corrected CICIDS training path. |

## Development plan

1. Make live NIDS useful with genuine flow telemetry and explainable behavioral indicators while keeping learned-model and rule outputs distinct. **Implemented in this update:** bounded rolling-window flow-rate and destination-port fan-out rules emit evidence and persist in desktop event history.
2. Unify the live operator path so the desktop can start and stop authorized capture and show flows, rules, drift, and stored events without asking for a CSV.
3. Add audited live feature extraction or a separately trained live-flow model before enabling supervised CICIDS predictions on packets.
4. Keep endpoint process telemetry separate from MalMem memory features; implement a supported memory acquisition/parser only when its exact training semantics and OS permissions are available.
5. Expand drift detectors and add a guarded candidate/holdout/promotion/rollback lifecycle; never train on unlabeled traffic.
6. Consolidate alert persistence, module health, configuration, headless operation, and plugin trust boundaries.
7. Run automated and integration tests, then build installers only on their target OS and verify installation/removal there.

## Work started from this audit

The CICIDS training/preprocessing source was corrected by the user to `CICIDS2017-Analysis`. Its raw data, full cleaned/split/scaled preprocessing artifacts, and training outputs were confirmed present. All 15 app estimator/scaler artifacts were SHA-256 compared and match byte-for-byte. The full training matrices remain in the research source folder and are not copied into the app or desktop installer.

The live behavior detector operates on completed flows from the selected real NIC. It reports pattern candidates with observed counts and window details, not model confidence or confirmed attack labels. Its tests use isolated flow-record fixtures; runtime traffic still comes only from the selected live NIC. The live capture itself still requires a separate Npcap/interface/permission validation. Remaining work and validation limits are tracked above and in `INSTALLER_STATUS.md`.


## Release verification update

## Release verification update

The Windows installer dist/Sentinel-Setup-x64.exe was generated with Inno Setup 6, then installed and removed silently in a temporary staging directory. The project ZIP includes source, model/scaler artifacts, project data and documentation, and the generated Windows installer; ZIP CRC validation passed. Linux package generation remains blocked by the absence of a Linux/WSL environment on this host. Live packet capture still requires Npcap and an authorized interface test.

## V1.2.5 UI and live network observability update

The native PySide6 desktop shell (`app/theme.py`, `app/widgets.py`, `app/window.py`) was upgraded to a 15-page enterprise monitoring layout matching the charcoal/navy design reference. `sentinel/engine.py` and `sentinel/capture/flow.py` now emit real directional incoming/outgoing packet and byte metrics, flow protocol counts, average flow durations, suspicious flow counts, and capture error counters without synthetic traffic. Live Network Monitoring adds selectable 30s–1h graph windows, hover tooltips, non-blocking pause/resume, IP/protocol/port/suspicious flow filtering, volume sorting, pagination, individual flow feature inspection, local/remote endpoint communication mapping, and protocol distribution panels. Dedicated Endpoint Monitoring and Module Manager pages preserve all model-schema separation rules (`CICIDS2017` and `CIC-MalMem-2022` remain gated from raw live metadata).

## V1.2.5 capture error follow-up

The standalone PCAP capture worker no longer calls Scapy `AsyncSniffer.stop()` on Windows. It reads packets with bounded one-second `sniff()` calls and checks a thread-safe stop event between reads, which preserves user-requested PCAP recording without hitting Scapy's unsupported Windows layer-2 stop socket path. `LiveFlowEngineJob` now monitors the engine's terminal capture callback and closes the engine when the NIC worker exits unexpectedly. Overview threat KPIs now exclude offline `NIDS` benchmark predictions and `NIDS_LIVE_NOVELTY` leads; the 24-hour chart includes actual live rule hits, host/file detections, and drift in separate series. Added regression tests for both capture shutdown paths and these KPI boundaries.

## V1.2.6 runtime reliability update

The live-flow table now adds a completed flow even when a behavioral/novelty alert first created a stub entry, and `LiveFlowEngineJob` flushes summaries generated by `engine.close()`. Desktop jobs are strongly tracked until their `finished` signal; window shutdown stops timers and requests worker stops, waits for all job/capture/live-worker threads, and refuses closure if any worker remains active. PCAP packet rows are delivered in batches and the visible table is capped at 250 rows. In `sentinel/engine.py`, adaptive and novelty state updates and suspicious-flow membership reads are protected by the engine lock.

The current bundled and authoritative CICIDS XGBoost binary/multiclass joblib artifacts were checked with the installed XGBoost library and both fail with `XGBoostError: input stream corrupted`; their SHA-256 hashes match between folders. The application now load-checks each trained artifact and excludes unloadable choices from NIDS/Malware/SHAP menus. This guard avoids attempting to use corrupted artifacts but does not repair/retrain them. `app/main.py` writes fatal faulthandler dumps and unhandled main/thread exceptions to `sentinel-desktop.log`.



## V1.2.7 explainability and demo update

The Explainable AI page now pairs SHAP plots with a plain-language summary naming the prediction, source, explained-row count, and leading signed contributions. The narration uses cautious model-output language and states that it is not causal evidence or an explanation of live rules. Malware Detection adds a six-record bundled CIC-MalMem demo through the actual preprocessing and classifier. Endpoint Monitoring's existing host snapshot and 10-second polling continue to scan live process/socket metadata; CIC-MalMem remains separate because it requires memory-derived features. The XGBoost joblibs still fail validation and remain hidden. The V1.2.7 presentation script is `PRESENTATION_SCRIPT_V1.2.7.md`.
