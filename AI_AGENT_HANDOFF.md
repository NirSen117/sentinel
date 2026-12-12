# Sentinel agent handoff

## Product and authoritative sources

Sentinel V1.2.7 is a native Windows research application with a reusable live sensor engine and separate CICIDS2017 and CIC-MalMem-2022 model pipelines. The desktop shell uses the `#111318`/`#181C24`/`#20242E` enterprise monitoring design system (`app/theme.py`, `app/widgets.py`) with a persistent collapsible 15-page navigation rail, Security Overview (6 KPI cards, 24h security activity chart, current security summary, compact live traffic chart, click-to-investigate recent events), Live Network Monitoring (full-width time-series traffic chart with 30s–1h windows and pause/resume, directional incoming/outgoing throughput, filterable/paginated bidirectional flow table with individual feature inspection, network communication map, and protocol distribution panels), dedicated Endpoint Monitoring, and Module Manager. Do not regress the native desktop to a browser-only workflow.

The user's authoritative CICIDS2017 preprocessing/training project is `C:\Users\Niran\Desktop\Project\CICIDS2017-Analysis`. It contains the raw CICIDS archive and CSVs, cleaned Parquet, sampled data, train/validation/test index arrays, scaled feature matrices, labels, feature reports, fitted scalers, and trained models. Sentinel's `outputs/` has the matching model/scaler/schema artifacts used by its inference adapters. The full preprocessing matrices remain in that research folder and are not part of the desktop installer.

Read `AGENTS.md` and `docs/TECHNICAL_AUDIT_AND_PLAN.md` before architecture or model changes.

## Live detection contracts

- The desktop launch path is `scripts/sentinel_desktop.py` / `app/window.py`; the generated Windows folder build lives at `dist/Sentinel/`.
- Live packet capture is Scapy/Npcap on the selected NIC and requires operator authorization and host capture permission. Capture failure must be visible; never substitute a dataset.
- Live flow features are produced by `sentinel/capture/flow.py`. They are not a certified CICFlowMeter replica and do not match all 70 CICIDS training inputs.
- The live NIDS applies bounded rolling-window rules (flow-rate and destination-port fan-out) and Page-Hinkley drift monitoring. Rule evidence is not a trained-model score or a confirmed attack verdict.
- CICIDS models may be applied only after exact feature semantics, directionality, units, ordering, and preprocessing parity are validated. Current research model use is dataset/compatible-feature-feed inference; the desktop bundles SHAP charts for CICIDS results.
- The native Explainable AI page uses bundled SHAP to plot global CICIDS feature importance and signed local contributions from the bundled sample, or the latest compatible binary NIDS benchmark result. It does not explain live-flow behavioral rules.
- CIC-MalMem models use memory-dump-derived features. Do not infer MalMem labels from process lists, CPU/RSS metadata, or network packets. No live memory acquisition/parser is included.
- The Android phone page sends real HTTP requests to a token-protected private-LAN endpoint; the desktop measures request rate. It tests a bounded behavior rule and is not an exploit or a CICIDS classifier result.
- Unlabelled traffic is never training truth. ADWIN/River replay is offline; model promotion/rollback still requires a trusted-label, holdout-validated lifecycle.
- Joblib/pickle and plugins are executable inputs. Load only trusted artifacts. No destructive active response is allowed.

## Startup and verification

Windows source startup: install `requirements-desktop.txt`, then run `python scripts/sentinel_desktop.py`. PyInstaller folder build: `scripts/build_executable.bat`. Keep the complete `dist/Sentinel` directory together. Install Npcap separately; run with capture permission and authorize the selected network in the UI.

Automated tests: `.venv\Scripts\python.exe -m pytest -q tests`. They validate unit/integration behavior but do not substitute for capture against a real NIC, actual Android-on-Wi-Fi traffic, packaged model prediction parity, target-Linux install testing, or Inno Setup installer verification.

## Current known gaps

1. The live custom flow feature schema is not connected to the existing CICIDS classifier; there is no proven extractor parity.
2. Endpoint process telemetry does not meet MalMem memory-feature semantics.
3. Drift signals are integrated, but the full controlled candidate training, trusted holdout validation, shadow promotion, version registry, and rollback lifecycle is incomplete.
4. Server/headless and module profiles are foundations, not verified target deployments.
5. The desktop SQLite event history now supports indexed filtering/search, 100-row pagination, analyst status/notes, evidence details, CSV export, and five-minute live-finding deduplication. Retention controls and unified desktop/server storage remain incomplete.
6. The 1.2.6 overview chart and throughput counters are populated only by real capture-engine progress callbacks; no sample values are inserted. GUI progress is rate-limited to one update per second.
7. The prior V1.2.6 Windows folder/installer passed the 14-import self-check and archive CRC validation. Rebuild those artifacts after the current runtime-reliability fixes; see `INSTALLER_STATUS.md`.
8. NIC capture and phone traffic have not been verified in this build pass; validate on the user's interface/device before claiming them.

## V1.2.6 live-analysis responsiveness follow-up

Completed flow summaries are accumulated in the worker and delivered to Qt in batches (up to 64 records, with a 200 ms flush interval). The GUI repaints the flow table at most four times per second and schedules the 10,000-event Security Overview query no more than every five seconds during live capture. Alert persistence remains immediate. The network map prunes endpoint counters as it discards old edges. Host scans, NIDS/Malware predictions, and explanations are retained in an active QThread registry until completion; shutdown requests stop and waits for all tracked workers before closing. Behavioral/novelty alert stubs survive flow-batch arrival, and final summaries flush after engine close. Both XGBoost CICIDS artifacts fail `joblib.load()` with `input stream corrupted` in the app and authoritative research folders, so load-checked dropdowns exclude them. PCAP table updates are batched and capped. `app/main.py` installs faulthandler plus main/thread exception hooks. Adaptive/novelty updates and suspicious-flow reads are locked. Physical NIC capture remains unverified.

The latest requested source test run passed 59 tests with 5 warnings. Rebuild the frozen folder, run its self-check, compile the installer, and refresh `release/V1.2.6` after these reliability fixes before distributing the updated V1.2.6 package.


## V1.2.7 explanation and demo

Explainable AI now renders a plain-language summary of the selected model output and the strongest signed SHAP feature contributions alongside both charts. This explains trained-model output only; it does not explain live behavioral rules or prove causality. Malware Detection includes a bounded six-row bundled CIC-MalMem demonstration that uses the actual preprocessing and classifier. Endpoint Monitoring already has **Run Host Snapshot Now** and **Start Live Polling (10s)** for its live process/socket metadata scanner; those controls are not a CIC-MalMem model and do not acquire memory-dump features.

Both XGBoost CICIDS artifacts remain invalid (`input stream corrupted`) and safely excluded from model choices. Do not claim they are repaired without re-exporting and validating them from trusted training outputs. The presentation runbook is `PRESENTATION_SCRIPT_V1.2.7.md`.

Latest-result SHAP takes a snapshot of the saved NIDS model, task, last feature row, and its stored binary prediction before starting the worker. It loads that same model and verifies that the model output still matches the stored prediction before explaining it; it no longer loads the unrelated model selected in the sample dropdown.
