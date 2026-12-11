# Sentinel presentation script — 12 December 2026

## 5-minute demo script

### 1. Opening (30 seconds)

“Sentinel is a Windows desktop cybersecurity research tool. It combines live network-flow monitoring, endpoint metadata checks, local alerts, and separate machine-learning research pipelines. I’ll show what is live, what is model-based, and what each result can and cannot tell us.”

### 2. Live network analysis (90 seconds)

1. Use a **personal hotspot or isolated lab network**. Capture only a network you are authorized to monitor. Do not demonstrate packet capture on the college network.
2. In **Live Network Monitoring**, select the active Wi-Fi interface, confirm the authorization prompt, and start **Live Flow Analysis**.
3. From a second device connected to the same hotspot, open a browser and load a few ordinary pages, or run a modest ping to the Sentinel laptop. Use normal traffic only; no attack traffic is needed.
4. Point to packets/bytes, completed bidirectional flows, protocol counts, the flow table, and the live graph. Explain that the app batches screen refreshes to stay responsive while it processes traffic.
5. If no traffic appears, check that both devices are on the hotspot, the selected interface is the Wi-Fi adapter, Npcap is installed, and Sentinel has the capture permission it needs. Stop capture before switching networks.

Say: “These live findings come from packet metadata and flow behavior. Sentinel does not feed raw packets into the CICIDS model because its live flow features have not been proven equivalent to the model’s 70 training features.”

### 3. Endpoint check and malware-model pipeline (90 seconds)

1. Open **Endpoint Monitoring** and click **Run Host Snapshot Now**. This collects current process/socket metadata and applies Sentinel’s deterministic host checks. Describe the results as heuristic review findings, not a malware verdict.
2. Open **Malware Detection → Offline Dataset Benchmark** and choose the binary task and an available model.
3. Click **Run Bundled MalMem Demo (6 samples)**. Sentinel reads three benign and three malware-labeled memory-feature records from its bundled CIC-MalMem dataset, applies the saved preprocessing, runs the actual selected model, and displays predictions beside the reference labels and benchmark metrics.
4. Explain that this proves the bundled data-to-preprocessor-to-model-to-results path works. It does **not** scan the laptop’s running processes: CIC-MalMem was trained on memory-dump-derived features, and Sentinel’s live endpoint page does not acquire those features.

If the demo button is absent in an older install, use the Malware Detection page’s bundled CIC-MalMem dataset selector and run **Process Local Dataset**. The V1.2.7 demo button is the quick, bounded six-record version.

### 4. Explainable AI (60 seconds)

1. Open **Explainable AI** and select a compatible NIDS model.
2. Click **Explain Bundled CICIDS Sample**. Point to both the global mean-|SHAP| chart and the signed local-contribution chart, then read the plain-language summary panel.
3. Explain: “The global chart ranks features that influenced the model across the sample. The local chart and text show which measured inputs pushed this specific model output toward or away from its selected class. These are model contributions, not proof of cause. This page explains the trained CICIDS model; it does not explain the separate live behavioral rules.”

### 5. Close (20 seconds)

“Sentinel joins live telemetry with offline, schema-compatible model analysis while keeping those evidence types separate. The next engineering step is to validate model artifacts and feature compatibility before making broader live-model claims.”

## Questions to expect

**This already exists. What makes Sentinel unique?**  
“The individual techniques—packet capture, host checks, CICIDS and MalMem classifiers, SHAP—are established methods. Sentinel’s contribution is an integrated, local-first desktop workflow that puts them together while keeping their evidence types and feature requirements separate. Its live flow rules, host process/socket heuristics, offline CICIDS network model and memory-feature MalMem model each show their own source and limits. It also addresses the practical desktop path: real NIC capture, a mobile traffic source for demonstrations, local event review, bounded UI updates for busy capture, and a readable explanation beside the model attribution charts. Our claim is a usable and transparent integration, not a new detection algorithm. We still need independent comparative evaluation before claiming better detection.”

**Why not run the CICIDS model on the live packets?**  
The live extractor’s feature meanings, units, directionality, and preprocessing have not been certified as matching the CICIDS training pipeline. Matching column names alone is not enough.

**Why did the college network make the app crash or hang?**  
High traffic can raise CPU and event pressure, so the desktop now batches flow updates and caps packet-table history. The separate XGBoost “input stream corrupted” error comes from damaged serialized model artifacts and is not caused by network volume. The app checks artifacts and excludes invalid models; those two XGBoost files still need a valid re-export from trusted training outputs.

**Is an ATTACK label proof that the device is compromised?**  
No. It is a model output on compatible benchmark features. Review the source data, model, and supporting evidence before drawing a conclusion.

**Does SHAP explain why an attack happened?**  
No. SHAP describes how model features contributed to that model output relative to its baseline. It does not establish causation, intent, or explain live rule alerts.

**Is the six-record malware demo scanning a live endpoint?**  
No. It runs the actual CIC-MalMem preprocessing and classifier on labeled memory-feature examples. Live process metadata and memory-dump features are different inputs.

**What is the XGBoost status?**  
The bundled binary and multiclass joblib files fail to load with `input stream corrupted`. Their hashes match the authoritative research folder, where they fail the same way. They are hidden from model choices so they cannot crash prediction. Sentinel must not claim they are repaired until they are re-exported and validated.

## Before presenting

- Launch the V1.2.7 build and confirm its title/version.
- Run **Run Bundled MalMem Demo (6 samples)** once and verify predictions and metrics appear.
- Run **Explain Bundled CICIDS Sample** once and verify the written summary and both graphs appear.
- For live traffic, test the hotspot, interface, and permissions beforehand. If capture is unavailable, present the two offline model demos and explain the capture prerequisite; do not imply simulated traffic is real capture.
- Keep the demo restrained: ordinary browsing or low-rate ping is enough to produce visible traffic.
