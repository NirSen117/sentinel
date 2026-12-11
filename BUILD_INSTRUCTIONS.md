# Sentinel V1.2.7 Windows desktop and installer build

## Build

On 64-bit Windows, install Python 3.12 and run `scripts\build_executable.bat`. The script creates `.venv`, installs native desktop and model runtime dependencies, and builds the folder distribution at `dist\Sentinel\Sentinel.exe`. Afterward, use `run_sentinel.bat` or launch `dist\Sentinel\Sentinel.exe` directly.

To build the per-user Windows installer, install Inno Setup 6 and run:

```powershell
.\installers\windows\build_installer.ps1
```

The installer output is `dist\Sentinel-Setup-x64.exe`. It creates Start Menu and desktop shortcuts plus an uninstaller. Install supported Npcap separately for Windows packet capture; legacy WinPcap is unsupported, and Npcap's WinPcap compatibility mode should remain disabled. Check [INSTALLER_STATUS.md](INSTALLER_STATUS.md) for generated artifacts and verification state.

**Do not launch `build\Sentinel\Sentinel.exe`.** That is PyInstaller's intermediate build copy; its `_internal` directory may not contain `python3*.dll`. The complete, tested distribution is under `dist\Sentinel`, where `_internal\python3*.dll` must be present. Keep the whole `dist\Sentinel` folder together when copying or distributing it.

Copy and distribute the entire `dist\Sentinel` directory. The executable is a PySide6 desktop program; it does not start Streamlit or FastAPI. The Android simulator starts its small private-LAN controller only after you click its start button. Writable database, logs, and generated outputs are stored under `%LOCALAPPDATA%\Sentinel` for a frozen installation. Model files and schemas are read from the bundled application directory.

## Live analysis

Open **Live Analysis** and choose **Start Live Analysis** to start authorized NIC flow capture, local process/socket telemetry, and read-only incoming file scanning. First select a network interface and confirm authorization on **Live Network Monitoring**. The live NIDS uses bidirectional flow extraction, bounded high-flow-rate and port-fan-out rules, and Page-Hinkley drift monitoring. It records actual observed counts and thresholds; rule alerts have no fabricated model confidence. The separate optional feature-feed tabs accept finalized training-schema CSVs; they are not required for packet capture.

For a presentation without a live sensor, use **Start safe demo replay** on that page. It streams 12 CICIDS-labeled benign examples and 12 attack examples through the binary NIDS model, showing the dataset reference label beside the model prediction and confidence. The replay is clearly marked `NIDS_DEMO` in event history. It does not generate attack traffic and is not evidence of real-world detection performance.

For a phone-controlled live flow demonstration, first select the desktop Wi-Fi interface, confirm authorization, and start **Live Flow Analysis**. Then open **Android live flow demo**, start its private controller, and load the displayed link in Chrome on a phone connected to the same Wi-Fi. **Send benign activity** produces six steady HTTP connections; **Send rapid burst** produces 24 quick connections. After roughly five seconds of flow idle expiry, the live flow table should show the phone IP, desktop IP, TCP port 8766, packets, and bytes. The separate Android panel counts HTTP requests over two seconds and marks 10 or more as `SUSPICIOUS_BURST`; the NIDS flow-rate rule flags 20 or more completed flows in that window. Both results come from observed traffic, not a phone-supplied label. This is controlled traffic, not an exploit or CICIDS model prediction. Permit Sentinel on Windows private networks if asked. Stop the controller after the test; do not expose or port-forward it publicly.

The feature feeds consume finalized CSV exports from an external flow exporter or authorized memory-feature collector. Put each completed file into the displayed feed folder; Sentinel waits until the file stops changing, scores it, records predictions, and leaves the source file in place. Do not append to or rewrite a file after it is processed; publish a new finalized file for each batch. NIDS requires the existing CICIDS 70-feature schema. MalMem requires its own trained feature schema. No such live exporter or memory collector is included in this repository, so those two classifiers remain idle until a compatible producer is connected. The bundled datasets are offline benchmarks, not live telemetry.

**Live Network Monitoring** lists Scapy interfaces and offers both bounded PCAP capture to `%LOCALAPPDATA%\Sentinel\captures` and live flow analysis. Install Npcap on Windows, run with the required capture permissions, and confirm authorization for the selected network. The CICIDS models require the exact 70-feature pipeline and are not applied to the custom live-flow schema without verified parity. Host process/socket findings are separate host heuristics; they are not MalMem model scores.

The **CICIDS2017-Analysis** research project at `C:\Users\Niran\Desktop\Project\CICIDS2017-Analysis` contains the raw dataset, cleaned Parquet, split indices, scaled X/y arrays, reports, scalers, and learned models. Sentinel's existing app model files match the research NIDS model artifacts. These models remain on their compatible dataset/feature-feed path until live feature parity is verified. See [V1.1 integration notes](docs/V1.1_INTEGRATION.md).

## Dataset benchmarks

Each NIDS or Malware Detection page has a **Dataset benchmark** tab selecting the repository's bundled labeled dataset by default. You can process the included CICIDS2017 100k flow sample or CIC-MalMem-2022 memory dataset without browsing for a file. **Choose another CSV** remains available for an offline benchmark. Pick the binary or multiclass task and model, then process the selected data. Reference-label metrics are dataset checks, not field-performance claims. Predictions are saved to local event history and can be exported.

## Explainable AI

The **Explainable AI** page automatically generates two TreeSHAP charts the first time you open it. It bundles SHAP and uses a selected CICIDS binary tree model. **Explain bundled CICIDS sample** can refresh the graphs without a CSV; it gathers both benign and attack examples from the bundled file. After a binary NIDS benchmark, **Explain latest NIDS result** can explain that result. The global chart ranks mean absolute SHAP values across a balanced sample, and the local chart shows signed feature contributions for its first record. These explain the trained CICIDS model only; live packet rules use a different flow schema and are not explained by these plots.

The Windows installer is self-contained for Sentinel's Python runtime: PySide6, Scapy, psutil, the trained-model runtimes, and SHAP are installed in the application bundle. Source-mode builds install the pinned desktop runtime from `requirements-desktop.txt` automatically through `scripts\build_executable.bat`. Npcap is an operating-system packet-capture driver and must be installed separately with the vendor installer; Sentinel reports capture errors rather than silently falling back to sample data. A real capture still requires validation on the target interface with capture permission.

## Limitations and validation

The live flow engine does not convert PCAP records to the CICIDS2017 70-feature representation, and this repository does not include a live CICIDS flow exporter or memory-feature collector. Packet capture summaries must not be submitted to the CICIDS model. Page-Hinkley monitors custom live-flow feature drift; this is a change signal, not an attack verdict. The live novelty investigator learns an unlabeled session baseline from the first 64 observed flows and raises sparse outlier leads; it does not assert that this baseline is benign. These features continue to function without a CSV. Malware artifacts are included only when present in the repository.

The PyInstaller package must be built on Windows because PyInstaller does not cross-compile Windows executables from Linux. The V1.2.7 folder build includes a frozen-runtime self-test: run `dist\Sentinel\Sentinel.exe --self-test` and inspect `%LOCALAPPDATA%\Sentinel\logs\runtime-self-test.json`. This validates the packaged desktop, capture, model, explainability, and live-engine imports without installing Python packages on the target PC. A real packet capture with Npcap still requires target-interface validation.
