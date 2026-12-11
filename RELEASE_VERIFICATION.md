# Sentinel V1.2.7 release verification

Updated 2026-12-11.

## Implemented

- Batched completed live-flow summaries across the capture-worker to Qt GUI boundary (maximum 64 per batch, flushed every 200 ms).
- Coalesced flow-table refreshes to at most four per second and database-backed Security Overview refreshes to at most once every five seconds during live capture.
- Updated adaptive and novelty status widgets once per batch; each flow, map update, and finding persistence path remains intact.
- Pruned endpoint counters when old map edges are discarded, bounding the map's retained peer history during long captures.
- Tracked asynchronous host/inference/explanation jobs and waited for all workers during close; added faulthandler and main/thread exception hooks to `sentinel-desktop.log`.
- Load-checked bundled estimator artifacts; excluded corrupted CICIDS XGBoost choices from NIDS and SHAP dropdowns.
- Locked shared adaptive/novelty state and suspicious-flow membership access; batched PCAP table updates and capped visible rows at 250.
- Bumped desktop, Windows installer, source, and Linux package metadata to V1.2.7.

## Checks

| Check | Result |
|---|---|
| Python syntax compilation | Passed for `app/window.py`, `app/widgets.py`, `app/theme.py`, `scripts/sentinel_desktop.py`, and `scripts/build_release.py`. |
| Automated regression suite | Passed: 59 tests, 5 warnings (`.venv\Scripts\python.exe -m pytest -q tests`). |
| Frozen Windows folder build | Pending rebuild from the final runtime-reliability source. |
| Frozen runtime self-check | Pending final rebuild. |
| Inno Setup installer | Pending compilation from the final folder build. |
| Release source archive | Pending refresh after the final installer build. |

## Not tested / limitations

- Live packet capture against an authorized physical interface; the user must validate on their selected Npcap adapter.
- Installation/uninstallation smoke test; the user will install this release.
- Memory use during the user's specific capture workload; no crash-time memory telemetry was available.
- CICIDS learned-model parity on live flow features; live inference remains gated.
- MalMem live inference without a compatible memory-feature collector.
- Android phone-to-desktop traffic display on the target Wi-Fi network.
- Linux package generation and target installation.
