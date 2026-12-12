# Changelog

## Sentinel V1.2.7 — 2026-12-11

- Added a readable SHAP explanation panel alongside the global and local graphs. It names the model output and summarizes the strongest signed feature contributions, with explicit limits on causality and live-rule interpretation.
- Fixed latest-NIDS SHAP to load the exact model that produced the saved binary result and explain the final row from that prediction batch; it now rejects stale model/output mismatches with a visible explanation error.
- Added a bounded six-record CIC-MalMem demo that runs bundled raw memory-feature examples through the saved preprocessing and selected classifier, then shows predictions and labeled benchmark metrics.
- Updated Windows, Linux, desktop, installer, and source version metadata to V1.2.7.
- Added explanation-summary regression tests and a complete presentation script in `PRESENTATION_SCRIPT_V1.2.7.md`.
- The bundled XGBoost artifacts remain corrupt and excluded from model selection; no unverified replacement model is claimed.

## Sentinel V1.2.6 — 2026-12-11

- Fixed live-analysis UI stalls under high flow volume by batching completed flow summaries across the worker-to-GUI boundary.
- Coalesced live flow-table repaints and SQLite-backed overview refreshes so capture events no longer trigger a full table rebuild and 10,000-event dashboard query per flow.
- Preserved immediate handling and persistence of behavioral alerts, novelty leads, and concept-drift events; only presentation refresh work is deferred.
- Limited adaptive/novelty status widget updates to once per flow batch while retaining each flow in the bounded live table and communication map.
- Bounded network-map endpoint memory alongside its retained-edge limit so new peers during long captures do not accumulate without limit.
- Prevented host scan, NIDS/Malware prediction, and explanation jobs from losing their QThread references while active; shutdown stops and waits for all workers and timers.
- Preserved alert metadata when behavioral or novelty alerts arrive before their batched flow summary, and flushes final pending summaries after engine close.
- Validated bundled model artifacts before listing them. Both authoritative and bundled XGBoost CICIDS artifacts are corrupt and are hidden from NIDS/SHAP menus rather than loaded during inference.
- Serialized adaptive and novelty observations under the detection-engine lock, throttled the PCAP table to batches of at most 50 rows and 250 retained rows, and added fatal/unhandled exception logging.

## Sentinel V1.2.5 — 2026-12-11

- Fixed the Windows PCAP recorder shutdown path by replacing `AsyncSniffer.stop()` with bounded one-second Scapy reads; capture now exits cleanly on Stop and reports backend/permission errors through its existing error path.
- Fixed the live-flow desktop worker lifecycle so a failed or ended Scapy capture wakes and closes the engine worker rather than leaving it waiting in the background.
- Corrected Security Overview threat/activity totals to keep offline model predictions and unsupervised novelty leads distinct from live rule and file findings.
- Completed the enterprise UI redesign around the charcoal/navy monitoring palette (`app/theme.py`, `app/widgets.py`) with reusable `MetricCard`, `PanelFrame`, `MainLiveTrafficChart`, `CompactLiveTrafficChart`, `SecurityActivity24hChart`, `NetworkCommunicationMap`, and `ProtocolDistributionPanel` components.
- Added the 15-page grouped, collapsible sidebar navigation (`256px` desktop rail collapsing to `68px` icon rail) with application version, local/server operating profile, and live system health indicators.
- Built the **Security Overview** landing page with 6 compact KPI cards (with historical 24h comparison when prior data exists), 24-hour activity chart + Current Security Summary table, compact live network graph, and click-to-investigate recent events dialog.
- Upgraded **Live Network Monitoring** with real directional incoming/outgoing throughput tracking in `sentinel/engine.py`, selectable 30s/1m/5m/15m/1h graph windows, hover tooltips, graph pause/resume without halting capture, 8 bidirectional flow analytics metrics, IP/protocol/port/suspicious filtering, volume sorting, pagination, individual flow feature inspection drawer, local/remote endpoint communication map with volume edge thickness, and TCP/UDP/ICMP/Other protocol distribution panels.
- Added dedicated **Endpoint Monitoring** (process/socket tables, CPU/memory/uptime summary, static file scanner, strictly separate from CIC-MalMem models) and **Module Manager** (module registry and plugin trust policy).
- Preserved previous builds in `release/V1.2.4` and earlier directories.

## Sentinel V1.2.4 — 2026-12-11

- Added grouped, collapsible desktop navigation and a scrollable page layout.
- Added an overview chart that plots only counters received from the live capture engine, plus packets, packets/sec, active flows, and finding counters.
- Aggregated capture packet updates into at most one GUI progress event per second to keep the UI queue bounded.
- Corrected capture lifecycle reporting so “active” is emitted only after the Scapy worker completes its first capture interval; initialization, errors, and stopped state remain distinct.
- Added event search, severity/status filters, 100-row pagination, evidence details, analyst notes, status updates, CSV export, SQLite indexes, and five-minute live finding deduplication with occurrence counts.
- Labeled Page-Hinkley output as feature-distribution shift and retained empty confidence for rule, drift, novelty, and phone-rate observations.
- Kept CICIDS live model inference and CIC-MalMem live scoring disabled where feature collection parity is not available.

## Sentinel V1.2.3

- See the previous release notes and `INSTALLER_STATUS.md` for the prior desktop build and verification record.
