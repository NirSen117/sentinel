# Sentinel development rules

- Read `AI_AGENT_HANDOFF.md` and `docs/TECHNICAL_AUDIT_AND_PLAN.md` before changing architecture or model integration.
- Keep the native PySide6 desktop application and reusable `sentinel` engine as the primary live path. Dataset pages are offline research benchmarks.
- Capture only traffic the operator is authorized to monitor. Never replace capture errors with generated or replayed traffic.
- Do not connect CICIDS2017 models to custom live-flow features by name alone. Require audited feature parity, units, ordering, and preprocessing. Keep CIC-MalMem models separate from ordinary process metadata.
- Distinguish trained-model predictions, deterministic behavioral rules, statistical drift signals, and offline demonstrations in event fields and UI wording.
- Do not train on unlabelled traffic or promote candidate models without trusted labels and holdout validation.
- Treat joblib/pickle artifacts and plugins as trusted executable inputs. Do not load them silently.
- Keep capture metadata-only unless an authorized, explicit PCAP capture is selected. Do not persist packet payloads in live monitoring.
- Do not add blocking, quarantine, process termination, or other destructive response.
- Add/update tests for changed contracts; run the requested test suite and report actual results.
- Update `AI_AGENT_HANDOFF.md`, README, and technical status docs when runtime behavior or model compatibility changes.
