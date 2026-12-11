import json
import sys
from pathlib import Path
import pandas as pd
import streamlit as st

BUNDLE_ROOT = Path(__file__).resolve().parent
if str(BUNDLE_ROOT) not in sys.path:
    sys.path.insert(0, str(BUNDLE_ROOT))

from src.app_paths import ensure_runtime_dirs, get_bundle_dir, get_state_dir
from src.event_store import list_events, save_events, update_status
from src.explainability import (
    explain_malware_pipeline,
    explain_pretrained_malware,
    explain_tree_model,
)
from src.host_guard import collect_system_summary, scan_host_telemetry
from src.malware_pipeline import (
    list_pretrained_malware_models,
    load_pretrained_malware_artifacts,
    malmem_features,
    predict_malware,
    prepare_malmem_features,
    train_malware_model,
)
from src.monitoring import data_quality_report, population_stability_index
from src.platform_inference import nids_features, predict_nids
from src.policy_config import load_config, load_ioc_hashes, save_config, save_ioc_hashes
from src.reporting import write_investigation_report
from src.scanner_agent import (
    delete_quarantined_file,
    get_agent_status,
    list_quarantine,
    restore_quarantined_file,
    scan_any_file,
    scan_directory,
    scan_inbox_once,
)

ROOT = get_bundle_dir()
STATE_DIR = get_state_dir()
ensure_runtime_dirs()

st.set_page_config(
    page_title="Sentinel Cyber Defence | Antivirus & Intrusion Console",
    page_icon=str(ROOT / "assets" / "sentinel.png") if (ROOT / "assets" / "sentinel.png").exists() else ":material/shield:",
    layout="wide",
)


def _has_custom_malware_model() -> bool:
    return (STATE_DIR / "outputs/models/malware_pipeline.joblib").exists() or (
        ROOT / "outputs/models/malware_pipeline.joblib"
    ).exists()


def _load_custom_malware_pipeline():
    import joblib

    p = STATE_DIR / "outputs/models/malware_pipeline.joblib"
    if not p.exists():
        p = ROOT / "outputs/models/malware_pipeline.joblib"
    return joblib.load(p)


@st.cache_data(ttl="5m")
def _load_nids_benchmark() -> pd.DataFrame | None:
    p = ROOT / "outputs/metrics/master_model_benchmark.csv"
    return pd.read_csv(p) if p.exists() else None


@st.cache_data(ttl="5m")
def _load_malmem_benchmark() -> pd.DataFrame | None:
    p = ROOT / "outputs/CIC-MalMem-2022/metrics/baseline_comparison_table.csv"
    return pd.read_csv(p) if p.exists() else None


NAV_MODULES = [
    "Protection center",
    "Live endpoint monitor",
    "Quarantine vault",
    "Network intrusion detection",
    "Malware detection",
    "Alerts & case review",
    "Data quality & drift",
    "Settings & deployment",
    "Local intrusion lab",
]

with st.sidebar:
    logo_path = ROOT / "assets" / "sentinel.png"
    if logo_path.exists():
        st.image(str(logo_path), width=56, alt="Sentinel Cyber Defence shield emblem")
    st.title("Sentinel", anchor=False)
    st.caption("Endpoint & network cyber defence")
    module = st.radio("Navigation", NAV_MODULES, key="nav_module")
    st.divider()
    cfg_sidebar = load_config()
    shield_on = bool(cfg_sidebar.get("realtime_protection", True))
    st.caption(f"Mode: **{str(cfg_sidebar.get('profile', 'desktop')).title()}**")
    st.caption(f"Real-time shield: **{'Active' if shield_on else 'Paused'}**")
    st.caption(f"State dir: `{STATE_DIR}`")

# Header bar
st.markdown("## :material/shield: Sentinel Cyber Defence")
st.caption(
    "Cross-platform Windows & Linux Desktop/Server protection · Dual CICIDS2017 NIDS + CIC-MalMem-2022 ML engines · Host Guard & Quarantine Vault"
)

if module == "Protection center":
    cfg = load_config()
    agent_info = get_agent_status()
    events_recent = list_events(500)
    ev_df = pd.DataFrame(events_recent) if events_recent else pd.DataFrame()
    open_alerts = int((ev_df["status"] == "open").sum()) if not ev_df.empty else 0
    high_alerts = int(((ev_df["status"] == "open") & (ev_df["severity"] == "high")).sum()) if not ev_df.empty else 0
    shield_active = bool(cfg.get("realtime_protection", True))

    if not shield_active:
        st.warning(
            "Background watch-folder and host telemetry sweeps are paused. Resume protection below or in Settings.",
            title="Real-time shield is paused",
            icon=":material/gpp_maybe:",
        )
    elif high_alerts > 0:
        st.error(
            f"{high_alerts:,} high-severity open alert(s) require review in Alerts & case review.",
            title="Attention required: Threats flagged",
            icon=":material/warning:",
        )
    else:
        st.success(
            "Real-time watch-folder guard, host telemetry monitor, and dual ML engines are operational.",
            title="Device protected",
            icon=":material/verified_user:",
        )

    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Real-time shield", "Active" if shield_active else "Paused", border=True, height="stretch")
    k2.metric(
        "ML detection engines",
        f"12 NIDS + {len(list_pretrained_malware_models('binary')) * 2} MalMem",
        border=True,
        height="stretch",
    )
    k3.metric("Open alerts", f"{open_alerts:,}", border=True, height="stretch")
    k4.metric("Quarantine vault", f"{agent_info['quarantined_files']:,} item(s)", border=True, height="stretch")

    with st.container(border=True):
        st.subheader("Quick actions", anchor=False)
        with st.container(horizontal=True, vertical_alignment="center"):
            run_quick = st.button("Run quick scan (Host + Watch inbox)", type="primary", icon=":material/radar:", key="btn_quick_scan")
            toggle_label = "Pause real-time shield" if shield_active else "Resume real-time shield"
            toggle_icon = ":material/pause_circle:" if shield_active else ":material/play_circle:"
            if st.button(toggle_label, icon=toggle_icon, key="btn_toggle_shield"):
                save_config({"realtime_protection": not shield_active})
                st.rerun()

        if run_quick:
            with st.spinner("Scanning watch folders and live host telemetry..."):
                inbox_res = scan_inbox_once()
                host_res = scan_host_telemetry(persist_alerts=True)
            st.session_state["last_quick_scan"] = {
                "inbox_count": len(inbox_res),
                "host": {k: v for k, v in host_res.items() if k not in ("processes", "connections")},
                "inbox_results": inbox_res,
            }

        last_qs = st.session_state.get("last_quick_scan")
        if last_qs:
            h = last_qs["host"]
            st.info(
                f"Scanned {h['scanned_processes']} running processes, {h['scanned_connections']} network sockets, "
                f"and {last_qs['inbox_count']} inbox file(s). Total host findings: {h['total_findings']}.",
                title="Latest quick scan summary",
                icon=":material/check_circle:",
            )
            if last_qs["inbox_results"]:
                st.dataframe(
                    pd.DataFrame(last_qs["inbox_results"]),
                    hide_index=True,
                    alt="Watch-inbox files processed during quick scan",
                )

    tab_custom, tab_watch = st.tabs(["Custom file or folder scan", "Watch folders & drop zones"])
    with tab_custom:
        default_sample = ROOT / "data/CIC-MalMem-2022/raw/Obfuscated-MalMem2022.csv"
        default_val = str(default_sample) if default_sample.exists() else str(STATE_DIR / "inbox" / "auto")
        with st.form("custom_scan_form", border=False):
            scan_target = st.text_input(
                "Local file or folder path to scan",
                value=default_val,
                help="Supports NIDS/MalMem CSVs as well as executables, scripts, and EICAR test files.",
                key="quick_scan_path",
            )
            c_det, c_task, c_all, c_quar = st.columns(4)
            q_detector = c_det.selectbox("CSV detector", ["auto", "nids", "malware"], key="quick_scan_det")
            q_task = c_task.selectbox("Task", ["binary", "multiclass"], key="quick_scan_task")
            q_include_all = c_all.checkbox("Inspect non-CSV files in folder", value=True, key="quick_scan_all")
            q_quarantine = c_quar.checkbox("Auto-quarantine flagged items", value=False, key="quick_scan_quar")
            submitted = st.form_submit_button("Scan target now", type="primary", icon=":material/search:")

        if submitted:
            try:
                target_p = Path(scan_target.strip()).expanduser()
                with st.spinner("Inspecting target..."):
                    if target_p.is_dir():
                        res_list = scan_directory(
                            target_p,
                            detector=q_detector,
                            task=q_task,
                            move_processed=q_quarantine,
                            include_all_files=q_include_all,
                        )
                        st.success(f"Scanned {len(res_list)} file(s) in {target_p}.")
                        if res_list:
                            st.dataframe(
                                pd.DataFrame(res_list),
                                hide_index=True,
                                alt="Custom folder scan results",
                            )
                    else:
                        res_one = scan_any_file(
                            target_p,
                            detector=q_detector,
                            task=q_task,
                            quarantine_flagged=q_quarantine,
                        )
                        flagged_n = int(res_one.get("flagged_records", 1 if res_one.get("flagged") else 0))
                        st.success(f"Scan complete ({res_one.get('module')}): {flagged_n} threat/flagged item(s).")
                        st.json(res_one)
            except Exception as exc:
                st.error(str(exc))

    with tab_watch:
        st.write("Drop exported network-flow or memory-feature CSV files into these watch folders for automated scanning:")
        watch_rows = [
            {"zone": k, "path": v, "pending_csvs": agent_info["pending_inbox_files"].get(k, 0)}
            for k, v in agent_info["watch_folders"].items()
        ]
        st.dataframe(pd.DataFrame(watch_rows), hide_index=True, alt="Configured watch-folder drop zones")
        st.caption(f"Quarantine vault directory: `{agent_info['quarantine_dir']}`")
        if st.button("Scan watch inbox now", icon=":material/folder_open:", key="scan_inbox_btn"):
            scanned = scan_inbox_once()
            if scanned:
                st.success(f"Processed {len(scanned)} file(s).")
                st.dataframe(pd.DataFrame(scanned), hide_index=True, alt="Watch inbox scan results")
            else:
                st.info("No pending files found in watch folders.")

    if agent_info["recent_scans"]:
        st.subheader("Recent scan activity", anchor=False)
        st.dataframe(
            pd.DataFrame(agent_info["recent_scans"]),
            hide_index=True,
            alt="Recent file and telemetry scans performed by Sentinel",
        )

elif module == "Live endpoint monitor":
    st.subheader("Live host telemetry & endpoint guard", anchor=False)
    sys_info = collect_system_summary()
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Host", sys_info["hostname"], border=True, height="stretch")
    m2.metric("CPU usage", f"{sys_info['cpu_percent']:.1f}%", border=True, height="stretch")
    m3.metric("Memory usage", f"{sys_info['memory_percent']:.1f}%", border=True, height="stretch")
    m4.metric("System uptime", sys_info["uptime"], border=True, height="stretch")

    st.caption(f"OS: `{sys_info['os']}` ({sys_info['architecture']}) · Profile: `{sys_info['profile']}` · Last sweep: `{sys_info['last_host_scan_utc'] or 'Never'}`")

    if st.button("Run live process & network scan", type="primary", icon=":material/sensors:", key="run_host_scan_btn"):
        with st.spinner("Inspecting running processes and active TCP/UDP sockets..."):
            st.session_state["host_scan_result"] = scan_host_telemetry(persist_alerts=True)

    host_data = st.session_state.get("host_scan_result")
    if host_data is None:
        st.info("Click **Run live process & network scan** to inspect running processes, listening ports, and active sockets on this machine.")
    else:
        if host_data["total_findings"] > 0:
            st.warning(
                f"Detected {host_data['total_findings']} suspicious process or network finding(s).",
                title="Host Guard findings",
                icon=":material/warning:",
            )
            st.dataframe(
                pd.DataFrame(host_data["findings"]),
                hide_index=True,
                alt="Flagged host processes and network sockets",
            )
        else:
            st.success(
                f"Inspected {host_data['scanned_processes']} processes and {host_data['scanned_connections']} network sockets with zero heuristic findings.",
                title="No host anomalies detected",
                icon=":material/check_circle:",
            )
        if host_data.get("network_note"):
            st.caption(host_data["network_note"])

        t_proc, t_net = st.tabs(["Running processes", "Network sockets & listeners"])
        with t_proc:
            st.dataframe(
                pd.DataFrame(host_data["processes"]),
                hide_index=True,
                alt="Active operating system processes inspected by Host Guard",
            )
        with t_net:
            st.dataframe(
                pd.DataFrame(host_data["connections"]),
                hide_index=True,
                alt="Active network connections and listening sockets",
            )

elif module == "Quarantine vault":
    st.subheader("Quarantine vault", anchor=False)
    st.caption("Flagged files moved here are isolated with `.quar` renaming and SHA-256 JSON manifests so they cannot be executed accidentally.")
    q_items = list_quarantine()
    if not q_items:
        st.info("Quarantine vault is empty.")
    else:
        q_df = pd.DataFrame(q_items)
        st.dataframe(
            q_df[["quarantine_id", "original_file", "module", "reason", "size_bytes", "quarantined_utc", "sha256"]],
            hide_index=True,
            alt="Files currently isolated in the Sentinel Quarantine Vault",
        )
        chosen_q = st.selectbox("Select quarantined item", [i["quarantine_id"] for i in q_items], key="quar_select")
        restore_dir = st.text_input(
            "Custom restore directory (leave blank to restore to original location)",
            value="",
            key="quar_restore_dir",
        )
        with st.container(horizontal=True):
            if st.button("Restore selected file", icon=":material/restore_from_trash:", key="quar_restore_btn"):
                try:
                    dest = restore_quarantined_file(chosen_q, restore_dir=restore_dir.strip() or None)
                    st.success(f"Restored to `{dest}`")
                    st.rerun()
                except Exception as exc:
                    st.error(str(exc))
            if st.button("Delete permanently", type="primary", icon=":material/delete_forever:", key="quar_delete_btn"):
                try:
                    delete_quarantined_file(chosen_q)
                    st.success(f"Deleted `{chosen_q}` permanently.")
                    st.rerun()
                except Exception as exc:
                    st.error(str(exc))

elif module == "Network intrusion detection":
    st.subheader("Network intrusion detection — CICIDS2017", anchor=False)
    nids_bench = _load_nids_benchmark()
    if nids_bench is not None:
        with st.expander("View CICIDS2017 benchmark metrics", on_change="rerun"):
            st.dataframe(nids_bench, hide_index=True, alt="CICIDS2017 model benchmark comparison")

    c_task, c_model = st.columns(2)
    task = c_task.selectbox(
        "Detection task",
        ["binary", "multiclass"],
        format_func=lambda x: "Binary: benign vs attack" if x == "binary" else "Multiclass: 15 traffic classes",
        key="nids_task",
    )
    model = c_model.selectbox(
        "Model",
        [
            "LGBMClassifier",
            "XGBClassifier",
            "RandomForestClassifier",
            "ExtraTreesClassifier",
            "DecisionTreeClassifier",
            "LogisticRegression",
        ],
        index=0,
        key="nids_model",
    )
    st.caption("Models were trained on StandardScaler-transformed 70-feature CICIDS2017 flow records.")
    up = st.file_uploader("Upload CICIDS2017-format flow CSV", type=["csv"], key="nids")
    if up:
        try:
            df = pd.read_csv(up, low_memory=False)
            st.write(f"Loaded {len(df):,} records and {len(df.columns)} columns.")
            with st.expander("Preview input rows", on_change="rerun"):
                st.dataframe(df.head(10), hide_index=True, alt="Preview of uploaded NIDS flow CSV")
            if st.button("Run NIDS inference", type="primary", icon=":material/play_arrow:", key="nids_run_btn"):
                with st.spinner("Scoring network flows..."):
                    result = predict_nids(df, task, model)
                combined = pd.concat([df.reset_index(drop=True), result], axis=1)
                save_events("NIDS", result, getattr(up, "name", None), df)
                report_path = STATE_DIR / "outputs/reports/latest_nids_investigation.html"
                write_investigation_report(result, "NIDS", report_path, getattr(up, "name", None))
                st.session_state["nids_last_run"] = {
                    "combined": combined,
                    "result": result,
                    "df": df,
                    "task": task,
                    "model": model,
                    "report_bytes": report_path.read_bytes(),
                }
                st.success(f"Scored {len(result):,} records.")
        except Exception as exc:
            st.error(str(exc))

    last_nids = st.session_state.get("nids_last_run")
    if last_nids is not None:
        res_nids = last_nids["result"]
        comb_nids = last_nids["combined"]
        df_nids = last_nids["df"]
        c1, c2, c3 = st.columns(3)
        c1.metric("Records", f"{len(res_nids):,}", border=True, height="stretch")
        c2.metric("Predicted attacks", f"{(res_nids.prediction_label != 'BENIGN').sum():,}", border=True, height="stretch")
        c3.metric(
            "Mean confidence",
            f"{res_nids.confidence.mean():.3f}" if "confidence" in res_nids else "N/A",
            border=True,
            height="stretch",
        )
        st.dataframe(comb_nids.head(500), hide_index=True, alt="NIDS prediction results")
        with st.container(horizontal=True):
            st.download_button(
                "Download predictions CSV",
                comb_nids.to_csv(index=False).encode(),
                "nids_predictions.csv",
                "text/csv",
                icon=":material/download:",
            )
            st.download_button(
                "Download investigation report (HTML)",
                last_nids["report_bytes"],
                "sentinel_nids_report.html",
                "text/html",
                icon=":material/description:",
            )
        with st.expander("Explain predictions with SHAP", on_change="rerun"):
            explain_n = int(st.number_input("Rows to explain", 1, min(100, len(df_nids)), min(20, len(df_nids)), key="nids_shap_n"))
            class_idx = int(st.number_input("Class index (multiclass; 0 for binary)", 0, 20, 0, key="nids_shap_class"))
            if st.button("Generate SHAP explanations", key="nids_shap_btn"):
                try:
                    import joblib

                    features = nids_features()
                    scaler = joblib.load(ROOT / "outputs/models/fitted_standard_scaler.joblib")
                    model_obj = joblib.load(ROOT / f"outputs/models/{last_nids['model']}_{last_nids['task']}.joblib")
                    Xexp = (
                        df_nids[features]
                        .apply(pd.to_numeric, errors="coerce")
                        .replace([float("inf"), -float("inf")], float("nan"))
                        .fillna(0)
                        .iloc[:explain_n]
                    )
                    Xexp = pd.DataFrame(scaler.transform(Xexp), columns=features)
                    exp = explain_tree_model(
                        model_obj,
                        Xexp,
                        max_rows=explain_n,
                        class_index=class_idx if last_nids["task"] == "multiclass" else None,
                    )
                    st.caption(exp["output_note"])
                    st.dataframe(
                        pd.DataFrame(exp["feature_importance"]).head(20),
                        hide_index=True,
                        alt="Top SHAP feature importances for NIDS predictions",
                    )
                    if exp["local_explanations"]:
                        st.json(exp["local_explanations"][0])
                except Exception as ex:
                    st.error(str(ex))

    with st.expander("Required CICIDS2017 feature schema (70 features)", on_change="rerun"):
        st.code(", ".join(nids_features()))

elif module == "Malware detection":
    st.subheader("Malware detection — CIC-MalMem-2022", anchor=False)
    mal_bench = _load_malmem_benchmark()
    if mal_bench is not None:
        with st.expander("View CIC-MalMem-2022 benchmark metrics", on_change="rerun"):
            st.dataframe(mal_bench, hide_index=True, alt="CIC-MalMem-2022 model benchmark comparison")

    has_pretrained = bool(list_pretrained_malware_models("binary") or list_pretrained_malware_models("multiclass"))
    has_custom = _has_custom_malware_model()
    if has_pretrained:
        st.success("Pre-trained CIC-MalMem-2022 models are ready (LightGBM, RandomForest, LogisticRegression for binary and 4-class tasks).")
    elif has_custom:
        st.info("Custom-trained malware model is available. You can also train a new model below.")
    else:
        st.warning("No trained MalMem model found. Train a model using your CIC-MalMem-2022 CSV before inference.")

    tab_score, tab_train = st.tabs(["Score records", "Train / evaluate"])
    with tab_score:
        source_options = []
        if has_pretrained:
            source_options.append("Pre-trained CIC-MalMem-2022")
        if has_custom:
            source_options.append("Custom trained pipeline")
        if not source_options:
            source_options = ["Pre-trained CIC-MalMem-2022", "Custom trained pipeline"]
        chosen_source = st.selectbox("Model source", source_options, key="mal_source")
        source_key = "pretrained" if chosen_source == "Pre-trained CIC-MalMem-2022" else "custom"
        mal_task = "binary"
        mal_model = "LightGBM"
        if source_key == "pretrained":
            c_mt, c_mm = st.columns(2)
            mal_task = c_mt.selectbox(
                "Detection task",
                ["binary", "multiclass"],
                format_func=lambda x: "Binary: Benign vs Malware" if x == "binary" else "Multiclass: Benign / Ransomware / Spyware / Trojan",
                key="mal_task",
            )
            avail_mal = list_pretrained_malware_models(mal_task) or ["LightGBM", "RandomForest", "LogisticRegression"]
            mal_model = c_mm.selectbox("Model", avail_mal, index=0, key="mal_model")
            st.caption("Trained with group-aware malware sample splitting, StandardScaler, and 52 active memory features (Filename excluded).")
        test = st.file_uploader("Upload CIC-MalMem-2022 feature CSV to score", type=["csv"], key="mal_score")
        bundled_csv = ROOT / "data/CIC-MalMem-2022/raw/Obfuscated-MalMem2022.csv"
        use_bundled = False
        if not test and bundled_csv.exists():
            use_bundled = st.checkbox("Use bundled CIC-MalMem-2022 dataset sample (first 500 rows)", value=False, key="mal_use_bundled")
        mal_df = None
        mal_source_name = None
        if test:
            mal_df = pd.read_csv(test, low_memory=False)
            mal_source_name = getattr(test, "name", None)
        elif use_bundled:
            mal_df = pd.read_csv(bundled_csv, nrows=500, low_memory=False)
            mal_source_name = bundled_csv.name
        if mal_df is not None:
            st.write(f"Loaded {len(mal_df):,} records and {len(mal_df.columns)} columns.")
            with st.expander("Preview input rows", on_change="rerun"):
                st.dataframe(mal_df.head(10), hide_index=True, alt="Preview of malware feature input rows")
            if st.button("Run malware inference", type="primary", icon=":material/play_arrow:", key="mal_run_btn"):
                try:
                    with st.spinner("Scoring memory feature records..."):
                        result = predict_malware(mal_df, task=mal_task, model_name=mal_model, source=source_key)
                    out = pd.concat([mal_df.reset_index(drop=True), result], axis=1)
                    save_events("MALWARE", result, mal_source_name, mal_df)
                    report_path = STATE_DIR / "outputs/reports/latest_malware_investigation.html"
                    write_investigation_report(result, "MALWARE", report_path, mal_source_name)
                    st.session_state["mal_last_run"] = {
                        "out": out,
                        "result": result,
                        "df": mal_df,
                        "source_name": mal_source_name,
                        "task": mal_task,
                        "model": mal_model,
                        "source_key": source_key,
                        "report_bytes": report_path.read_bytes(),
                    }
                    st.success(f"Scored {len(result):,} records.")
                except Exception as exc:
                    st.error(str(exc))

        last_mal = st.session_state.get("mal_last_run")
        if last_mal is not None:
            res_mal = last_mal["result"]
            out_mal = last_mal["out"]
            df_mal = last_mal["df"]
            c1, c2, c3 = st.columns(3)
            c1.metric("Records", f"{len(res_mal):,}", border=True, height="stretch")
            c2.metric("Predicted malware", f"{(res_mal.prediction_label.astype(str).str.upper() != 'BENIGN').sum():,}", border=True, height="stretch")
            c3.metric("Mean confidence", f"{res_mal.confidence.mean():.3f}" if "confidence" in res_mal else "N/A", border=True, height="stretch")
            st.dataframe(out_mal.head(500), hide_index=True, alt="Malware prediction results")
            with st.container(horizontal=True):
                st.download_button(
                    "Download malware predictions",
                    out_mal.to_csv(index=False).encode(),
                    "malware_predictions.csv",
                    "text/csv",
                    icon=":material/download:",
                )
                st.download_button(
                    "Download investigation report (HTML)",
                    last_mal["report_bytes"],
                    "sentinel_malware_report.html",
                    "text/html",
                    icon=":material/description:",
                )
            with st.expander("Explain malware predictions with SHAP", on_change="rerun"):
                n = int(st.number_input("Rows to explain", 1, min(100, len(df_mal)), min(20, len(df_mal)), key="mal_shap_n"))
                class_idx = int(st.number_input("Class index (multiclass; 0=Benign)", 0, 20, 0, key="mal_shap_class"))
                if st.button("Generate malware SHAP", key="mal_shap_btn"):
                    try:
                        if last_mal["source_key"] == "pretrained":
                            model_obj, prep_obj, _ = load_pretrained_malware_artifacts(
                                task=last_mal["task"], model_name=last_mal["model"]
                            )
                            X_prep = prepare_malmem_features(df_mal)
                            exp = explain_pretrained_malware(
                                model_obj,
                                prep_obj,
                                X_prep,
                                max_rows=n,
                                class_index=class_idx if last_mal["task"] == "multiclass" else None,
                            )
                        else:
                            pipe = _load_custom_malware_pipeline()
                            exp = explain_malware_pipeline(pipe, df_mal, n, class_idx)
                        st.caption(exp["output_note"])
                        st.dataframe(
                            pd.DataFrame(exp["feature_importance"]).head(20),
                            hide_index=True,
                            alt="Top SHAP feature importances for malware predictions",
                        )
                        if exp["local_explanations"]:
                            st.json(exp["local_explanations"][0])
                    except Exception as ex:
                        st.error(str(ex))

        try:
            with st.expander("Required CIC-MalMem-2022 active feature schema (52 features)", on_change="rerun"):
                st.code(", ".join(malmem_features()))
        except Exception:
            pass

    with tab_train:
        csv = st.file_uploader("Upload CIC-MalMem-2022 training CSV", type=["csv"], key="mal_train")
        target = st.text_input("Target column (leave blank to auto-detect)", value="", key="mal_train_target")
        model = st.selectbox("Training algorithm", ["ExtraTrees", "RandomForest"], key="mal_train_algo")
        if csv:
            try:
                preview = pd.read_csv(csv, nrows=8)
                st.dataframe(preview, hide_index=True, alt="Training CSV preview")
                if st.button("Train malware model", type="primary", key="mal_train_btn"):
                    csv.seek(0)
                    tmp = STATE_DIR / "data/interim/malware_training_upload.csv"
                    tmp.parent.mkdir(parents=True, exist_ok=True)
                    tmp.write_bytes(csv.getvalue())
                    with st.spinner("Training and evaluating on a stratified holdout split..."):
                        report = train_malware_model(str(tmp), target.strip() or None, model)
                    st.success("Malware model trained and saved locally.")
                    c1, c2, c3 = st.columns(3)
                    c1.metric("Accuracy", f"{report['accuracy']:.4f}", border=True, height="stretch")
                    c2.metric("Macro F1", f"{report['macro_f1']:.4f}", border=True, height="stretch")
                    c3.metric("Train rows", f"{report['train_rows']:,}", border=True, height="stretch")
                    st.json({k: v for k, v in report.items() if k not in ("classification_report", "confusion_matrix")})
            except Exception as exc:
                st.error(str(exc))

elif module == "Alerts & case review":
    st.subheader("Alert queue and analyst case review", anchor=False)
    events = list_events(1000)
    if not events:
        st.info("No prediction events have been saved yet. Run a scan or detection module to populate the queue.")
    else:
        ev = pd.DataFrame(events)
        f1, f2 = st.columns(2)
        mod_filter = f1.multiselect("Filter by module", sorted(ev["module"].unique().tolist()), default=[], key="alert_mod_filter")
        sev_filter = f2.multiselect("Filter by severity", sorted(ev["severity"].unique().tolist()), default=[], key="alert_sev_filter")
        filtered = ev.copy()
        if mod_filter:
            filtered = filtered[filtered["module"].isin(mod_filter)]
        if sev_filter:
            filtered = filtered[filtered["severity"].isin(sev_filter)]

        c1, c2, c3 = st.columns(3)
        c1.metric("Open", int((filtered["status"] == "open").sum()), border=True, height="stretch")
        c2.metric("High severity", int((filtered["severity"] == "high").sum()), border=True, height="stretch")
        c3.metric("Investigating", int((filtered["status"] == "investigating").sum()), border=True, height="stretch")

        st.dataframe(
            filtered[["created_utc", "module", "prediction", "confidence", "severity", "status", "source_file", "row_number"]],
            hide_index=True,
            alt="Persisted security alert events across Sentinel detectors",
        )
        if not filtered.empty:
            chosen = st.selectbox(
                "Select event",
                filtered.event_id.tolist(),
                format_func=lambda x: f"{x[:8]} · {filtered.loc[filtered.event_id == x, 'module'].iloc[0]} · {filtered.loc[filtered.event_id == x, 'prediction'].iloc[0]}",
                key="alert_select",
            )
            status = st.selectbox("Update review status", ["open", "investigating", "resolved", "false_positive"], key="alert_status_select")
            if st.button("Save case status", type="primary", key="alert_save_btn"):
                update_status(chosen, status)
                st.success("Case status updated.")
                st.rerun()

elif module == "Data quality & drift":
    st.subheader("Input data quality and drift checks", anchor=False)
    st.caption("Upload a reference CSV and a current CSV with the same feature schema. PSI is a screening statistic, not proof of model degradation.")
    ref_file = st.file_uploader("Reference / baseline CSV", type=["csv"], key="quality_ref")
    cur_file = st.file_uploader("Current / incoming CSV", type=["csv"], key="quality_cur")
    if ref_file and cur_file:
        ref = pd.read_csv(ref_file, low_memory=False)
        cur = pd.read_csv(cur_file, low_memory=False)
        st.subheader("Data quality", anchor=False)
        left, right = st.columns(2)
        left.json(data_quality_report(ref))
        right.json(data_quality_report(cur))
        shared = [
            c
            for c in ref.columns
            if c in cur.columns and pd.api.types.is_numeric_dtype(ref[c]) and pd.api.types.is_numeric_dtype(cur[c])
        ]
        drift = [{"feature": col, **population_stability_index(ref[col], cur[col])} for col in shared]
        if drift:
            ddf = pd.DataFrame(drift).sort_values("psi", ascending=False, na_position="last")
            st.subheader("Population Stability Index", anchor=False)
            st.dataframe(ddf, hide_index=True, alt="Feature-level Population Stability Index drift report")
            st.download_button(
                "Download drift report",
                ddf.to_csv(index=False).encode(),
                "sentinel_drift_report.csv",
                "text/csv",
                icon=":material/download:",
            )
        else:
            st.info("No shared numeric columns were available for PSI.")

elif module == "Settings & deployment":
    st.subheader("Protection policy & deployment settings", anchor=False)
    cfg = load_config()
    with st.form("policy_settings_form"):
        c1, c2 = st.columns(2)
        profile = c1.selectbox("Endpoint profile", ["desktop", "server"], index=0 if cfg.get("profile") == "desktop" else 1)
        realtime = c2.checkbox("Enable real-time protection shield", value=bool(cfg.get("realtime_protection", True)))
        c3, c4 = st.columns(2)
        scan_int = c3.number_input("Watch-folder interval (seconds)", min_value=2.0, max_value=3600.0, value=float(cfg.get("scan_interval_seconds", 5.0)))
        host_int = c4.number_input("Host telemetry sweep interval (seconds; 0=manual)", min_value=0.0, max_value=86400.0, value=float(cfg.get("host_telemetry_interval_seconds", 60.0)))
        c5, c6 = st.columns(2)
        aq_inbox = c5.checkbox("Auto-quarantine flagged inbox CSVs", value=bool(cfg.get("auto_quarantine_inbox", True)))
        aq_files = c6.checkbox("Auto-quarantine flagged files in custom watched folders", value=bool(cfg.get("auto_quarantine_files", False)))
        watched_text = st.text_area(
            "Watched folders (one absolute path per line)",
            value="\n".join(cfg.get("watched_folders", [])),
            height=110,
        )
        api_token_input = st.text_input(
            "Server/LAN API key (optional; leave blank to keep open on localhost)",
            value=str(cfg.get("api_token") or ""),
            type="password",
        )
        if st.form_submit_button("Save protection policy", type="primary", icon=":material/save:"):
            folders = [line.strip() for line in watched_text.splitlines() if line.strip()]
            save_config(
                {
                    "profile": profile,
                    "realtime_protection": realtime,
                    "scan_interval_seconds": float(scan_int),
                    "host_telemetry_interval_seconds": float(host_int),
                    "auto_quarantine_inbox": aq_inbox,
                    "auto_quarantine_files": aq_files,
                    "watched_folders": folders,
                    "api_token": api_token_input.strip(),
                }
            )
            st.success("Policy saved.")

    with st.expander("Custom SHA-256 threat IOC blocklist", on_change="rerun"):
        current_iocs = load_ioc_hashes()
        ioc_text = st.text_area(
            "Known-malicious SHA-256 hashes (format: sha256=ThreatName, one per line)",
            value="\n".join(f"{k}={v}" for k, v in current_iocs.items()),
            height=100,
        )
        if st.button("Save IOC hash list", key="save_ioc_btn"):
            parsed: dict[str, str] = {}
            for raw in ioc_text.splitlines():
                if "=" in raw:
                    h, lbl = raw.split("=", 1)
                    if h.strip():
                        parsed[h.strip().lower()] = lbl.strip() or "CustomIOC"
            save_ioc_hashes(parsed)
            st.success(f"Saved {len(parsed)} IOC hash rule(s).")

    st.subheader("Model & artifact inventory", anchor=False)
    rows = []
    for p in sorted((ROOT / "outputs/models").glob("*.joblib")):
        rows.append({"module": "NIDS / Custom", "artifact": p.name, "size_mb": round(p.stat().st_size / 1024 / 1024, 2)})
    for p in sorted((ROOT / "outputs/CIC-MalMem-2022/models").glob("*.joblib")):
        rows.append({"module": "Malware (CIC-MalMem-2022)", "artifact": p.name, "size_mb": round(p.stat().st_size / 1024 / 1024, 2)})
    prep_p = ROOT / "data/CIC-MalMem-2022/processed/preprocessor.joblib"
    if prep_p.exists():
        rows.append({"module": "Malware (CIC-MalMem-2022)", "artifact": prep_p.name, "size_mb": round(prep_p.stat().st_size / 1024 / 1024, 2)})
    if rows:
        st.dataframe(pd.DataFrame(rows), hide_index=True, alt="Installed ML model artifacts and sizes")

elif module == "Local intrusion lab":
    st.subheader("Local intrusion & research lab", anchor=False)
    st.warning("This module documents two separate tracks: localhost packet capture and CICIDS2017 sample inference. Captured PCAPs are not automatically converted into model features.")
    st.markdown(
        """
**Track A — live local traffic capture**
```bash
python scripts/local_intrusion_lab.py capture
```

**Track B — existing trained NIDS model**
```bash
python scripts/local_intrusion_lab.py model-demo
```

**Research experiments (River HAT+ADWIN & IsolationForest novelty)**
```bash
python scripts/stream_replay.py --csv data/processed/cicids2017_sample_100k.csv --label Binary_Label --delay 25
python scripts/novelty_demo.py --csv data/processed/cicids2017_sample_100k.csv --label Binary_Label
```
"""
    )
