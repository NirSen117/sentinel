"""Tk desktop console for live Sentinel monitoring."""
from __future__ import annotations

import json
import queue
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any

from sentinel.capture.scapy_adapter import ScapyCaptureWorker
from sentinel.config import data_home, save_config
from sentinel.engine import DetectionEngine


class MainWindow(tk.Tk):
    def __init__(self, config: dict[str, Any]) -> None:
        super().__init__()
        self.config_data = config
        self.title("Sentinel V1.2.7 | Adaptive Threat Monitor")
        self.geometry("1180x760")
        self.minsize(940, 620)
        self.configure(bg="#f4f6f9")
        self.events: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=6000)
        self.engine = DetectionEngine(config, self._enqueue_event)
        self._closing = False
        self._packet_rows = 0
        self._build_styles()
        self._build_ui()
        self._refresh_model_status()
        self._refresh_modules()
        self._refresh_diagnostics()
        self.after(180, self._drain_events)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _enqueue_event(self, event: dict[str, Any]) -> None:
        try:
            self.events.put_nowait(event)
        except queue.Full:
            # UI pressure must not block live packet capture.
            pass

    def _build_styles(self) -> None:
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("TFrame", background="#f4f6f9")
        style.configure("Card.TFrame", background="#ffffff", relief="solid", borderwidth=1)
        style.configure("TLabel", background="#f4f6f9", foreground="#202938", font=("Segoe UI", 10))
        style.configure("Header.TLabel", font=("Segoe UI", 19, "bold"), foreground="#172b4d")
        style.configure("Subheader.TLabel", font=("Segoe UI", 9), foreground="#667085")
        style.configure("Metric.TLabel", background="#ffffff", font=("Segoe UI", 23, "bold"), foreground="#172b4d")
        style.configure("MetricName.TLabel", background="#ffffff", font=("Segoe UI", 9), foreground="#667085")
        style.configure("Treeview", rowheight=25, font=("Segoe UI", 9), background="#ffffff", fieldbackground="#ffffff")
        style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"))
        style.configure("TNotebook", background="#f4f6f9", borderwidth=0)
        style.configure("TNotebook.Tab", padding=(15, 8), font=("Segoe UI", 9, "bold"))
        style.configure("Primary.TButton", padding=(14, 8), font=("Segoe UI", 9, "bold"))
        style.configure("TButton", padding=(10, 7))

    def _build_ui(self) -> None:
        header = ttk.Frame(self, padding=(22, 18, 22, 10))
        header.pack(fill="x")
        ttk.Label(header, text="SENTINEL V1.2.7", style="Header.TLabel").pack(anchor="w")
        ttk.Label(header, text="AN ADAPTIVE AND MODULAR FRAMEWORK FOR DETECTING EVOLVING CYBER THREATS", style="Subheader.TLabel").pack(anchor="w", pady=(2, 0))

        controls = ttk.Frame(self, padding=(22, 8, 22, 14))
        controls.pack(fill="x")
        ttk.Label(controls, text="Capture interface:").pack(side="left")
        self.interface_var = tk.StringVar(value=config_value(self.config_data, "capture", "interface", ""))
        self.interface_combo = ttk.Combobox(controls, textvariable=self.interface_var, width=34, state="normal")
        self.interface_combo.pack(side="left", padx=(8, 12))
        interfaces = ScapyCaptureWorker.interfaces()
        self.interface_combo["values"] = ["(default)"] + interfaces
        if not self.interface_var.get():
            self.interface_var.set("(default)")
        elif self.interface_var.get() not in interfaces:
            self.interface_combo["values"] = ["(default)", self.interface_var.get()] + interfaces
        self.start_button = ttk.Button(controls, text="Start live capture", style="Primary.TButton", command=self._start_capture)
        self.start_button.pack(side="left", padx=(0, 8))
        self.stop_button = ttk.Button(controls, text="Stop", command=self._stop_capture, state="disabled")
        self.stop_button.pack(side="left")
        self.status_var = tk.StringVar(value="●  Stopped")
        ttk.Label(controls, textvariable=self.status_var, foreground="#667085").pack(side="right")

        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=22, pady=(0, 20))
        self.dashboard_tab = ttk.Frame(self.notebook, padding=15)
        self.modules_tab = ttk.Frame(self.notebook, padding=15)
        self.models_tab = ttk.Frame(self.notebook, padding=15)
        self.alerts_tab = ttk.Frame(self.notebook, padding=15)
        self.adaptive_tab = ttk.Frame(self.notebook, padding=15)
        self.diagnostics_tab = ttk.Frame(self.notebook, padding=15)
        self.notebook.add(self.dashboard_tab, text="Live dashboard")
        self.notebook.add(self.modules_tab, text="Modules")
        self.notebook.add(self.models_tab, text="Trained models")
        self.notebook.add(self.alerts_tab, text="Alerts")
        self.notebook.add(self.adaptive_tab, text="Adaptive Learning")
        self.notebook.add(self.diagnostics_tab, text="Diagnostics")
        self._build_dashboard()
        self._build_modules()
        self._build_models()
        self._build_alerts()
        self._build_adaptive()
        self._build_diagnostics()

    def _build_dashboard(self) -> None:
        metrics = ttk.Frame(self.dashboard_tab)
        metrics.pack(fill="x", pady=(0, 14))
        self.metric_vars = {name: tk.StringVar(value="0") for name in ("Packets", "Bytes", "Flows", "Alerts")}
        for index, name in enumerate(self.metric_vars):
            card = ttk.Frame(metrics, style="Card.TFrame", padding=(16, 11))
            card.grid(row=0, column=index, sticky="nsew", padx=(0 if index == 0 else 8, 0))
            metrics.columnconfigure(index, weight=1)
            ttk.Label(card, text=name.upper(), style="MetricName.TLabel").pack(anchor="w")
            ttk.Label(card, textvariable=self.metric_vars[name], style="Metric.TLabel").pack(anchor="w", pady=(6, 0))

        ttk.Label(self.dashboard_tab, text="LIVE PACKET METADATA", font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(0, 6))
        columns = ("time", "source", "destination", "protocol", "bytes")
        self.packet_tree = ttk.Treeview(self.dashboard_tab, columns=columns, show="headings", height=18)
        for key, title, width in (("time", "TIME", 100), ("source", "SOURCE", 250),
                                  ("destination", "DESTINATION", 250), ("protocol", "PROTOCOL", 110),
                                  ("bytes", "BYTES", 90)):
            self.packet_tree.heading(key, text=title)
            self.packet_tree.column(key, width=width, anchor="w")
        self.packet_tree.pack(fill="both", expand=True)
        ttk.Label(self.dashboard_tab,
                  text="Only packet/flow metadata is displayed. Payload contents are not stored by this application.",
                  style="Subheader.TLabel").pack(anchor="w", pady=(8, 0))

    def _build_modules(self) -> None:
        ttk.Label(self.modules_tab, text="Enable only the capabilities required on this system.",
                  font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(0, 12))
        self.module_vars: dict[str, tk.BooleanVar] = {}
        for module in self.engine.module_manager.descriptions():
            module_id = module["module_id"]
            row = ttk.Frame(self.modules_tab, style="Card.TFrame", padding=14)
            row.pack(fill="x", pady=6)
            enabled = bool(self.config_data.get("modules", {}).get(module_id, False))
            variable = tk.BooleanVar(value=enabled)
            self.module_vars[module_id] = variable
            check = ttk.Checkbutton(row, text=module["display_name"], variable=variable,
                                    command=lambda key=module_id: self._toggle_module(key))
            check.pack(anchor="w")
            ttk.Label(row, text=module["description"], wraplength=850).pack(anchor="w", padx=(24, 0), pady=(4, 0))
            ttk.Label(row, text=f"Input contract: {module['input_type']}", style="Subheader.TLabel").pack(anchor="w", padx=(24, 0), pady=(4, 0))
        ttk.Label(self.modules_tab,
                  text="Third-party modules can be installed under the Sentinel data/plugins directory. See AGENT_HANDOFF.md for the plugin contract.",
                  wraplength=900, style="Subheader.TLabel").pack(anchor="w", pady=(14, 0))
        for error in self.engine.module_manager.plugin_errors:
            ttk.Label(self.modules_tab, text=f"Plugin load error: {error}", foreground="#b42318").pack(anchor="w")

    def _build_models(self) -> None:
        ttk.Label(self.models_tab, text="Connect your trained model artifacts", font=("Segoe UI", 13, "bold")).pack(anchor="w")
        ttk.Label(self.models_tab,
                  text="Each model directory must contain manifest.json and the trained artifact referenced by that manifest. Feature order and mapping are validated at inference time.",
                  wraplength=900).pack(anchor="w", pady=(5, 12))
        self.model_status_vars: dict[str, tk.StringVar] = {}
        for module_id, title, folder in (
            ("nids", "Network IDS model", data_home() / "models" / "nids"),
            ("endpoint_malware", "Endpoint malware model", data_home() / "models" / "endpoint_malware"),
        ):
            frame = ttk.Frame(self.models_tab, style="Card.TFrame", padding=14)
            frame.pack(fill="x", pady=7)
            ttk.Label(frame, text=title, font=("Segoe UI", 10, "bold")).pack(anchor="w")
            variable = tk.StringVar(value=self.engine.model_status().get(module_id, "Not configured"))
            self.model_status_vars[module_id] = variable
            ttk.Label(frame, textvariable=variable, wraplength=850).pack(anchor="w", pady=(5, 8))
            ttk.Button(frame, text="Choose model directory…",
                       command=lambda key=module_id, default=folder: self._choose_model(key, default)).pack(anchor="w")
        warning = ("Security: only load model files produced by your team. joblib/pickle artifacts can execute code during loading.\n"
                   "A CIC-MALMem2022 memory-feature model is not automatically compatible with live process telemetry; the input schemas must match.")
        ttk.Label(self.models_tab, text=warning, foreground="#9a3412", wraplength=900).pack(anchor="w", pady=(12, 0))

    def _build_alerts(self) -> None:
        columns = ("created", "module", "severity", "source", "destination", "label", "confidence")
        self.alert_tree = ttk.Treeview(self.alerts_tab, columns=columns, show="headings", height=20)
        for key, title, width in (("created", "TIME", 175), ("module", "MODULE", 130), ("severity", "SEVERITY", 90),
                                  ("source", "SOURCE / PROCESS", 190), ("destination", "DESTINATION / PID", 190),
                                  ("label", "MODEL LABEL", 150), ("confidence", "CONFIDENCE", 100)):
            self.alert_tree.heading(key, text=title)
            self.alert_tree.column(key, width=width, anchor="w")
        self.alert_tree.pack(fill="both", expand=True)
        ttk.Button(self.alerts_tab, text="Refresh stored alerts", command=self._load_alerts).pack(anchor="w", pady=(10, 0))
        self._load_alerts()

    def _build_adaptive(self) -> None:
        ttk.Label(self.adaptive_tab, text="CONCEPT DRIFT MONITORING",
                  font=("Segoe UI", 13, "bold")).pack(anchor="w")
        ttk.Label(self.adaptive_tab,
                  text="Sentinel monitors live feature distributions with Page-Hinkley detectors. Drift signals trigger review; they do not automatically retrain on unlabelled traffic.",
                  wraplength=900).pack(anchor="w", pady=(5, 12))
        self.adaptive_vars = {key: tk.StringVar(value="—") for key in
                              ("enabled", "observations", "drift_count", "feedback_count", "last_drift")}
        metrics = ttk.Frame(self.adaptive_tab)
        metrics.pack(fill="x", pady=(0, 12))
        for i, (key, var) in enumerate(self.adaptive_vars.items()):
            card = ttk.Frame(metrics, style="Card.TFrame", padding=12)
            card.grid(row=0, column=i, sticky="nsew", padx=(0, 6))
            metrics.columnconfigure(i, weight=1)
            ttk.Label(card, text=key.replace("_", " ").upper(), style="MetricName.TLabel").pack(anchor="w")
            ttk.Label(card, textvariable=var, style="Metric.TLabel", wraplength=170).pack(anchor="w", pady=(5, 0))
        ttk.Label(self.adaptive_tab, text="RECENT DRIFT SIGNALS",
                  font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(8, 6))
        cols = ("time", "feature", "value", "score", "detector")
        self.drift_tree = ttk.Treeview(self.adaptive_tab, columns=cols, show="headings", height=13)
        for key, title, width in (("time", "DETECTED AT", 230), ("feature", "FEATURE", 220),
                                  ("value", "OBSERVED VALUE", 150), ("score", "DRIFT SCORE", 130),
                                  ("detector", "DETECTOR", 150)):
            self.drift_tree.heading(key, text=title)
            self.drift_tree.column(key, width=width, anchor="w")
        self.drift_tree.pack(fill="both", expand=True)
        actions = ttk.Frame(self.adaptive_tab)
        actions.pack(fill="x", pady=(10, 0))
        ttk.Button(actions, text="Refresh adaptive status",
                   command=self._refresh_adaptive).pack(side="left")
        ttk.Label(actions, text="Model updates require trusted labels and validation before promotion.",
                  style="Subheader.TLabel").pack(side="right")
        self._refresh_adaptive()

    def _refresh_adaptive(self) -> None:
        if not hasattr(self, "adaptive_vars"):
            return
        status = self.engine.adaptive_status()
        for key in ("enabled", "observations", "drift_count", "feedback_count"):
            self.adaptive_vars[key].set(str(status.get(key, "—")))
        last = status.get("last_drift")
        self.adaptive_vars["last_drift"].set(last["feature"] if last else "No drift")
        for item in self.drift_tree.get_children():
            self.drift_tree.delete(item)
        for signal in status.get("recent_signals", []):
            self.drift_tree.insert("", "end", values=(
                signal["detected_at"], signal["feature"], f'{signal["value"]:.4g}',
                f'{signal["score"]:.3f}', signal["detector"]))

    def _build_diagnostics(self) -> None:
        self.diagnostics_text = tk.Text(self.diagnostics_tab, height=24, wrap="word", font=("Consolas", 9),
                                        bg="#ffffff", fg="#202938", relief="solid", borderwidth=1)
        self.diagnostics_text.pack(fill="both", expand=True)
        ttk.Button(self.diagnostics_tab, text="Refresh diagnostics", command=self._refresh_diagnostics).pack(anchor="w", pady=(10, 0))

    def _start_capture(self) -> None:
        selected = self.interface_var.get().strip()
        if selected in {"", "(default)"}:
            selected = None
        self.config_data.setdefault("capture", {})["interface"] = selected or ""
        try:
            self.engine.start_capture(selected)
            self.start_button.configure(state="disabled")
            self.stop_button.configure(state="normal")
            self.status_var.set("●  Starting live capture")
        except Exception as exc:
            messagebox.showerror("Capture error", str(exc))

    def _stop_capture(self) -> None:
        self.engine.stop_capture()
        self.start_button.configure(state="normal")
        self.stop_button.configure(state="disabled")
        self.status_var.set("●  Stopped")

    def _toggle_module(self, module_id: str) -> None:
        enabled = self.module_vars[module_id].get()
        try:
            self.engine.set_module_enabled(module_id, enabled)
            self.config_data.setdefault("modules", {})[module_id] = enabled
            save_config(self.config_data)
            self._refresh_modules()
        except Exception as exc:
            self.module_vars[module_id].set(not enabled)
            messagebox.showerror("Module error", str(exc))

    def _refresh_modules(self) -> None:
        # State is reflected by the checkboxes and the live endpoint status.
        endpoint = self.engine.module_manager.get("endpoint_telemetry")
        self.endpoint_status = getattr(endpoint, "status", "Unknown")

    def _choose_model(self, module_id: str, default_dir: Path) -> None:
        selected = filedialog.askdirectory(initialdir=str(default_dir if default_dir.exists() else data_home() / "models"),
                                           title="Select model directory containing manifest.json")
        if not selected:
            return
        try:
            self.engine.load_model(module_id, selected)
            self.config_data.setdefault("models", {})["nids_dir" if module_id == "nids" else "endpoint_malware_dir"] = selected
            save_config(self.config_data)
            self._refresh_model_status()
        except Exception as exc:
            messagebox.showerror("Model load failed", str(exc))

    def _refresh_model_status(self) -> None:
        states = self.engine.model_status()
        for key, variable in self.model_status_vars.items():
            variable.set(states.get(key, "Not configured"))

    def _refresh_diagnostics(self) -> None:
        from sentinel.cli import diagnostics
        payload = diagnostics()
        payload["model_status"] = self.engine.model_status()
        payload["module_plugins"] = self.engine.module_manager.descriptions()
        payload["plugin_load_errors"] = self.engine.module_manager.plugin_errors
        self.diagnostics_text.configure(state="normal")
        self.diagnostics_text.delete("1.0", "end")
        self.diagnostics_text.insert("1.0", json.dumps(payload, indent=2))
        self.diagnostics_text.configure(state="disabled")

    def _load_alerts(self) -> None:
        for item in self.alert_tree.get_children():
            self.alert_tree.delete(item)
        for row in self.engine.recent_alerts(200):
            self.alert_tree.insert("", "end", values=(row["created_at"], row["module_id"], row["severity"],
                                                        row["source"], row["destination"], row["label"],
                                                        f"{row['confidence']:.1%}" if row["confidence"] is not None else ""))

    def _drain_events(self) -> None:
        if self._closing:
            return
        processed = 0
        while processed < 400:
            try:
                event = self.events.get_nowait()
            except queue.Empty:
                break
            processed += 1
            kind = event.get("type")
            if kind == "packet":
                packet = event["packet"]
                source = f"{packet.src_ip}:{packet.src_port}" if packet.src_port else packet.src_ip
                destination = f"{packet.dst_ip}:{packet.dst_port}" if packet.dst_port else packet.dst_ip
                self.packet_tree.insert("", 0, values=(packet.time_label, source, destination, packet.protocol, packet.length))
                self._packet_rows += 1
                while self._packet_rows > int(self.config_data.get("ui", {}).get("max_packet_rows", 250)):
                    children = self.packet_tree.get_children()
                    if not children:
                        break
                    self.packet_tree.delete(children[-1])
                    self._packet_rows -= 1
                self._update_metrics(event.get("stats", {}))
            elif kind in {"flow_summary", "alert", "endpoint_alert"}:
                self._update_metrics(event.get("stats", {"alerts": event.get("alert_count")}))
                self._load_alerts()
            elif kind == "capture_state":
                running = bool(event.get("running"))
                self.status_var.set(f"●  Capturing on {event.get('interface', 'default')}" if running else "●  Stopped")
                self.start_button.configure(state="disabled" if running else "normal")
                self.stop_button.configure(state="normal" if running else "disabled")
            elif kind == "capture_error":
                self.status_var.set("●  Capture error")
                self.start_button.configure(state="normal")
                self.stop_button.configure(state="disabled")
                messagebox.showerror("Live capture failed", event.get("message", "Unknown capture error"))
            elif kind == "module_error":
                self.status_var.set(f"●  Module issue: {event.get('module_id', 'unknown')}")
            elif kind == "model_state":
                self._refresh_model_status()
            elif kind == "concept_drift":
                self._refresh_adaptive()
            elif kind == "endpoint_summary":
                self.endpoint_status = f"Collecting telemetry ({event.get('process_count', 0)} processes observed)"
        self.after(180, self._drain_events)

    def _update_metrics(self, stats: dict[str, Any]) -> None:
        if not stats:
            return
        self.metric_vars["Packets"].set(f"{int(stats.get('packets', 0)):,}")
        self.metric_vars["Bytes"].set(format_bytes(int(stats.get("bytes", 0))))
        self.metric_vars["Flows"].set(f"{int(stats.get('flows', 0)):,}")
        self.metric_vars["Alerts"].set(f"{int(stats.get('alerts', self.engine.alert_count)):,}")

    def _on_close(self) -> None:
        self._closing = True
        try:
            self.config_data.setdefault("capture", {})["interface"] = self.interface_var.get() if self.interface_var.get() != "(default)" else ""
            save_config(self.config_data)
            self.engine.close()
        finally:
            self.destroy()


def config_value(config: dict[str, Any], section: str, key: str, default: Any) -> Any:
    return config.get(section, {}).get(key, default)


def format_bytes(value: int) -> str:
    size = float(max(0, value))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"
