#!/usr/bin/env python3
"""Safe, localhost-only Sentinel intrusion demonstration for Linux."""
from __future__ import annotations
import argparse, json, os, shutil, signal, socket, subprocess, sys, threading, time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CAPTURE_DIR = ROOT / "outputs" / "captures"
DEMO_DIR = ROOT / "outputs" / "demo"

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"Sentinel localhost lab server\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *_args):
        pass

def capture_demo():
    """Generate ordinary HTTP requests and bounded TCP connection probes to localhost."""
    tcpdump = shutil.which("tcpdump")
    if not tcpdump:
        raise SystemExit("tcpdump is not installed. Install it with: sudo apt install tcpdump")
    CAPTURE_DIR.mkdir(parents=True, exist_ok=True)
    pcap = CAPTURE_DIR / "sentinel_localhost_demo.pcap"
    metadata = CAPTURE_DIR / "sentinel_localhost_demo.json"

    # Capture only loopback traffic to/from 127.0.0.1; never scans external hosts.
    cmd = ["sudo", tcpdump, "-i", "lo", "-nn", "-s", "0", "-U",
           "-w", str(pcap), "host", "127.0.0.1"]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    server = HTTPServer(("127.0.0.1", 8765), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        time.sleep(1.2)
        # Normal activity: eight local HTTP GET requests.
        for _ in range(8):
            with socket.create_connection(("127.0.0.1", 8765), timeout=1.5) as s:
                s.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                while s.recv(4096):
                    pass
        # Controlled scan-like pattern: connection attempts to 20 localhost ports only.
        # The local HTTP service is the only intentionally opened test service.
        for port in range(8750, 8770):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.15):
                    pass
            except OSError:
                pass
        time.sleep(1)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        proc.send_signal(signal.SIGINT)
        try:
            _out, err = proc.communicate(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            _out, err = proc.communicate()
    if proc.returncode not in (0, 130, -signal.SIGINT):
        raise SystemExit("tcpdump did not finish cleanly: " + (err or "")[-1000:])
    if not pcap.exists() or pcap.stat().st_size == 0:
        raise SystemExit("Capture file was not created. Check tcpdump permissions.")
    meta = {
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "capture_file": str(pcap.relative_to(ROOT)),
        "interface": "lo",
        "capture_filter": "host 127.0.0.1",
        "normal_activity": "8 HTTP GET requests to 127.0.0.1:8765",
        "probe_activity": "20 bounded TCP connection attempts to 127.0.0.1 ports 8750-8769",
        "scope": "localhost only; no external targets",
        "note": "PCAP is raw packet capture, not CICIDS2017 flow-feature CSV."
    }
    metadata.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print("Local traffic capture completed.")
    print(f"PCAP: {pcap}")
    print(f"Metadata: {metadata}")
    print("Next: inspect with Wireshark, or convert using a compatible flow extractor.")
    print("Do not upload the raw PCAP to Sentinel's NIDS CSV uploader.")

def model_demo(rows_per_class=10):
    """Score real labelled rows from the repository's bundled CICIDS2017 sample."""
    import pandas as pd
    sys.path.insert(0, str(ROOT))
    from src.platform_inference import predict_nids
    from src.event_store import save_events
    from src.reporting import write_investigation_report

    sample_path = ROOT / "data" / "processed" / "cicids2017_sample_100k.csv"
    if not sample_path.exists():
        raise SystemExit(f"Bundled sample not found: {sample_path}")
    source = pd.read_csv(sample_path, low_memory=False)
    if "Binary_Label" not in source.columns:
        raise SystemExit("Bundled sample has no Binary_Label column.")
    benign = source[source["Binary_Label"] == 0].sample(
        n=min(rows_per_class, int((source["Binary_Label"] == 0).sum())), random_state=17)
    attack = source[source["Binary_Label"] == 1].sample(
        n=min(rows_per_class, int((source["Binary_Label"] == 1).sum())), random_state=17)
    chosen = pd.concat([benign, attack]).sample(frac=1, random_state=17).reset_index(drop=True)
    expected = chosen["Binary_Label"].map({0: "BENIGN", 1: "ATTACK"}).reset_index(drop=True)
    # Strip labels so inference sees only the feature columns.
    feature_frame = chosen.drop(columns=[c for c in ("Label", "Binary_Label", "Multi_Label") if c in chosen.columns])
    result = predict_nids(feature_frame, task="binary", model_name="LGBMClassifier")
    save_events("NIDS", result, "bundled_CICIDS2017_demo_sample", feature_frame)
    output = pd.concat([feature_frame, result], axis=1)
    output["dataset_reference_label"] = expected
    output["matches_reference_label"] = output["prediction_label"] == output["dataset_reference_label"]
    DEMO_DIR.mkdir(parents=True, exist_ok=True)
    csv_out = DEMO_DIR / "sentinel_cicids2017_demo_predictions.csv"
    report_out = DEMO_DIR / "sentinel_cicids2017_demo_report.html"
    output.to_csv(csv_out, index=False)
    write_investigation_report(result, "NIDS", report_out, "Bundled CICIDS2017 sample (reference labels retained separately)")
    print(f"Scored {len(output)} bundled CICIDS2017 records with LGBMClassifier (binary).")
    print("\nPrediction counts:")
    print(result["prediction_label"].value_counts().to_string())
    print(f"\nAgreement with sample reference labels: {output['matches_reference_label'].mean():.3f}")
    print(f"Predictions CSV: {csv_out}")
    print(f"Investigation report: {report_out}")
    print("This is a reproducible dataset inference demo, not inference on the PCAP captured by capture mode.")

def main():
    p = argparse.ArgumentParser(description="Sentinel localhost traffic lab and CICIDS2017 model demo")
    sub = p.add_subparsers(dest="mode", required=True)
    sub.add_parser("capture", help="Generate/capture bounded localhost-only traffic (requires tcpdump)")
    m = sub.add_parser("model-demo", help="Run Sentinel NIDS on bundled labelled CICIDS2017 sample rows")
    m.add_argument("--rows-per-class", type=int, default=10)
    a = p.parse_args()
    if a.mode == "capture":
        capture_demo()
    else:
        if not 1 <= a.rows_per_class <= 1000:
            raise SystemExit("--rows-per-class must be between 1 and 1000")
        model_demo(a.rows_per_class)

if __name__ == "__main__":
    main()
