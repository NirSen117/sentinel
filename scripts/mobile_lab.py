#!/usr/bin/env python3
"""Sentinel Android-to-Linux traffic lab.

The browser controller sends real HTTP traffic from the Android device to this
Linux host. The optional Scapy capture command records packets from that peer.
The traffic labels are simulation labels, not ground-truth IDS labels.
"""
from __future__ import annotations
import argparse, csv, json, os, socket, threading, time
from collections import defaultdict
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "outputs" / "mobile_lab"
EVENTS = OUT / "mobile_traffic_events.jsonl"
PAGE = r"""<!doctype html>
<html><head><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sentinel Mobile Lab</title>
<style>
body{font:16px system-ui;max-width:620px;margin:24px auto;padding:0 16px;background:#101827;color:#e5edf7}
.card{background:#1b2a3d;border:1px solid #34465d;border-radius:14px;padding:18px;margin:14px 0}
button{width:100%;padding:16px;margin:7px 0;border:0;border-radius:10px;font-weight:700;font-size:16px}
.good{background:#167a52;color:white}.warn{background:#a33b35;color:white}
small,.muted{color:#aab8c9}#log{white-space:pre-wrap;font-size:13px;max-height:260px;overflow:auto}
</style></head><body>
<h2>🛡️ Sentinel Mobile Traffic Lab</h2>
<p class="muted">Android → Linux laptop · same Wi-Fi · authorised lab only</p>
<div class="card"><b>Target laptop</b><p id="target">Loading…</p><small>Requests are sent to this laptop's local lab server.</small></div>
<div class="card">
<button class="good" onclick="sendBenign()">Send benign traffic</button>
<p class="muted">Sends a small number of ordinary HTTP requests.</p>
<button class="warn" onclick="sendSuspicious()">Simulate suspicious request burst</button>
<p class="muted">Sends a bounded burst of requests to this lab server. This is a traffic-pattern simulation, not an exploit or a raw spoofed packet.</p>
</div>
<div class="card"><b>Activity</b><div id="log">Ready.</div></div>
<script>
const log=document.getElementById('log');
document.getElementById('target').textContent=location.host;
function note(s){log.textContent=new Date().toLocaleTimeString()+'  '+s+'\\n'+log.textContent;}
async function sendOne(path){const r=await fetch(path,{method:'GET',cache:'no-store'});return r.ok;}
async function sendBenign(){
  note('Starting benign HTTP activity');
  for(let i=0;i<6;i++){await sendOne('/lab/benign?seq='+i);await new Promise(r=>setTimeout(r,350));}
  note('Completed 6 benign requests');
}
async function sendSuspicious(){
  note('Starting bounded suspicious burst');
  for(let i=0;i<24;i++){await sendOne('/lab/burst?seq='+i);await new Promise(r=>setTimeout(r,35));}
  note('Completed 24 burst requests');
}
</script></body></html>"""

def append_event(peer, kind, seq):
    OUT.mkdir(parents=True, exist_ok=True)
    event={"time_utc":datetime.now(timezone.utc).isoformat(),"peer_ip":peer,
           "event_type":kind,"sequence":seq,
           "note":"Traffic-generator label; not an IDS ground-truth label."}
    with EVENTS.open("a",encoding="utf-8") as f:
        f.write(json.dumps(event)+"\n")

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        u=urlparse(self.path); q=parse_qs(u.query)
        if u.path=="/":
            body=PAGE.encode()
            self.send_response(200); self.send_header("Content-Type","text/html; charset=utf-8")
            self.send_header("Content-Length",str(len(body))); self.end_headers(); self.wfile.write(body); return
        if u.path in ("/lab/benign","/lab/burst"):
            kind="SIMULATED_BENIGN" if u.path.endswith("benign") else "SIMULATED_SUSPICIOUS_BURST"
            append_event(self.client_address[0],kind,q.get("seq",[""])[0])
            body=b"Sentinel lab event recorded\n"
            self.send_response(200); self.send_header("Content-Type","text/plain")
            self.send_header("Content-Length",str(len(body))); self.end_headers(); self.wfile.write(body); return
        self.send_error(404)
    def log_message(self,*args): pass

def serve(host,port):
    server=ThreadingHTTPServer((host,port),Handler)
    print(f"Sentinel mobile lab listening on http://{host}:{port}")
    print("On Android, open http://<LAPTOP_LAN_IP>:%d/ in Chrome."%port)
    print("Keep this server on a trusted private Wi-Fi network; do not port-forward it.")
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()

def capture(iface, phone_ip, duration, output):
    try:
        from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, wrpcap
    except ImportError as e:
        raise SystemExit("Scapy missing. Install: pip install -r requirements-live.txt") from e
    packets=[]
    def got(pkt):
        packets.append(pkt)
        if len(packets)%25==0: print(f"Captured {len(packets)} packets from {phone_ip}...")
    bpf=f"host {phone_ip} and (tcp or udp or icmp)"
    print(f"Capturing on {iface}, filter: {bpf}, duration: {duration}s")
    sniff(iface=iface,filter=bpf,timeout=duration,prn=got,store=False)
    OUT.mkdir(parents=True,exist_ok=True)
    out=Path(output) if output else OUT/"android_phone_capture.pcap"
    if not out.is_absolute(): out=ROOT/out
    out.parent.mkdir(parents=True,exist_ok=True)
    if packets: wrpcap(str(out),packets)
    # Simple 5-tuple packet counters. Not CICFlowMeter-equivalent features.
    flows=defaultdict(lambda:{"packets":0,"bytes":0,"tcp":0,"udp":0,"icmp":0})
    for p in packets:
        ip=p.getlayer(IP) or p.getlayer(IPv6)
        if ip is None: continue
        proto="tcp" if p.haslayer(TCP) else "udp" if p.haslayer(UDP) else "icmp" if p.haslayer(ICMP) else str(ip.nh if hasattr(ip,"nh") else ip.proto)
        sport=int(p[TCP].sport if p.haslayer(TCP) else p[UDP].sport if p.haslayer(UDP) else 0)
        dport=int(p[TCP].dport if p.haslayer(TCP) else p[UDP].dport if p.haslayer(UDP) else 0)
        key=(str(ip.src),sport,str(ip.dst),dport,proto)
        flows[key]["packets"]+=1; flows[key]["bytes"]+=len(p); flows[key][proto if proto in ("tcp","udp","icmp") else "tcp"]+=1
    csvpath=out.with_suffix(".flow_summary.csv")
    with csvpath.open("w",newline="",encoding="utf-8") as f:
        w=csv.writer(f); w.writerow(["src_ip","src_port","dst_ip","dst_port","protocol","packet_count","byte_count","tcp_packets","udp_packets","icmp_packets"])
        for k,v in flows.items(): w.writerow([*k,v["packets"],v["bytes"],v["tcp"],v["udp"],v["icmp"]])
    print(f"Captured packets: {len(packets)}")
    print(f"PCAP: {out}")
    print(f"Basic flow summary (NOT the 70-feature CICIDS schema): {csvpath}")

def main():
    p=argparse.ArgumentParser()
    sub=p.add_subparsers(dest="cmd",required=True)
    s=sub.add_parser("serve"); s.add_argument("--host",default="0.0.0.0"); s.add_argument("--port",type=int,default=8766)
    c=sub.add_parser("capture"); c.add_argument("--iface",required=True); c.add_argument("--phone-ip",required=True)
    c.add_argument("--duration",type=int,default=90); c.add_argument("--output",default=None)
    a=p.parse_args()
    if a.cmd=="serve": serve(a.host,a.port)
    else:
        if a.duration<5 or a.duration>600: raise SystemExit("duration must be between 5 and 600 seconds")
        capture(a.iface,a.phone_ip,a.duration,a.output)
if __name__=="__main__": main()
