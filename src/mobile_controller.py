"""Private-LAN receiver and request-rate detector for Android traffic demos."""
from __future__ import annotations

import hmac
import ipaddress
import json
import threading
import time
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse


WINDOW_SECONDS = 2.0
BURST_THRESHOLD = 10

PAGE = """<!doctype html><html><head><meta name=viewport content="width=device-width,initial-scale=1">
<title>Sentinel Android Traffic Test</title><style>
body{font:17px system-ui;max-width:520px;margin:24px auto;padding:0 16px;background:#0b1220;color:#e5edf8}
.card{background:#111e31;border:1px solid #283a52;border-radius:14px;padding:20px;margin:14px 0}
button{width:100%;padding:19px;margin:8px 0;border:0;border-radius:10px;font-size:18px;font-weight:700;color:white}
.attack{background:#b83232}.benign{background:#087f72}.muted{color:#a9bad0}#state{font-size:25px;font-weight:750}
</style></head><body><h2>Sentinel Android Traffic Test</h2>
<p class=muted>Each tap sends real HTTP requests from this phone to your Sentinel desktop.</p>
<div class=card><div class=muted>Desktop detector status</div><div id=state>BENIGN</div><div id=count class=muted>Requests: 0</div></div>
<div class=card><button class=benign onclick="sendBenign()">Send benign activity</button>
<p class=muted>6 requests at a steady pace.</p><button class=attack onclick="sendBurst()">Send rapid burst</button>
<p class=muted>24 rapid requests to test the desktop's rate detector. This is not an exploit.</p></div>
<div id=message class=muted>Ready.</div><script>
const key=new URLSearchParams(location.search).get('key');const msg=document.getElementById('message');
async function refresh(){try{let r=await fetch('/api/state?key='+encodeURIComponent(key),{cache:'no-store'});if(r.ok){let x=await r.json();let s=document.getElementById('state');s.textContent=x.mode==='ATTACK'?'BURST DETECTED':'BENIGN';s.style.color=x.mode==='ATTACK'?'#ff7575':'#72e1c0';document.getElementById('count').textContent='Requests received: '+x.total+' · current 2s window: '+x.window_count;}}catch(e){}}
async function requestOne(){let r=await fetch('/lab/request?key='+encodeURIComponent(key),{method:'POST',cache:'no-store'});if(!r.ok)throw Error('Desktop returned '+r.status);return r.json();}
async function sendBenign(){msg.textContent='Waiting for the burst window to clear, then sending steady requests…';try{await new Promise(r=>setTimeout(r,2200));for(let i=0;i<6;i++){await requestOne();await new Promise(r=>setTimeout(r,350));}msg.textContent='Sent 6 real requests at a steady pace.';refresh();}catch(e){msg.textContent='Could not reach Sentinel: '+e.message;}}
async function sendBurst(){msg.textContent='Sending rapid requests to the Sentinel desktop…';try{for(let i=0;i<24;i++){await requestOne();await new Promise(r=>setTimeout(r,35));}msg.textContent='Sent 24 requests. Check the desktop for its observed burst result.';refresh();}catch(e){msg.textContent='Could not reach Sentinel: '+e.message;}}
refresh();setInterval(refresh,700);
</script></body></html>"""


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, token, on_traffic):
        super().__init__(address, _Handler)
        self.token = token
        self.on_traffic = on_traffic
        self.mode = "BENIGN"
        self.total = 0
        self.requests_by_peer = defaultdict(deque)
        self.mode_lock = threading.Lock()


class _Handler(BaseHTTPRequestHandler):
    server: _Server

    def _authorized(self):
        supplied = parse_qs(urlparse(self.path).query).get("key", [""])[0]
        try:
            peer_is_private = ipaddress.ip_address(self.client_address[0]).is_private
        except ValueError:
            peer_is_private = False
        return peer_is_private and hmac.compare_digest(supplied, self.server.token)

    def _json(self, status, value):
        body = json.dumps(value).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlparse(self.path).path
        if path not in ("/", "/api/state"):
            self._json(404, {"detail": "Not found"})
            return
        if not self._authorized():
            self._json(403, {"detail": "Open the private Sentinel link shown in the desktop app."})
            return
        if path == "/":
            body = PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        now = time.monotonic()
        peer = self.client_address[0]
        with self.server.mode_lock:
            requests = self.server.requests_by_peer[peer]
            while requests and now - requests[0] > WINDOW_SECONDS:
                requests.popleft()
            state = {"mode": self.server.mode, "total": self.server.total, "window_count": len(requests)}
        self._json(200, state)

    def do_POST(self):
        if urlparse(self.path).path != "/lab/request":
            self._json(404, {"detail": "Not found"})
            return
        if not self._authorized():
            self._json(403, {"detail": "Open the private Sentinel link shown in the desktop app."})
            return
        now = time.monotonic()
        peer = self.client_address[0]
        with self.server.mode_lock:
            requests = self.server.requests_by_peer[peer]
            while requests and now - requests[0] > WINDOW_SECONDS:
                requests.popleft()
            requests.append(now)
            self.server.total += 1
            mode = "ATTACK" if len(requests) >= BURST_THRESHOLD else "BENIGN"
            changed = mode != self.server.mode
            self.server.mode = mode
            event = {"mode": mode, "peer_ip": peer, "total": self.server.total,
                     "window_count": len(requests), "window_seconds": WINDOW_SECONDS,
                     "threshold": BURST_THRESHOLD, "transition": changed}
        self.server.on_traffic(event)
        self._json(200, event)

    def log_message(self, *_args):
        pass


def create_mobile_server(host: str, port: int, token: str, on_traffic):
    """Create a token-protected receiver; callers own serve_forever lifecycle."""
    return _Server((host, int(port)), token, on_traffic)
