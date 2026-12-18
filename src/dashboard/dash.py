#!/usr/bin/env python3
"""Mirage IT dashboard (P25 CET231). Python stdlib only.
Binds to the Admin network only (10.99.0.10:2017). Every /api call needs the token in header X-Token
(token file ~/p25/secrets/dash_token, mode 600). No cookies, so no CSRF. Actions reuse the controller's own functions
and are logged to the evidence timeline as dash_action events."""
import json, os, sys, time, hmac, threading, subprocess, ipaddress, collections
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
sys.path.insert(0, "/home/abot/p25/controller")
import mirage as m

BIND = ("10.99.0.10", 2017)
TOKEN = open("/home/abot/p25/secrets/dash_token").read().strip()
EVE = m.LOGS + "/suricata/eve.json"
HTML = os.path.join(os.path.dirname(os.path.abspath(__file__)), "index.html")
COWRIE = {"d2-101", "d2-102", "d2-103", "d3-31", "d3-32"}
LOCK = threading.Lock()
ids = {"off": 0, "sig": collections.Counter(), "last": collections.deque(maxlen=40)}
cache = {"t": 0, "data": None}


def sh(args, timeout=8):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout).stdout
    except Exception:
        return ""


def read_ids():
    """Read new Suricata alerts from eve.json (incremental, by byte offset)."""
    try:
        sz = os.path.getsize(EVE)
    except OSError:
        return
    if sz < ids["off"]:
        ids["off"] = 0
    if ids["off"] == 0 and sz > 5000000:
        ids["off"] = sz - 5000000
    with open(EVE, "rb") as f:
        f.seek(ids["off"])
        data = f.read()
    nl = data.rfind(b"\n")
    if nl < 0:
        return
    ids["off"] += nl + 1
    for line in data[:nl + 1].splitlines():
        if b'"alert"' not in line:
            continue
        try:
            j = json.loads(line)
        except Exception:
            continue
        if j.get("event_type") != "alert":
            continue
        a = j.get("alert", {})
        ids["sig"]["%s  %s" % (a.get("signature_id"), a.get("signature"))] += 1
        ids["last"].appendleft({"ts": j.get("timestamp", "")[:19].replace("T", " "), "src": j.get("src_ip"),
                                "dst": j.get("dest_ip"), "sid": a.get("signature_id"), "sig": a.get("signature")})


def tail_timeline(n=400):
    try:
        with open(m.TL, "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - 300000))
            lines = f.read().splitlines()[-n:]
    except OSError:
        return []
    out = []
    for line in lines:
        try:
            out.append(json.loads(line))
        except Exception:
            pass
    return out


def sensor_of(decoy):
    d = str(decoy)
    return "ids" if d.startswith("ids:") else ("cowrie" if d in COWRIE else "decoy")


def build_state():
    now = time.time()
    if cache["data"] and now - cache["t"] < 1.5:
        return cache["data"]
    read_ids()
    st = m.load()
    running = set(sh(["docker", "ps", "--format", "{{.Names}}"]).split())
    decoys = sorted(m.decoy_names())
    rc, out = m.pf("pfctl -t QUARANTINE -T show 2>/dev/null")
    table = [x.strip() for x in out.splitlines() if x.strip() and x.strip() != "192.0.2.254"] if rc == 0 else []
    ev = tail_timeline()
    sources, counts = {}, collections.Counter()
    for e in ev:
        k = e.get("event")
        s = e.get("src")
        if k == "touch":
            sen = sensor_of(e.get("decoy"))
            counts[sen] += 1
            x = sources.setdefault(s, {"src": s, "first_t": e.get("touch_ts"), "first_sensor": e.get("decoy"),
                                       "alarm_s": e.get("alarm_delay_s"), "touches": 0, "tier": e.get("tier", "quarantine"),
                                       "protected": e.get("protected"), "q_s": None, "status": "seen"})
            x["touches"] += 1
            x["last_t"] = e.get("t")
        elif k == "quarantine" and s in sources:
            sources[s]["q_s"] = e.get("touch_to_quarantine_s")
            sources[s]["status"] = "quarantined" if e.get("ok") else "quarantine FAILED"
        elif k in ("release", "auto_release") and s in sources:
            sources[s]["status"] = "released" if k == "release" else "auto-released"
    quarantined = [{"ip": ip, "since": v.get("quarantined"), "age_s": round(now - v.get("quarantined", now)),
                    "pf_ok": v.get("pf_ok", True), "in_pf": ip in table} for ip, v in st.get("quarantined", {}).items()]
    feed = [e for e in ev if e.get("event") not in ("reassert",)][-80:][::-1]
    data = {"now": now, "profile": st.get("profile"), "ttl": st.get("ttl", 600), "epoch": st.get("epoch"),
            "controller": sh(["systemctl", "is-active", "mirage-controller"]).strip(),
            "ids_running": "p25-ids" in running, "pf_ok": rc == 0, "pf_table": table,
            "decoys": [{"name": d, "up": d in running, "kind": "cowrie" if d in COWRIE else "shallow"} for d in decoys],
            "hr_db": "hr-db" in running, "twin": "twin-hr-db" in running,
            "quarantined": quarantined, "sources": sorted(sources.values(), key=lambda x: -(x.get("last_t") or 0))[:12],
            "counts": counts, "top_sigs": ids["sig"].most_common(8), "ids_last": list(ids["last"])[:12], "events": feed}
    cache["t"], cache["data"] = now, data
    return data


def valid_ip(ip):
    try:
        return str(ipaddress.ip_address(str(ip)))
    except ValueError:
        return None


def do_action(body, who):
    a = body.get("action")
    with LOCK:
        if a == "profile" and body.get("value") in ("A", "B", "C"):
            m.cli(["profile", body["value"]])
        elif a == "reset":
            m.cli(["reset"])
        elif a == "release_all":
            m.release("all")
        elif a == "release":
            ip = valid_ip(body.get("ip"))
            if not ip:
                return 400, "bad ip"
            m.release(ip)
        elif a == "quarantine":
            ip = valid_ip(body.get("ip"))
            if not ip:
                return 400, "bad ip"
            if m.protected(ip):
                return 400, "protected address (admin net, gateway, decoy, server or outside the lab)"
            if ip in m.load().get("quarantined", {}):
                return 400, "already quarantined"
            m.quarantine(ip, time.time())
        elif a == "ttl":
            try:
                v = int(body.get("value"))
            except (TypeError, ValueError):
                return 400, "bad ttl"
            if not 0 <= v <= 86400:
                return 400, "ttl must be 0..86400"
            st = m.load(); st["ttl"] = v; m.save(st)
        else:
            return 400, "unknown action"
        m.tl({"event": "dash_action", "action": a, "ip": body.get("ip"), "value": body.get("value"), "by": who})
        cache["data"] = None
    return 200, "ok"


class H(BaseHTTPRequestHandler):
    server_version = "MirageDash"
    sys_version = ""

    def log_message(self, fmt, *args):
        pass

    def send(self, code, body, ctype="application/json"):
        b = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'")
        self.end_headers()
        self.wfile.write(b)

    def authed(self):
        return hmac.compare_digest(self.headers.get("X-Token", "").encode(), TOKEN.encode())

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            return self.send(200, open(HTML, "rb").read(), "text/html")
        if self.path == "/api/state":
            if not self.authed():
                return self.send(401, '{"error":"token"}')
            return self.send(200, json.dumps(build_state()))
        self.send(404, '{"error":"not found"}')

    def do_POST(self):
        if self.path != "/api/action":
            return self.send(404, '{"error":"not found"}')
        if not self.authed():
            return self.send(401, '{"error":"token"}')
        n = int(self.headers.get("Content-Length", "0") or 0)
        if n > 2048:
            return self.send(413, '{"error":"too large"}')
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return self.send(400, '{"error":"bad json"}')
        code, msg = do_action(body, self.client_address[0])
        self.send(code, json.dumps({"result": msg}))


if __name__ == "__main__":
    ThreadingHTTPServer(BIND, H).serve_forever()
