#!/usr/bin/env python3
import json, os, subprocess, sys, time, glob, ipaddress, datetime, re
HOME = "/home/abot/p25"; SEC = HOME + "/secrets"; LOGS = HOME + "/logs"; EVD = HOME + "/evidence"
STATE = HOME + "/controller/state.json"; TL = EVD + "/timeline.jsonl"; OFFS = HOME + "/controller/offsets.json"
PF = "admin@10.99.0.1"; REAL = "10.10.3.20"; TWIN = "10.10.9.20"; REAL_CT = "hr-db"
HI_SIDS = ("2500001", "2500002")
DUP = {}
DECOYS = ["10.10.2.%d" % i for i in range(101, 113)] + ["10.10.3.31", "10.10.3.32", "10.10.3.33"]
SSH = ["ssh", "-i", SEC + "/ctl_ed25519", "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "ConnectTimeout=4",
       "-o", "UserKnownHostsFile=" + SEC + "/known_hosts_ctl", "-o", "StrictHostKeyChecking=accept-new",
       "-o", "ControlMaster=auto", "-o", "ControlPath=/tmp/p25-ctl-%C", "-o", "ControlPersist=600"]
os.makedirs(EVD, exist_ok=True)

def pf(cmd, timeout=8):
    try:
        r = subprocess.run(SSH + [PF, cmd], capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout.strip()
    except Exception as e:
        return 255, str(e)

def load():
    try:
        return json.load(open(STATE))
    except Exception:
        return {"profile": "C", "epoch": 0, "quarantined": {}}

def save(s):
    tmp = STATE + ".tmp"
    json.dump(s, open(tmp, "w")); os.replace(tmp, STATE)

def tl(ev):
    ev["t"] = time.time()
    with open(TL, "a") as f:
        f.write(json.dumps(ev) + "\n")
    print(json.dumps(ev), flush=True)

def protected(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    if a in ipaddress.ip_network("10.99.0.0/24") or int(a) & 0xff == 1 or ip in DECOYS or ip in (REAL, TWIN):
        return True
    return not (a in ipaddress.ip_network("10.10.0.0/16") or a in ipaddress.ip_network("10.66.0.0/24"))

def server_drop(ip, add=True):
    pid = subprocess.run(["docker", "inspect", "-f", "{{.State.Pid}}", REAL_CT], capture_output=True, text=True).stdout.strip()
    if not pid or pid == "0":
        return False
    base = ["nsenter", "-t", pid, "-n", "iptables"]
    have = subprocess.run(base + ["-C", "INPUT", "-s", ip, "-j", "DROP"], capture_output=True).returncode == 0
    if add and not have:
        return subprocess.run(base + ["-I", "INPUT", "-s", ip, "-j", "DROP"], capture_output=True).returncode == 0
    if not add and have:
        return subprocess.run(base + ["-D", "INPUT", "-s", ip, "-j", "DROP"], capture_output=True).returncode == 0
    return True

def quarantine(ip, t_touch):
    t0 = time.time()
    rc, out = pf("pfctl -t QUARANTINE -T add %s >/dev/null 2>&1; pfctl -t QUARANTINE -T show 2>/dev/null | grep -c ' %s$'; pfctl -k %s -k %s >/dev/null 2>&1; echo cut" % (ip, ip, ip, REAL))
    t_q = time.time()
    parts = out.split()
    ok = rc == 0 and len(parts) > 0 and parts[0] == "1"
    drop = server_drop(ip)
    t_s = time.time()
    if ok or drop:
        st = load(); st["quarantined"][ip] = {"touch": t_touch, "quarantined": t_q, "pf_ok": ok}; save(st)
    tl({"event": "quarantine", "src": ip, "ok": ok, "server_drop": drop, "touch_to_quarantine_s": round(t_q - t_touch, 3),
        "touch_to_server_cut_s": round(t_s - t_touch, 3), "pfctl_s": round(t_q - t0, 3)})

def parse(p, line):
    j = json.loads(line)
    if p.endswith("eve.json"):
        if j.get("event_type") != "alert":
            return None
        a = j["alert"]; t = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", j["timestamp"])
        return datetime.datetime.fromisoformat(t).timestamp(), j["src_ip"], "ids:%s:%s" % (a.get("signature_id"), j.get("dest_ip")), j.get("dest_port", j.get("proto"))
    if p.endswith("cowrie.json"):
        if j.get("eventid") != "cowrie.session.connect":
            return None
        ts = datetime.datetime.fromisoformat(j["timestamp"].replace("Z", "+00:00")).timestamp()
        return ts, j["src_ip"], os.path.basename(os.path.dirname(p)), j.get("dst_port")
    return j["ts"], j["src"], j["decoy"], j["dport"]

def handle(ev, seen):
    ts, src, decoy, port = ev
    st = load(); prof = st["profile"]
    first = src not in seen; seen.add(src)
    key = (src, str(decoy), str(port)); dup = str(decoy).startswith("ids:") and ts - DUP.get(key, -1e9) < 120; DUP[key] = ts
    hi = (not dup) and (not str(decoy).startswith("ids:") or str(decoy).split(":")[1] in HI_SIDS)
    tl({"event": "touch", "tier": "dup" if dup else ("quarantine" if hi else "alert"), "src": src, "decoy": decoy, "dport": port, "touch_ts": ts, "alarm_delay_s": round(time.time() - ts, 3),
        "first": first, "profile": prof, "protected": protected(src)})
    if prof == "C" and hi and not protected(src) and src not in st["quarantined"]:
        quarantine(src, ts)

def reconcile():
    st0 = load(); ttl = st0.get("ttl", 600)
    for ip, v in list(st0["quarantined"].items()):
        if ttl and time.time() - v.get("quarantined", time.time()) > ttl:
            release(ip); tl({"event": "auto_release", "src": ip, "after_s": ttl})
    q = set(load()["quarantined"])
    if not q:
        return
    for ip in q:
        server_drop(ip)
    rc, out = pf("pfctl -t QUARANTINE -T show 2>/dev/null")
    if rc != 0:
        return
    have = set(x.strip() for x in out.splitlines())
    for ip in q - have:
        pf("pfctl -t QUARANTINE -T add %s" % ip); tl({"event": "reassert", "src": ip})

def paths():
    return glob.glob(LOGS + "/*/cowrie.json") + glob.glob(LOGS + "/*/touch.jsonl") + glob.glob(LOGS + "/suricata/eve.json")

def daemon():
    pf("true")
    epoch = load()["epoch"]; seen = set(); last = 0
    offs = dict((p, os.path.getsize(p)) for p in paths())
    try:
        sv = json.load(open(OFFS))
        if sv.get("epoch") == epoch:
            for p in paths():
                o = sv["offs"].get(p, 0)
                offs[p] = o if o <= os.path.getsize(p) else 0
    except Exception:
        pass
    tl({"event": "daemon_start", "profile": load()["profile"]})
    while True:
        st = load()
        if st["epoch"] != epoch:
            epoch = st["epoch"]; seen.clear(); DUP.clear(); offs = dict((p, os.path.getsize(p)) for p in paths())
        for p in paths():
            try:
                sz = os.path.getsize(p)
            except OSError:
                continue
            o = offs.get(p, 0)
            if sz < o:
                o = 0
            offs[p] = o
            if sz > o:
                with open(p, "rb") as f:
                    f.seek(o); data = f.read()
                nl = data.rfind(b"\n")
                if nl >= 0:
                    offs[p] = o + nl + 1
                    for line in data[:nl + 1].splitlines():
                        try:
                            ev = parse(p, line)
                        except Exception:
                            ev = None; tl({"event": "parse_error", "file": os.path.basename(p)})
                        if ev:
                            handle(ev, seen)
        if time.time() - last > 2:
            last = time.time(); reconcile()
            try:
                json.dump({"epoch": epoch, "offs": offs}, open(OFFS + ".tmp", "w")); os.replace(OFFS + ".tmp", OFFS)
            except Exception:
                pass
        time.sleep(0.1)

def decoy_names():
    r = subprocess.run(["docker", "ps", "-a", "--format", "{{.Names}}"], capture_output=True, text=True)
    return [n for n in r.stdout.split() if n.startswith(("d2-", "d3-"))]

def release(target):
    st = load()
    ips = list(st["quarantined"]) if target == "all" else [target]
    for ip in ips:
        pf("pfctl -t QUARANTINE -T delete %s" % ip); server_drop(ip, False)
        st["quarantined"].pop(ip, None); tl({"event": "release", "src": ip})
    save(st)

def cli(a):
    cmd = a[0] if a else "status"
    st = load()
    if cmd == "status":
        rc, out = pf("pfctl -t QUARANTINE -T show 2>/dev/null")
        running = subprocess.run(["docker", "ps", "--format", "{{.Names}}"], capture_output=True, text=True).stdout.split()
        print("profile:", st["profile"], "| pfSense ssh:", "ok" if rc == 0 else "FAIL")
        print("decoys running:", len([n for n in running if n.startswith(("d2-", "d3-"))]), "/ 15 | hr-db:", REAL_CT in running, "| twin:", "twin-hr-db" in running)
        print("quarantine table:", " ".join(x.strip() for x in out.splitlines()) or "(empty)")
        print("quarantined in state:", ", ".join(st["quarantined"]) or "none")
    elif cmd == "release":
        release(a[1] if len(a) > 1 else "all")
    elif cmd == "reset":
        release("all"); pf("pfctl -t QUARANTINE -T flush")
        if os.path.exists(TL):
            os.rename(TL, "%s/timeline-%d.jsonl" % (EVD, int(time.time())))
        st = load(); st["epoch"] += 1; save(st); print("reset done; timeline archived")
    elif cmd == "profile" and len(a) > 1 and a[1].upper() in ("A", "B", "C"):
        p = a[1].upper(); release("all")
        names = decoy_names() + ["p25-ids"]
        if names:
            subprocess.run(["docker", "stop" if p == "A" else "start"] + names, capture_output=True)
        st = load(); st["profile"] = p; st["epoch"] += 1; save(st); tl({"event": "profile", "profile": p}); print("profile", p)
    elif cmd == "ttl" and len(a) > 1 and a[1].isdigit():
        st["ttl"] = int(a[1]); save(st); print("ttl", a[1])
    elif cmd == "events":
        os.system("tail -n 20 " + TL)
    else:
        print("usage: mirage status | release [ip|all] | reset | profile A|B|C | events")

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "daemon":
        daemon()
    else:
        cli(sys.argv[1:])
