# TARGET: mirage
# CHANGE: installs the Mirage controller (python stdlib) as service mirage-controller + CLI /usr/local/bin/mirage,
# runs an end-to-end smoke test (a test client on 10.10.2.251 touches decoy 10.10.2.104 -> must be quarantined in <= 5 s).
# CLI: mirage status | release [ip|all] | reset | profile A|B|C | events      Evidence: ~/p25/evidence/timeline.jsonl
# Undo: sudo systemctl disable --now mirage-controller ; sudo rm /etc/systemd/system/mirage-controller.service /usr/local/bin/mirage
echo "EPOCH=$(date +%s)"
B=$HOME/p25; bad=""
mkdir -p $B/controller $B/evidence
cat > $B/controller/mirage.py <<'PY'
#!/usr/bin/env python3
import json, os, subprocess, sys, time, glob, ipaddress, datetime
HOME = "/home/abot/p25"; SEC = HOME + "/secrets"; LOGS = HOME + "/logs"; EVD = HOME + "/evidence"
STATE = HOME + "/controller/state.json"; TL = EVD + "/timeline.jsonl"
PF = "admin@10.99.0.1"; REAL = "10.10.3.20"; TWIN = "10.10.9.20"; REAL_CT = "hr-db"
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
    if ok:
        st = load(); st["quarantined"][ip] = {"touch": t_touch, "quarantined": t_q}; save(st)
    tl({"event": "quarantine", "src": ip, "ok": ok, "server_drop": drop, "touch_to_quarantine_s": round(t_q - t_touch, 3),
        "touch_to_server_cut_s": round(t_s - t_touch, 3), "pfctl_s": round(t_q - t0, 3)})

def parse(p, line):
    j = json.loads(line)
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
    tl({"event": "touch", "src": src, "decoy": decoy, "dport": port, "touch_ts": ts, "alarm_delay_s": round(time.time() - ts, 3),
        "first": first, "profile": prof, "protected": protected(src)})
    if prof == "C" and not protected(src) and src not in st["quarantined"]:
        quarantine(src, ts)

def reconcile():
    q = set(load()["quarantined"])
    if not q:
        return
    rc, out = pf("pfctl -t QUARANTINE -T show 2>/dev/null")
    if rc != 0:
        return
    have = set(x.strip() for x in out.splitlines())
    for ip in q - have:
        pf("pfctl -t QUARANTINE -T add %s" % ip); tl({"event": "reassert", "src": ip})

def paths():
    return glob.glob(LOGS + "/*/cowrie.json") + glob.glob(LOGS + "/*/touch.jsonl")

def daemon():
    pf("true")
    epoch = load()["epoch"]; seen = set(); last = 0
    offs = dict((p, os.path.getsize(p)) for p in paths())
    tl({"event": "daemon_start", "profile": load()["profile"]})
    while True:
        st = load()
        if st["epoch"] != epoch:
            epoch = st["epoch"]; seen.clear(); offs = dict((p, os.path.getsize(p)) for p in paths())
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
                            ev = None
                        if ev:
                            handle(ev, seen)
        if time.time() - last > 2:
            last = time.time(); reconcile()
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
        names = decoy_names()
        if names:
            subprocess.run(["docker", "stop" if p == "A" else "start"] + names, capture_output=True)
        st = load(); st["profile"] = p; st["epoch"] += 1; save(st); tl({"event": "profile", "profile": p}); print("profile", p)
    elif cmd == "events":
        os.system("tail -n 20 " + TL)
    else:
        print("usage: mirage status | release [ip|all] | reset | profile A|B|C | events")

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "daemon":
        daemon()
    else:
        cli(sys.argv[1:])
PY
[ -f $B/controller/state.json ] || echo '{"profile":"C","epoch":0,"quarantined":{}}' > $B/controller/state.json
printf '#!/bin/sh\nexec sudo -n /usr/bin/python3 /home/abot/p25/controller/mirage.py "$@"\n' | sudo -n tee /usr/local/bin/mirage >/dev/null; sudo -n chmod 755 /usr/local/bin/mirage
printf '[Unit]\nDescription=Mirage controller\nAfter=docker.service network-online.target\n[Service]\nExecStart=/usr/bin/python3 /home/abot/p25/controller/mirage.py daemon\nRestart=always\nRestartSec=2\n[Install]\nWantedBy=multi-user.target\n' | sudo -n tee /etc/systemd/system/mirage-controller.service >/dev/null
echo "--- controller -> pfSense ssh as root"
o=$(sudo -n ssh -i $B/secrets/ctl_ed25519 -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=6 -o UserKnownHostsFile=$B/secrets/known_hosts_ctl -o StrictHostKeyChecking=accept-new admin@10.99.0.1 id 2>&1 | tail -1)
echo "$o" | grep -q 'uid=0' && echo "GATE controller ssh to pfSense: PASS" || { echo "GATE controller ssh to pfSense: FAIL ($o)"; bad=1; }
sudo -n systemctl daemon-reload; sudo -n systemctl enable --now mirage-controller >/dev/null 2>&1; sleep 3
[ "$(systemctl is-active mirage-controller)" = active ] && echo "GATE service active: PASS" || { echo "GATE service active: FAIL"; bad=1; }
mirage profile C
echo "--- smoke test: 10.10.2.251 touches decoy 10.10.2.104"
sudo -n docker run --rm --network net-zone2 --ip 10.10.2.251 alpine:3.20 sh -c 'nc -w2 10.10.2.104 22 </dev/null >/dev/null' 2>&1
sleep 3
python3 - <<'PY'
import json
q = [json.loads(l) for l in open("/home/abot/p25/evidence/timeline.jsonl") if '"quarantine"' in l]
q = [x for x in q if x.get("src") == "10.10.2.251"]
if q:
    x = q[-1]; print("touch_to_quarantine_s=%s touch_to_server_cut_s=%s ok=%s" % (x["touch_to_quarantine_s"], x["touch_to_server_cut_s"], x["ok"]))
    print("GATE O2 smoke (<=5 s): PASS" if x["ok"] and x["touch_to_quarantine_s"] <= 5 else "GATE O2 smoke: FAIL")
else:
    print("GATE O2 smoke: FAIL (no quarantine event)")
PY
mirage status
mirage release 10.10.2.251
mirage reset
[ -z "$bad" ] && echo "BLOCK RESULT: PASS" || echo "BLOCK RESULT: FAIL"
