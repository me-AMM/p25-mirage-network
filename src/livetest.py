#!/usr/bin/env python3
"""P25 live-test kit (Week 14 fresh input). Runs on mirage as root via /usr/local/bin/mirage-livetest.
  mirage-livetest pcap <file.pcap>   replay a pcap through the same Suricata rules (offline), summarise alerts
  mirage-livetest scan <file>        nmap output (-oN/-oG/-oX): which scanned hosts are decoys / real servers
  mirage-livetest log  <file>        any text log: top source IPs, which ones touched decoys or are quarantined
Results go to ~/p25/evidence/livetest/<UTC time>-<kind>/ with the input copy, summary.txt and SHA256SUMS."""
import sys, os, re, json, shutil, hashlib, subprocess, collections, time
B = "/home/abot/p25"; RULES = B + "/ids/rules"
DECOYS = set(["10.10.2.%d" % i for i in range(101, 113)] + ["10.10.3.31", "10.10.3.32", "10.10.3.33"])
REAL = {"10.10.3.20": "hr-db (real)", "10.10.9.20": "twin-hr-db"}
IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def out_dir(kind, src):
    d = "%s/evidence/livetest/%s-%s" % (B, time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()), kind)
    os.makedirs(d, exist_ok=True); shutil.copy(src, d + "/input-" + os.path.basename(src))
    return d


def finish(d, lines):
    open(d + "/summary.txt", "w").write("\n".join(lines) + "\n")
    with open(d + "/SHA256SUMS", "w") as f:
        for n in sorted(os.listdir(d)):
            p = d + "/" + n
            if os.path.isfile(p) and n != "SHA256SUMS":
                f.write("%s  %s\n" % (hashlib.sha256(open(p, "rb").read()).hexdigest(), n))
    print("\n".join(lines)); print("evidence:", d)


def pcap(f):
    d = out_dir("pcap", f); os.makedirs(d + "/suricata", exist_ok=True)
    subprocess.run(["docker", "run", "--rm", "-v", d + ":/in", "-v", RULES + ":/p25rules:ro", "-v", d + "/suricata:/out",
                    "jasonish/suricata:latest", "-r", "/in/input-" + os.path.basename(f), "-S", "/p25rules/p25.rules",
                    "--set", "vars.address-groups.HOME_NET=[10.10.0.0/16]", "-k", "none", "-l", "/out"], capture_output=True, timeout=300)
    sig, src, n = collections.Counter(), collections.Counter(), 0
    for line in open(d + "/suricata/eve.json", errors="replace") if os.path.exists(d + "/suricata/eve.json") else []:
        try:
            j = json.loads(line)
        except ValueError:
            continue
        if j.get("event_type") == "alert":
            n += 1; a = j["alert"]; sig["%s %s" % (a["signature_id"], a["signature"])] += 1; src[j.get("src_ip")] += 1
    L = ["PCAP replay: %s" % os.path.basename(f), "alerts: %d" % n, "", "signatures:"] + ["  %4d x %s" % (c, s) for s, c in sig.most_common(15)]
    L += ["", "alerting sources:"] + ["  %4d x %s%s" % (c, s, "  (would be quarantined if sid 2500001/2500002)" if s not in DECOYS else "") for s, c in src.most_common(10)]
    finish(d, L)


def scan(f):
    d = out_dir("scan", f); txt = open(f, errors="replace").read()
    hosts = collections.OrderedDict()
    for blk in re.split(r"(?=Nmap scan report for |Host: |<host )", txt):
        m = IP.search(blk)
        if not m:
            continue
        ports = re.findall(r"(\d+)/(?:open|tcp//|open/tcp)", blk) + re.findall(r'portid="(\d+)".{0,80}?state="open"', blk, re.S)
        hosts.setdefault(m.group(0), set()).update(ports)
    L = ["Scan input: %s" % os.path.basename(f), "hosts: %d" % len(hosts), ""]
    for h, p in hosts.items():
        kind = "DECOY" if h in DECOYS else REAL.get(h, "other")
        L.append("  %-14s %-16s open: %s" % (h, kind, ",".join(sorted(p, key=int)) or "-"))
    dc = sum(1 for h in hosts if h in DECOYS)
    L += ["", "decoys in this scan: %d of %d hosts -> an attacker using this map touches a decoy first with high probability" % (dc, len(hosts))]
    finish(d, L)


def log(f):
    d = out_dir("log", f); c = collections.Counter(IP.findall(open(f, errors="replace").read()))
    st = json.load(open(B + "/controller/state.json")); q = set(st.get("quarantined", {}))
    tl = [json.loads(x) for x in open(B + "/evidence/timeline.jsonl") if x.strip().startswith("{")]
    touched = {e["src"] for e in tl if e.get("event") == "touch"}
    L = ["Log input: %s" % os.path.basename(f), "distinct IPs: %d" % len(c), "", "top IPs (count, decoy?, touched a decoy?, quarantined now?):"]
    for ip, n in c.most_common(15):
        L.append("  %5d  %-15s %-6s %-6s %s" % (n, ip, "decoy" if ip in DECOYS else "", "yes" if ip in touched else "", "QUARANTINED" if ip in q else ""))
    finish(d, L)


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("pcap", "scan", "log") or not os.path.isfile(sys.argv[2]):
        print(__doc__); sys.exit(1)
    {"pcap": pcap, "scan": scan, "log": log}[sys.argv[1]](sys.argv[2])
