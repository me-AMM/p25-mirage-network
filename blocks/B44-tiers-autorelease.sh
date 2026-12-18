# TARGET: mirage
# CHANGE: response tiers + auto-release (review: a false positive must not lock out a normal user forever).
#  Tier "quarantine" (high confidence): any decoy-log touch (Cowrie/shallow) and IDS sids 2500001 (decoy) / 2500002 (bulk read).
#  Tier "alert" (lower confidence): all other IDS sids (ET scan rules, 2500003 SSH brute force): logged, no quarantine.
#  Auto-release: a quarantine older than ttl seconds (state "ttl", default 600) is released and logged (auto_release).
#  CLI: mirage ttl <seconds>   (0 = never auto-release)
# Backup: ~/p25/controller/mirage.py.bak-b44   Undo: cp it back ; sudo systemctl restart mirage-controller
echo "EPOCH=$(date +%s)"
C=$HOME/p25/controller/mirage.py; [ -f $C.bak-b44 ] || cp $C $C.bak-b44
python3 - "$C" <<'PY'
import sys
p = sys.argv[1]; s = open(p).read()
if "HI_SIDS" in s: print("INFO already patched"); sys.exit(0)
R = [
 ('REAL_CT = "hr-db"\n', 'REAL_CT = "hr-db"\nHI_SIDS = ("2500001", "2500002")\n'),
 ('    tl({"event": "touch", "src": src, "decoy": decoy,',
  '    hi = not str(decoy).startswith("ids:") or str(decoy).split(":")[1] in HI_SIDS\n    tl({"event": "touch", "tier": "quarantine" if hi else "alert", "src": src, "decoy": decoy,'),
 ('    if prof == "C" and not protected(src) and src not in st["quarantined"]:',
  '    if prof == "C" and hi and not protected(src) and src not in st["quarantined"]:'),
 ('def reconcile():\n    q = set(load()["quarantined"])',
  'def reconcile():\n    st0 = load(); ttl = st0.get("ttl", 600)\n    for ip, v in list(st0["quarantined"].items()):\n        if ttl and time.time() - v.get("quarantined", time.time()) > ttl:\n            release(ip); tl({"event": "auto_release", "src": ip, "after_s": ttl})\n    q = set(load()["quarantined"])'),
 ('    elif cmd == "events":',
  '    elif cmd == "ttl" and len(a) > 1 and a[1].isdigit():\n        st["ttl"] = int(a[1]); save(st); print("ttl", a[1])\n    elif cmd == "events":'),
]
for a, b in R:
    if s.count(a) != 1: print("PATCH_MISS: " + a[:50].replace("\n", "|")); sys.exit(1)
    s = s.replace(a, b, 1)
open(p, "w").write(s); print("INFO controller patched (5 edits)")
PY
[ $? -eq 0 ] || { echo "GATE patch: FAIL (unchanged)"; echo "BLOCK RESULT: FAIL"; exit 1; }
python3 -m py_compile $C && echo "GATE controller compiles: PASS" || { cp $C.bak-b44 $C; echo "GATE compile: FAIL (restored)"; echo "BLOCK RESULT: FAIL"; exit 1; }
sudo -n systemctl restart mirage-controller; sleep 3
[ "$(systemctl is-active mirage-controller)" = active ] && echo "GATE controller active: PASS" || { echo "GATE controller active: FAIL"; echo "BLOCK RESULT: FAIL"; exit 1; }
echo "BLOCK RESULT: PASS"
