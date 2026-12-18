# TARGET: mirage
# CHANGE: fixes a false re-quarantine found while testing the dashboard: Suricata re-raised sid 2500001 for an OLD flow
# (pc-17 -> 10.10.2.105:9999) ~60 s later, at flow timeout, after the source had been released. The controller now treats
# an IDS alert with the same (source, signature+target, port) seen in the last 120 s as a duplicate (tier "dup": logged, no action).
# Backup: ~/p25/controller/mirage.py.bak-b48   Undo: cp it back ; sudo systemctl restart mirage-controller mirage-dash
echo "EPOCH=$(date +%s)"
C=$HOME/p25/controller/mirage.py; [ -f $C.bak-b48 ] || cp $C $C.bak-b48
python3 - "$C" <<'PY'
import sys
p = sys.argv[1]; s = open(p).read()
if "DUP = {}" in s: print("INFO already patched"); sys.exit(0)
R = [
 ('HI_SIDS = ("2500001", "2500002")\n', 'HI_SIDS = ("2500001", "2500002")\nDUP = {}\n'),
 ('    hi = not str(decoy).startswith("ids:") or str(decoy).split(":")[1] in HI_SIDS\n',
  '    key = (src, str(decoy), str(port)); dup = str(decoy).startswith("ids:") and ts - DUP.get(key, -1e9) < 120; DUP[key] = ts\n'
  '    hi = (not dup) and (not str(decoy).startswith("ids:") or str(decoy).split(":")[1] in HI_SIDS)\n'),
 ('"tier": "quarantine" if hi else "alert"', '"tier": "dup" if dup else ("quarantine" if hi else "alert")'),
]
for a, b in R:
    if s.count(a) != 1: print("PATCH_MISS: " + a[:50].replace("\n", "|")); sys.exit(1)
    s = s.replace(a, b, 1)
open(p, "w").write(s); print("INFO controller patched (3 edits)")
PY
[ $? -eq 0 ] || { echo "GATE patch: FAIL (unchanged)"; echo "BLOCK RESULT: FAIL"; exit 1; }
python3 -m py_compile $C && echo "GATE controller compiles: PASS" || { cp $C.bak-b48 $C; echo "GATE compile: FAIL (restored)"; echo "BLOCK RESULT: FAIL"; exit 1; }
sudo -n systemctl restart mirage-controller mirage-dash; sleep 3
[ "$(systemctl is-active mirage-controller)" = active ] && [ "$(systemctl is-active mirage-dash)" = active ] && echo "GATE controller + dashboard active: PASS" || { echo "GATE services active: FAIL"; echo "BLOCK RESULT: FAIL"; exit 1; }
echo "BLOCK RESULT: PASS"
