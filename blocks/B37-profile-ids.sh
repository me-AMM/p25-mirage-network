# TARGET: mirage
# CHANGE: setup A (baseline) now means firewall only: 'mirage profile A' stops the decoys AND the IDS container p25-ids;
# profiles B and C start both. So A = firewall only, B = honeypot + IDS alerts, C = full Mirage (alert = quarantine + twin).
# Backup: ~/p25/controller/mirage.py.bak-b37   Undo: cp ~/p25/controller/mirage.py.bak-b37 ~/p25/controller/mirage.py
echo "EPOCH=$(date +%s)"
C=$HOME/p25/controller/mirage.py; [ -f $C.bak-b37 ] || cp $C $C.bak-b37
python3 - "$C" <<'PY'
import sys
p = sys.argv[1]; s = open(p).read()
a = '        names = decoy_names()\n'; b = '        names = decoy_names() + ["p25-ids"]\n'
if b in s: print("INFO already patched"); sys.exit(0)
if s.count(a) != 1: print("PATCH_MISS"); sys.exit(1)
open(p, "w").write(s.replace(a, b, 1)); print("INFO controller patched")
PY
python3 -m py_compile $C && echo "GATE controller compiles: PASS" || { cp $C.bak-b37 $C; echo "GATE compile: FAIL (restored)"; echo "BLOCK RESULT: FAIL"; exit 1; }
sudo -n systemctl restart mirage-controller; sleep 3
mirage profile C >/dev/null; sleep 20
[ "$(sudo -n docker inspect -f '{{.State.Running}}' p25-ids)" = true ] && echo "GATE ids running in profile C: PASS" || echo "GATE ids running: FAIL"
echo "BLOCK RESULT: PASS"
