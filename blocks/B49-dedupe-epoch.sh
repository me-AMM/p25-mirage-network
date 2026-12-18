# TARGET: mirage
# CHANGE: fixes a bug in B48 found by the V3 runs: the 120 s duplicate window survived 'mirage reset', so in back-to-back runs
# the C-quiet bulk read (same key as the B-quiet run 1 min earlier) was marked "dup" and NOT quarantined.
# Now the duplicate memory is cleared on every reset/profile change (epoch change), like the per-run 'seen' set.
# Backup: ~/p25/controller/mirage.py.bak-b49   Undo: cp it back ; sudo systemctl restart mirage-controller mirage-dash
echo "EPOCH=$(date +%s)"
C=$HOME/p25/controller/mirage.py; [ -f $C.bak-b49 ] || cp $C $C.bak-b49
python3 - "$C" <<'PY'
import sys
p = sys.argv[1]; s = open(p).read()
a = 'epoch = st["epoch"]; seen.clear();'; b = 'epoch = st["epoch"]; seen.clear(); DUP.clear();'
if b in s: print("INFO already patched"); sys.exit(0)
if s.count(a) != 1: print("PATCH_MISS"); sys.exit(1)
open(p, "w").write(s.replace(a, b, 1)); print("INFO controller patched")
PY
[ $? -eq 0 ] || { echo "GATE patch: FAIL"; echo "BLOCK RESULT: FAIL"; exit 1; }
python3 -m py_compile $C && echo "GATE controller compiles: PASS" || { cp $C.bak-b49 $C; echo "GATE compile: FAIL (restored)"; echo "BLOCK RESULT: FAIL"; exit 1; }
sudo -n systemctl restart mirage-controller mirage-dash; sleep 3
[ "$(systemctl is-active mirage-controller)" = active ] && echo "GATE controller active: PASS" || { echo "GATE controller active: FAIL"; echo "BLOCK RESULT: FAIL"; exit 1; }
echo "BLOCK RESULT: PASS"
