# TARGET: mirage
# CHANGE: controller robustness fixes (review findings 5-7):
#  F5 if the pfSense call fails but the hr-db DROP worked, the source is still saved as quarantined (pf_ok=false), so
#     reconcile() keeps retrying pfSense every 2 s and release/reset also remove the DROP (before: orphaned DROP, no retry).
#  F7 reconcile() re-applies the hr-db DROP every 2 s (before: lost if hr-db restarts).
#  F6 log offsets are saved every 2 s; after a controller restart it continues from the saved offsets, so decoy/IDS
#     events that arrive while it is down are still handled (before: skipped). Malformed lines now log a parse_error event.
# Backup: ~/p25/controller/mirage.py.bak-b35   Undo: cp ~/p25/controller/mirage.py.bak-b35 ~/p25/controller/mirage.py ; sudo systemctl restart mirage-controller
echo "EPOCH=$(date +%s)"
C=$HOME/p25/controller/mirage.py; [ -f $C.bak-b35 ] || cp $C $C.bak-b35
python3 - "$C" <<'PY'
import sys
p = sys.argv[1]; s = open(p).read()
if "pf_ok" in s:
    print("INFO already patched"); sys.exit(0)
R = [
 ('STATE = HOME + "/controller/state.json"; TL = EVD + "/timeline.jsonl"',
  'STATE = HOME + "/controller/state.json"; TL = EVD + "/timeline.jsonl"; OFFS = HOME + "/controller/offsets.json"'),
 ('    if ok:\n        st = load(); st["quarantined"][ip] = {"touch": t_touch, "quarantined": t_q}; save(st)',
  '    if ok or drop:\n        st = load(); st["quarantined"][ip] = {"touch": t_touch, "quarantined": t_q, "pf_ok": ok}; save(st)'),
 ('    q = set(load()["quarantined"])\n    if not q:\n        return\n',
  '    q = set(load()["quarantined"])\n    if not q:\n        return\n    for ip in q:\n        server_drop(ip)\n'),
 ('    offs = dict((p, os.path.getsize(p)) for p in paths())\n    tl({"event": "daemon_start"',
  '    offs = dict((p, os.path.getsize(p)) for p in paths())\n    try:\n        sv = json.load(open(OFFS))\n        if sv.get("epoch") == epoch:\n            for p in paths():\n                o = sv["offs"].get(p, 0)\n                offs[p] = o if o <= os.path.getsize(p) else 0\n    except Exception:\n        pass\n    tl({"event": "daemon_start"'),
 ('                        except Exception:\n                            ev = None\n',
  '                        except Exception:\n                            ev = None; tl({"event": "parse_error", "file": os.path.basename(p)})\n'),
 ('            last = time.time(); reconcile()',
  '            last = time.time(); reconcile()\n            try:\n                json.dump({"epoch": epoch, "offs": offs}, open(OFFS + ".tmp", "w")); os.replace(OFFS + ".tmp", OFFS)\n            except Exception:\n                pass'),
]
for a, b in R:
    if s.count(a) != 1:
        print("PATCH_MISS: " + a[:60].replace("\n", "|")); sys.exit(1)
    s = s.replace(a, b, 1)
open(p, "w").write(s); print("INFO controller patched (6 edits)")
PY
[ $? -eq 0 ] || { echo "GATE patch applied: FAIL (file unchanged)"; echo "BLOCK RESULT: FAIL"; exit 1; }
python3 -m py_compile $C && echo "GATE controller compiles: PASS" || { echo "GATE compile: FAIL (restoring backup)"; cp $C.bak-b35 $C; echo "BLOCK RESULT: FAIL"; exit 1; }
sudo -n systemctl restart mirage-controller; sleep 4
[ "$(systemctl is-active mirage-controller)" = active ] && echo "GATE controller active: PASS" || { echo "GATE controller active: FAIL"; echo "BLOCK RESULT: FAIL"; exit 1; }
sudo -n test -f $HOME/p25/controller/offsets.json && echo "GATE offsets saved: PASS" || echo "WARN offsets file not yet written"
echo "BLOCK RESULT: PASS"
