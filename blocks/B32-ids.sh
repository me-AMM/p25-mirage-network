# TARGET: mirage
# CHANGE: adds Suricata IDS (container p25-ids, host network, af-packet on zone2/zone3/twins) as a 2nd sensor:
#  - rules: P25 local (any packet to a decoy = alert; bulk SELECT * FROM salaries = alert) + ET Open emerging-scan.rules
#  - HOME_NET = server zones 10.10.2/3/9.0/24, so office (10.10.1.x) and Outside (10.66.0.x) are EXTERNAL_NET
#  - GRO off on the 3 sniffed NICs (unit p25-ids-nic.service)
#  - controller mirage.py also reads ~/p25/logs/suricata/eve.json alerts (alarm = quarantine, as for decoy logs)
# Snapshot before: p25-before-ids (mirage, pfSense).
# Undo: sudo docker rm -f p25-ids ; sudo systemctl disable --now p25-ids-nic ; sudo rm /etc/systemd/system/p25-ids-nic.service ;
#       cp ~/p25/controller/mirage.py.bak-b32 ~/p25/controller/mirage.py ; sudo systemctl restart mirage-controller
echo "EPOCH=$(date +%s)"
B=$HOME/p25; bad=""; IMG=jasonish/suricata:latest
mkdir -p $B/ids/rules $B/logs/suricata
echo "--- pull $IMG"
sudo -n docker pull -q $IMG >/dev/null 2>&1 && echo "GATE image pulled: PASS" || { echo "GATE image pull: FAIL"; echo "BLOCK RESULT: FAIL"; exit 1; }
echo "INFO image size $(sudo -n docker image inspect -f '{{.Size}}' $IMG | awk '{printf "%d MB", $1/1048576}')"
V=$(sudo -n docker run --rm $IMG -V 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1); echo "INFO suricata version $V"
cd /tmp && rm -rf p25et && mkdir p25et && cd p25et
for u in "suricata-$V" "suricata-${V%.*}" "suricata-7.0.3"; do
  rm -f et.tgz; for n in 1 2 3; do curl -s -m 170 --retry 3 -C - -o et.tgz "https://rules.emergingthreats.net/open/$u/emerging.rules.tar.gz"; gzip -t et.tgz 2>/dev/null && break; done; gzip -t et.tgz 2>/dev/null && { echo "INFO ET ruleset $u"; break; }
done
tar xzf et.tgz rules/emerging-scan.rules 2>/dev/null
if [ -s rules/emerging-scan.rules ]; then echo "GATE ET emerging-scan rules: PASS ($(grep -c '^alert' rules/emerging-scan.rules) rules)"; else echo "WARN ET download failed, keeping previous ET rules if any"; mkdir -p rules; cp $B/ids/rules/emerging-scan.rules rules/ 2>/dev/null || : > rules/emerging-scan.rules; fi
D="10.10.2.101,10.10.2.102,10.10.2.103,10.10.2.104,10.10.2.105,10.10.2.106,10.10.2.107,10.10.2.108,10.10.2.109,10.10.2.110,10.10.2.111,10.10.2.112,10.10.3.31,10.10.3.32,10.10.3.33"
cat > $B/ids/rules/p25-local.rules <<EOF
alert ip ![$D] any -> [$D] any (msg:"P25 DECOY touch (any protocol or port)"; threshold: type limit, track by_src, count 1, seconds 5; classtype:attempted-recon; sid:2500001; rev:1;)
alert tcp any any -> [10.10.3.20,10.10.9.20] 5432 (msg:"P25 bulk read of salaries table"; flow:to_server,established; content:"salaries"; nocase; pcre:"/select\s+\*\s+from\s+salaries/i"; classtype:policy-violation; sid:2500002; rev:1;)
EOF
cat $B/ids/rules/p25-local.rules rules/emerging-scan.rules > $B/ids/rules/p25.rules
cp rules/emerging-scan.rules $B/ids/rules/ ; cd /; rm -rf /tmp/p25et
echo "INFO rules total $(grep -c '^alert' $B/ids/rules/p25.rules)"
printf '[Unit]\nDescription=P25 IDS NIC tuning (GRO off on sniffed NICs)\nAfter=mirage-promisc.service network-online.target\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/sh -c "for i in zone2 zone3 twins; do /usr/sbin/ethtool -K $$i gro off; done"\n[Install]\nWantedBy=multi-user.target\n' | sudo -n tee /etc/systemd/system/p25-ids-nic.service >/dev/null
sudo -n systemctl daemon-reload; sudo -n systemctl enable --now p25-ids-nic >/dev/null 2>&1
[ "$(ethtool -k zone2 | awk '/^generic-receive-offload/{print $2}')" = off ] && echo "GATE GRO off: PASS" || { echo "GATE GRO off: FAIL"; bad=1; }
sudo -n docker rm -f p25-ids >/dev/null 2>&1
sudo -n docker run -d --name p25-ids --restart unless-stopped --net host --memory 768m \
  --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_NICE \
  -v $B/ids/rules:/p25rules:ro -v $B/logs/suricata:/var/log/suricata \
  $IMG -i zone2 -i zone3 -i twins -S /p25rules/p25.rules \
  --set 'vars.address-groups.HOME_NET=[10.10.2.0/24,10.10.3.0/24,10.10.9.0/24]' >/dev/null
for i in $(seq 1 40); do grep -q 'Engine started' $B/logs/suricata/suricata.log 2>/dev/null && break; sleep 2; done
grep -q 'Engine started' $B/logs/suricata/suricata.log && echo "GATE suricata engine started: PASS" || { echo "GATE suricata started: FAIL"; sudo -n docker logs --tail 15 p25-ids 2>&1 | sed 's/^/INFO ids-log /'; bad=1; }
grep -iE 'rules successfully loaded|signatures processed' $B/logs/suricata/suricata.log | tail -2 | cut -c1-160 | sed 's/^/INFO /'
grep -E '<Error>|\[E\]|Error:' $B/logs/suricata/suricata.log | head -3 | cut -c1-160 | sed 's/^/WARN /'
echo "INFO ids mem $(sudo -n docker stats --no-stream --format '{{.MemUsage}}' p25-ids)"
echo "--- controller patch: read eve.json alerts"
C=$B/controller/mirage.py; [ -f $C.bak-b32 ] || cp $C $C.bak-b32
python3 - "$C" <<'PY'
import sys
p = sys.argv[1]; s = open(p).read()
if "eve.json" not in s:
    s = s.replace("import json, os, subprocess, sys, time, glob, ipaddress, datetime", "import json, os, subprocess, sys, time, glob, ipaddress, datetime, re", 1)
    old = '    j = json.loads(line)\n    if p.endswith("cowrie.json"):'
    new = ('    j = json.loads(line)\n'
           '    if p.endswith("eve.json"):\n'
           '        if j.get("event_type") != "alert":\n'
           '            return None\n'
           '        a = j["alert"]; t = re.sub(r"([+-]\\d\\d)(\\d\\d)$", r"\\1:\\2", j["timestamp"])\n'
           '        return datetime.datetime.fromisoformat(t).timestamp(), j["src_ip"], "ids:%s:%s" % (a.get("signature_id"), j.get("dest_ip")), j.get("dest_port", j.get("proto"))\n'
           '    if p.endswith("cowrie.json"):')
    assert old in s; s = s.replace(old, new, 1)
    old2 = 'return glob.glob(LOGS + "/*/cowrie.json") + glob.glob(LOGS + "/*/touch.jsonl")'
    assert old2 in s; s = s.replace(old2, old2 + ' + glob.glob(LOGS + "/suricata/eve.json")', 1)
    open(p, "w").write(s); print("INFO controller patched")
else:
    print("INFO controller already patched")
PY
python3 -m py_compile $C && echo "GATE controller compiles: PASS" || { echo "GATE controller compile: FAIL (restoring backup)"; cp $C.bak-b32 $C; bad=1; }
sudo -n systemctl restart mirage-controller; sleep 3
[ "$(systemctl is-active mirage-controller)" = active ] && echo "GATE controller active: PASS" || { echo "GATE controller active: FAIL"; bad=1; }
echo "INFO profile $(mirage status | head -1)"
[ -z "$bad" ] && echo "BLOCK RESULT: PASS" || echo "BLOCK RESULT: FAIL"
