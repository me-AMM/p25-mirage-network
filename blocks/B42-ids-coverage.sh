# TARGET: mirage
# CHANGE: IDS coverage. Recreates p25-ids sniffing zone1 + zone2 + zone3 + twins + outside (before: zone2/3/twins only).
# HOME_NET = 10.10.0.0/16 (all internal zones); EXTERNAL_NET = everything else, so attacks from Outside (Kali) match ET scan rules.
# Adds local rule sid 2500003: SSH brute force (>= 5 new SSH connections from one source in 30 s), e.g. Hydra -> pc-17.
# Undo: re-run B32 (old interfaces/HOME_NET) and remove the 2500003 line from ~/p25/ids/rules/p25-local.rules
echo "EPOCH=$(date +%s)"
R=$HOME/p25/ids/rules; L=$HOME/p25/logs/suricata
cp -n $R/p25-local.rules $R/p25-local.rules.bak-b42
grep -q 'sid:2500003;' $R/p25-local.rules || echo 'alert tcp any any -> any 22 (msg:"P25 SSH brute force (5+ new SSH connections in 30 s)"; flow:to_server; flags:S,12; threshold: type both, track by_src, count 5, seconds 30; classtype:attempted-admin; sid:2500003; rev:1;)' >> $R/p25-local.rules
grep -v -E "sid:($(paste -sd'|' $R/disabled-sids.txt));" $R/emerging-scan.rules > $R/emerging-scan.tuned.rules
cat $R/p25-local.rules $R/emerging-scan.tuned.rules > $R/p25.rules
echo "INFO rules total $(grep -c '^alert' $R/p25.rules)"
for i in zone1 outside; do sudo -n ethtool -K $i gro off 2>/dev/null; done
sudo -n docker rm -f p25-ids >/dev/null 2>&1
sudo -n docker run -d --name p25-ids --restart unless-stopped --net host --memory 768m \
  --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_NICE \
  -v $R:/p25rules:ro -v $L:/var/log/suricata \
  jasonish/suricata:latest -i zone1 -i zone2 -i zone3 -i twins -i outside -S /p25rules/p25.rules \
  --set 'vars.address-groups.HOME_NET=[10.10.0.0/16]' >/dev/null
s=$(date +%s); for i in $(seq 1 40); do sleep 2; sudo -n docker logs --since $s p25-ids 2>&1 | grep -q 'Engine started' && break; done
sudo -n docker logs --since $s p25-ids 2>&1 | grep -q 'Engine started' && echo "GATE suricata engine started (5 NICs): PASS" || { echo "GATE suricata started: FAIL"; sudo -n docker logs --tail 8 p25-ids 2>&1 | cut -c1-160 | sed 's/^/INFO ids /'; echo "BLOCK RESULT: FAIL"; exit 1; }
sudo -n docker logs --since $s p25-ids 2>&1 | grep -oE '[0-9]+ rules successfully loaded, [0-9]+ rules failed' | tail -1 | sed 's/^/INFO /'
for i in zone1 zone2 zone3 twins outside; do sudo -n docker logs --since $s p25-ids 2>&1 | grep -q "$i" && printf "%s=ok " $i || printf "%s=? " $i; done | sed 's/^/INFO ifaces /'; echo
echo "INFO ids mem $(sudo -n docker stats --no-stream --format '{{.MemUsage}}' p25-ids)"
echo "BLOCK RESULT: PASS"
