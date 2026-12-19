# TARGET: mirage
# CHANGE (stretch): local threat-intelligence feed. ~/p25/ids/ti-watchlist.txt (one IP per line, # comments) is compiled into
# Suricata rule sid 2500010 "P25 TI watchlist" (tier alert: logged, no automatic quarantine), then Suricata restarts.
# Update the feed: edit the file and re-run this block. Undo: empty the watchlist and re-run.
echo "EPOCH=$(date +%s)"
R=$HOME/p25/ids/rules; W=$HOME/p25/ids/ti-watchlist.txt
[ -f $W ] || printf '# P25 local threat-intel watchlist (lab IOCs). Format: IP  # note\n10.66.0.66  # Kali, lab attacker host (Outside)\n10.66.0.99  # simulated C2 address (Outside, unused)\n203.0.113.50  # TEST-NET-3 documentation IOC (never routable here)\n' > $W
ips=$(grep -oE '^[0-9]+(\.[0-9]+){3}' $W | paste -sd, -)
[ -n "$ips" ] || { echo "GATE watchlist has IPs: FAIL"; echo "BLOCK RESULT: FAIL"; exit 1; }
echo "alert ip [$ips] any -> any any (msg:\"P25 TI watchlist IP (local feed)\"; threshold: type limit, track by_src, count 1, seconds 60; classtype:trojan-activity; sid:2500010; rev:1;)" > $R/ti.rules
echo "INFO watchlist IPs: $(echo $ips | tr ',' ' ' | wc -w)"
grep -v -E "sid:($(paste -sd'|' $R/disabled-sids.txt));" $R/emerging-scan.rules > $R/emerging-scan.tuned.rules
cat $R/p25-local.rules $R/ti.rules $R/emerging-scan.tuned.rules > $R/p25.rules
want=$(grep -c '^alert' $R/p25.rules)
s=$(date +%s); sudo -n docker restart p25-ids >/dev/null
for i in $(seq 1 40); do sleep 2; grep -q "Engine started" <(sudo -n tail -n 30 $HOME/p25/logs/suricata/suricata.log) && [ $(stat -c %Y $HOME/p25/logs/suricata/suricata.log) -ge $s ] && break; done
n=$(sudo -n tail -n 60 $HOME/p25/logs/suricata/suricata.log | grep -oE '[0-9]+ rules successfully loaded' | tail -1 | grep -oE '^[0-9]+')
[ "$n" = "$want" ] && echo "GATE TI rule loaded ($n rules): PASS" || { echo "GATE TI rules loaded: FAIL ($n/$want)"; echo "BLOCK RESULT: FAIL"; exit 1; }
cp $W $R/../ti-watchlist.txt 2>/dev/null; echo "BLOCK RESULT: PASS"
