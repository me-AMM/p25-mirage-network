# TARGET: mirage
# CHANGE: IDS tuning step 1. Disables ET sids listed in ~/p25/ids/rules/disabled-sids.txt and rebuilds p25.rules, then reloads Suricata.
# Reason (found by B33 T3, TC-04 baseline): sid 2010939 "ET SCAN Suspicious inbound to PostgreSQL port 5432" fires on the
# legitimate O1 query from the office, which made the controller quarantine a normal user (false positive). The same family
# (2010935-2010939, inbound to MSSQL/Oracle/mySQL/PostgreSQL/VNC ports) is disabled for the same reason: these are for internet-facing
# servers; in this lab the office legitimately reaches hr-db. Detection of the intruder is kept by the P25 decoy rule and bulk-read rule.
# Undo: empty disabled-sids.txt and re-run this block.
echo "EPOCH=$(date +%s)"
R=$HOME/p25/ids/rules
[ -f $R/disabled-sids.txt ] || printf '2010935\n2010936\n2010937\n2010938\n2010939\n' > $R/disabled-sids.txt
before=$(grep -c '^alert' $R/emerging-scan.rules)
grep -v -E "sid:($(paste -sd'|' $R/disabled-sids.txt));" $R/emerging-scan.rules > $R/emerging-scan.tuned.rules
after=$(grep -c '^alert' $R/emerging-scan.tuned.rules)
cat $R/p25-local.rules $R/emerging-scan.tuned.rules > $R/p25.rules
echo "INFO ET scan rules before=$before after=$after disabled=$((before-after)) total_loaded=$(grep -c '^alert' $R/p25.rules)"
sudo -n docker restart p25-ids >/dev/null; sleep 25
L=$HOME/p25/logs/suricata/suricata.log
n=$(grep 'rules successfully loaded' $L | tail -1 | grep -oE '[0-9]+ rules successfully' | grep -oE '^[0-9]+')
[ "$n" = "$(grep -c '^alert' $R/p25.rules)" ] && echo "GATE tuned rules loaded ($n): PASS" || { echo "GATE tuned rules loaded: FAIL ($n)"; echo "BLOCK RESULT: FAIL"; exit 1; }
sha256sum $R/p25.rules $R/disabled-sids.txt | awk '{print "INFO sha256 "$1" "$2}'
echo "BLOCK RESULT: PASS"
