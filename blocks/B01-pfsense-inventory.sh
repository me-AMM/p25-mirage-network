# TARGET: pfsense
# READ-ONLY. (The runner saves config.xml to backups\ before this runs.)
echo "EPOCH=$(date +%s)"
echo "--- version"; cat /etc/version; uname -sr
echo "--- resources"; uptime; echo "RAM bytes: $(sysctl -n hw.physmem)"; df -h /cf/conf / | tail -2
echo "--- interfaces (kernel)"; ifconfig -a | grep -E '^[a-z0-9_.]+:|inet |ether '
echo "--- interface map (config.xml)"
sed -n '/<interfaces>/,/<\/interfaces>/p' /cf/conf/config.xml | grep -E '<(wan|lan|opt[0-9]+)>|<if>|<ipaddr>|<subnet>|<descr>'
echo "--- counts in config"
echo "aliases: $(grep -c '<alias>' /cf/conf/config.xml)  nat rules: $(sed -n '/<nat>/,/<\/nat>/p' /cf/conf/config.xml | grep -c '<rule>')  filter rules: $(sed -n '/<filter>/,/<\/filter>/p' /cf/conf/config.xml | grep -c '<rule>')"
echo "--- descr/name lines (first 40)"
grep -E '<descr>|<name>' /cf/conf/config.xml | head -40
echo "--- pf"; pfctl -si 2>&1 | head -4; echo "rules loaded: $(pfctl -sr 2>/dev/null | wc -l)"; pfctl -s Tables 2>&1
echo "--- time"; date; ntpq -pn 2>&1 | head -6
echo "--- packages"; pkg info 2>/dev/null | grep -iE 'suricata|snort|pfsense-pkg|api'
echo "--- internet from WAN"; ping -c1 -t4 1.1.1.1 2>&1 | tail -2
fetch -qo /dev/null -T 6 https://pkg.pfsense.org/ && echo "pkg server reachable" || echo "WARN pkg server NOT reachable"
echo "--- sshd"; sockstat -4l | grep -E ':22 ' | head -2
echo "BLOCK RESULT: DONE"
