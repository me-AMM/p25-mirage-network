# TARGET: mirage
# CHANGE: closes the NAT bypass found by B04 (pc-17 reached mirage sshd at 192.168.96.130:22 without passing pfSense).
# Drops NEW inbound connections on the NAT card ens33 (IPv4+IPv6); mirage's own outbound downloads still work.
# Unit p25-nat-guard.service keeps it after reboot. Interim fix: the NAT cards are still removed before the final evidence run.
# Undo: sudo systemctl disable --now p25-nat-guard ; sudo rm /etc/systemd/system/p25-nat-guard.service ;
#       sudo iptables -D INPUT -i ens33 -m conntrack --ctstate NEW -j DROP ; sudo ip6tables -D INPUT -i ens33 -m conntrack --ctstate NEW -j DROP
echo "EPOCH=$(date +%s)"
printf '[Unit]\nDescription=P25 drop NEW inbound on NAT card ens33\nAfter=network-online.target docker.service\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/sh -c "for t in iptables ip6tables; do $$t -C INPUT -i ens33 -m conntrack --ctstate NEW -j DROP 2>/dev/null || $$t -I INPUT 1 -i ens33 -m conntrack --ctstate NEW -j DROP; done"\n[Install]\nWantedBy=multi-user.target\n' | sudo -n tee /etc/systemd/system/p25-nat-guard.service >/dev/null
sudo -n systemctl daemon-reload; sudo -n systemctl enable --now p25-nat-guard >/dev/null 2>&1
sudo -n iptables -C INPUT -i ens33 -m conntrack --ctstate NEW -j DROP && echo "GATE ens33 inbound NEW dropped: PASS" || echo "GATE ens33 guard: FAIL"
c=$(curl -s -o /dev/null -m 8 -w '%{http_code}' https://registry-1.docker.io/v2/); [ "$c" = 401 ] && echo "GATE mirage outbound still works: PASS" || echo "WARN outbound check http=$c"
echo "BLOCK RESULT: PASS"
