# TARGET: pc17
# CHANGE: bring up Zone1 NIC eth1 = 10.10.1.17/24 (NAT eth0 stays for now). Backup: /etc/network/interfaces.bak-p25
# Undo: doas cp /etc/network/interfaces.bak-p25 /etc/network/interfaces && doas ifdown eth1
echo "EPOCH=$(date +%s)"
F=/etc/network/interfaces
[ -f $F.bak-p25 ] || doas cp $F $F.bak-p25
if ! grep -q 'iface eth1' $F; then
  printf '\nauto eth1\niface eth1 inet static\n    address 10.10.1.17/24\n    up ip route add 10.99.0.0/24 via 10.10.1.1\n' | doas tee -a $F >/dev/null
fi
doas ifup eth1 2>&1
sleep 2
ip -4 addr show eth1 | grep inet
ip route | grep -E '10\.99|10\.10'
if ip -4 addr show eth1 | grep -q '10.10.1.17/24'; then echo "GATE pc17 eth1 10.10.1.17: PASS"; echo "BLOCK RESULT: PASS"
else echo "GATE pc17 eth1 10.10.1.17: FAIL"; echo "BLOCK RESULT: FAIL"; fi
