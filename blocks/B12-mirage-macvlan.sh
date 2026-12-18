# TARGET: mirage
# CHANGE: promisc on the 4 zone NICs (not persistent unless mirage-promisc.service is enabled) + 4 Docker macvlan networks.
# Undo: sudo docker network rm net-zone1 net-zone2 net-zone3 net-twins
echo "EPOCH=$(date +%s)"
D="sudo -n docker"
echo "--- promisc service"; systemctl is-enabled mirage-promisc 2>&1; systemctl is-active mirage-promisc 2>&1
for z in zone1 zone2 zone3 twins; do sudo -n ip link set $z promisc on; printf '%s promisc flag: ' $z; ip -d link show $z | grep -c PROMISC; done
mk(){ if $D network inspect $1 >/dev/null 2>&1; then echo "exists $1"; else $D network create -d macvlan --subnet=$2 --gateway=$3 -o parent=$4 $1 >/dev/null && echo "created $1"; fi; }
mk net-zone1 10.10.1.0/24 10.10.1.1 zone1
mk net-zone2 10.10.2.0/24 10.10.2.1 zone2
mk net-zone3 10.10.3.0/24 10.10.3.1 zone3
mk net-twins 10.10.9.0/24 10.10.9.1 twins
n=$($D network ls --format '{{.Name}}' | grep -c '^net-')
echo "--- gVisor smoke test"
r=$($D run --rm --runtime runsc alpine:3.20 echo gvisor-ok 2>&1 | tail -1)
echo "$r" | grep -q gvisor-ok && echo "GATE gvisor: PASS" || echo "WARN gvisor smoke test failed ($r) - Cowrie will use runc"
if [ "$n" = 4 ]; then echo "GATE macvlan-networks 4/4: PASS"; echo "BLOCK RESULT: PASS"
else echo "GATE macvlan-networks $n/4: FAIL"; echo "BLOCK RESULT: FAIL"; fi
