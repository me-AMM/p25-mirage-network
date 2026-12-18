# TARGET: pc17
# READ-ONLY (Alpine / busybox sh). Uses doas -n (temporary nopass rule already in place).
echo "EPOCH=$(date +%s)"
echo "--- os"; cat /etc/alpine-release; uname -r; hostname
echo "--- ram/disk"; free -m | sed -n 2p; df -h / | tail -1
echo "--- doas"; doas -n true 2>/dev/null && echo "doas: nopass OK" || echo "WARN doas needs a password"
echo "--- interfaces"; ip addr show | grep -E '^[0-9]+:|inet |link/ether'
echo "--- routes"; ip route
echo "--- /etc/network/interfaces"; cat /etc/network/interfaces
echo "--- dns"; cat /etc/resolv.conf
echo "--- services"; rc-status 2>&1 | head -20
echo "--- packages (world)"; cat /etc/apk/world | tr '\n' ' '; echo
echo "--- tools"
for c in nc curl wget python3 psql ssh; do printf '%s: ' $c; command -v $c || echo missing; done
echo "--- internet"; wget -q --spider -T 5 http://dl-cdn.alpinelinux.org/alpine/ && echo "apk mirror reachable" || echo "WARN apk mirror NOT reachable"
echo "--- user"; id; ls ~ | head -20
echo "BLOCK RESULT: DONE"
