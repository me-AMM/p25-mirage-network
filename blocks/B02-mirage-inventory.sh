# TARGET: mirage
# READ-ONLY. Uses sudo -n (passwordless) - run interactive\S01-mirage-sudo.ps1 first.
echo "EPOCH=$(date +%s)"
echo "--- os"; . /etc/os-release; echo "$PRETTY_NAME"; uname -r
echo "--- cpu/ram/disk"; nproc; free -m | sed -n 2p; df -h / | tail -1
echo "--- sudo"; sudo -n true 2>/dev/null && echo "sudo: passwordless OK" || echo "WARN sudo needs a password (run S01 first)"
echo "--- interfaces"; ip -br a; ip -br link | awk '{print $1,$3}'
echo "--- routes"; ip route
echo "--- netplan"; sudo -n sh -c 'cat /etc/netplan/*.yaml' 2>&1 | head -70
echo "--- docker"
D=docker; docker ps >/dev/null 2>&1 || D="sudo -n docker"
$D --version 2>&1
$D info --format 'server={{.ServerVersion}} cgroup={{.CgroupVersion}} runtimes={{range $k,$v := .Runtimes}}{{$k}} {{end}}' 2>&1 | head -2
$D ps -a --format '{{.Names}} | {{.Image}} | {{.Status}} | {{.Ports}}' 2>&1 | head -30
$D images --format '{{.Repository}}:{{.Tag}} {{.Size}}' 2>&1 | head -20
$D network ls 2>&1
echo "--- tools"
for c in runsc python3 pip3 git curl nft iptables chronyc suricata psql; do printf '%s: ' $c; command -v $c || echo missing; done
python3 --version 2>&1
echo "--- services"; for s in ssh docker chrony systemd-timesyncd; do printf '%s=' $s; systemctl is-active $s 2>&1; done
echo "--- listening"; ss -tlnH | awk '{print $4}' | sort -u | head -20
echo "--- time sync"; timedatectl 2>&1 | grep -E 'synchronized|NTP|Time zone'
echo "--- internet"; curl -s -o /dev/null -w 'docker registry http %{http_code}\n' --max-time 6 https://registry-1.docker.io/v2/ || echo "WARN no internet"
echo "--- home"; ls ~ | head -20
echo "BLOCK RESULT: DONE"
