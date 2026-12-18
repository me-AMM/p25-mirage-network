# TARGET: local
# B04 READ-ONLY recon for the Suricata design. Changes nothing on any VM. Side effects only:
#  - temp files /tmp/p25_b04_* on mirage (deleted at the end)
#  - harmless lab test traffic from pc-17: 2 pings + 1 TCP/8080 probe to decoy 10.10.2.104, 1 psql count to hr-db,
#    1 TCP 22/443 probe to 192.168.96.130/.131, 10.10.1.1, 10.99.0.1, 10.99.0.10 (tests the NAT bypass and firewall blocks)
# Expected: pc-17 is NOT quarantined. If it is, undo on mirage with: mirage release 10.10.1.17
$ssh = Join-Path $env:USERPROFILE '.ssh'
$opt = @('-i',(Join-Path $ssh 'id_ed25519_mirage'),'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','ConnectTimeout=8','-o',('UserKnownHostsFile=' + (Join-Path $ssh 'known_hosts_p25')),'-o','StrictHostKeyChecking=accept-new')
$pf = 'admin@10.99.0.1'; $mi = 'abot@10.99.0.10'; $pc = 'pc17@10.10.1.17'
function RX($t,$sh,$body){ ($body -replace "`r","") | & ssh @opt $t $sh 2>&1 | ForEach-Object { "$_" } }
"EPOCH=$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())"
$os = Get-CimInstance Win32_OperatingSystem
"INFO pc ram_free_mb=$([int]($os.FreePhysicalMemory/1024)) total_mb=$([int]($os.TotalVisibleMemorySize/1024))"

RX $mi 'bash -s' @'
echo "INFO mirage kernel=$(uname -r) cpus=$(nproc)"
free -m | awk '/Mem:/{print "INFO mem_mb total="$2" used="$3" avail="$7} /Swap:/{print "INFO swap_mb total="$2" used="$3}'
df -h / | awk 'NR==2{print "INFO disk_root size="$2" avail="$4}'
echo "INFO tools $(for t in tcpdump ethtool jq curl; do printf "%s=%s " $t $(command -v $t >/dev/null && echo y || echo n); done)"
for i in zone1 zone2 zone3 twins ens41 ens33; do p=$(ip -d link show $i 2>/dev/null | grep -o 'promiscuity [0-9]*'); o=$(ethtool -k $i 2>/dev/null | grep -E '^(generic-receive-offload|large-receive-offload):' | sed 's/-offload//;s/ //g' | tr '\n' ' '); echo "INFO nic $i $(cat /sys/class/net/$i/operstate 2>/dev/null) $p $o"; done
echo "INFO docker $(sudo -n docker version -f '{{.Server.Version}}') runtimes=$(sudo -n docker info -f '{{range $k,$v := .Runtimes}}{{$k}},{{end}}')"
sudo -n docker network ls --filter driver=macvlan -q | xargs -r sudo -n docker network inspect -f 'INFO net {{.Name}} parent={{index .Options "parent"}} subnet={{range .IPAM.Config}}{{.Subnet}}{{end}}'
sudo -n docker stats --no-stream --format 'INFO ct {{.Name}} {{.MemUsage}} cpu={{.CPUPerc}}'
for n in $(sudo -n docker ps --format '{{.Names}}' | grep -E '^d[23]-' | sort); do
  read pid rt img ip <<< "$(sudo -n docker inspect -f '{{.State.Pid}} {{.HostConfig.Runtime}} {{.Config.Image}} {{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $n)"
  ports=$(sudo -n nsenter -t $pid -n ss -Hlntu 2>/dev/null | awk '{n=split($5,a,":"); print $1"/"a[n]}' | sort -u | tr '\n' ',')
  echo "INFO decoy $n $ip rt=$rt img=$img listen=${ports:-not-visible}"
done
sudo -n docker images --format 'INFO img {{.Repository}}:{{.Tag}} {{.Size}}' | grep -iE 'suricata|cowrie|postgres|python|alpine'
curl -s -o /dev/null -m 6 -w 'INFO net docker_registry_http=%{http_code}\n' https://registry-1.docker.io/v2/ || echo "INFO net docker_registry unreachable"
curl -s -o /dev/null -m 6 -w 'INFO net et_rules_http=%{http_code}\n' https://rules.emergingthreats.net/ || echo "INFO net et_rules unreachable"
echo "INFO ctl $(systemctl show mirage-controller -p ActiveState -p Restart -p RestartUSec -p User -p NRestarts | tr '\n' ' ')"
echo "INFO promisc-svc $(systemctl cat mirage-promisc 2>/dev/null | grep -E '^Exec' | tr '\n' ' ' | cut -c1-200)"
echo "INFO logs $(find ~/p25/logs -maxdepth 2 -type f -printf '%P(%s) ' | cut -c1-600)"
mirage status 2>&1 | sed 's/^/INFO status /'
'@

RX $mi 'bash -s' @'
sudo -n rm -f /tmp/p25_b04_*
(sudo -n wc -l < ~/p25/evidence/timeline.jsonl || echo 0) > /tmp/p25_b04_tl0 2>/dev/null
sudo -n nohup timeout 40 tcpdump -n -l -i zone2 host 10.10.2.104 > /tmp/p25_b04_z2.txt 2>/dev/null < /dev/null &
sudo -n nohup timeout 40 tcpdump -n -l -i zone3 host 10.10.3.20 and port 5432 > /tmp/p25_b04_z3.txt 2>/dev/null < /dev/null &
sleep 2; echo "INFO capture started"
'@

RX $pc 'sh -s' @'
ping -c 2 -W 1 10.10.2.104 >/dev/null 2>&1 && echo "INFO pc17 icmp->decoy.104 replied" || echo "INFO pc17 icmp->decoy.104 no-reply"
nmap -Pn -n -sT -p 8080 --max-retries 0 10.10.2.104 -oG - 2>/dev/null | grep 'Ports:' | sed -E 's/Host: ([0-9.]+).*Ports: (.*)/INFO pc17 decoy \1 \2/'
echo "INFO pc17 O1 rows=$(psql -h 10.10.3.20 -U hrapp -d hr -w -tAc 'select count(*) from salaries' 2>&1 | head -1 | cut -c1-80)"
nmap -Pn -n -sT -p 22,443 --max-retries 0 --host-timeout 6s 192.168.96.130 192.168.96.131 10.10.1.1 10.99.0.1 10.99.0.10 -oG - 2>/dev/null | grep 'Ports:' | sed -E 's/Host: ([0-9.]+).*Ports: (.*)/INFO pc17 reach \1 \2/'
ip route | sed 's/^/INFO pc17 route /'
'@

RX $mi 'bash -s' @'
sleep 2; sudo -n pkill -f '[t]cpdump -n -l -i zone'; sleep 1
echo "INFO cap zone2 .104 total=$(wc -l < /tmp/p25_b04_z2.txt) icmp=$(grep -c ICMP /tmp/p25_b04_z2.txt) tcp8080=$(grep -c '\.8080' /tmp/p25_b04_z2.txt)"
echo "INFO cap zone3 hr-db:5432 pkts=$(wc -l < /tmp/p25_b04_z3.txt)"
head -2 /tmp/p25_b04_z2.txt | cut -c1-110 | sed 's/^/INFO cap z2 sample /'
n0=$(cat /tmp/p25_b04_tl0); sudo -n tail -n +$((n0+1)) ~/p25/evidence/timeline.jsonl 2>/dev/null | cut -c1-150 | sed 's/^/INFO tl-new /'
mirage status 2>&1 | grep -i quarant | sed 's/^/INFO after /'
sudo -n rm -f /tmp/p25_b04_*
'@

RX $pf 'sh -s' @'
echo "INFO pf version=$(cat /etc/version) mem_mb=$(( $(sysctl -n hw.physmem) / 1048576 ))"
echo "INFO pf rules total=$(pfctl -sr 2>/dev/null | wc -l | tr -d ' ') p25=$(pfctl -sr 2>/dev/null | grep -c P25) block=$(pfctl -sr 2>/dev/null | grep -c '^block') block_logged=$(pfctl -sr 2>/dev/null | grep '^block' | grep -c ' log ') nologdefaultblock=$(grep -c nologdefaultblock /cf/conf/config.xml)"
echo "INFO pf filterlog lines=$(wc -l < /var/log/filter.log | tr -d ' ') blocks_from_pc17=$(grep ',block,' /var/log/filter.log | grep -c '10.10.1.17')"
grep ',block,' /var/log/filter.log | grep '10.10.1.17' | tail -2 | cut -c1-180 | sed 's/^/INFO pf block-sample /'
sockstat -4 -6 -l | awk '$6 ~ /:(22|80|443)$/ {print "INFO pf listen "$2" "$6}' | sort -u
echo "INFO pf quarantine_table=$(pfctl -t QUARANTINE -T show 2>/dev/null | tr -d ' ' | tr '\n' ',')"
F=/root/.ssh/authorized_keys
echo "INFO ak file lines=$(wc -l < $F | tr -d ' ') last_byte=$(tail -c1 $F | od -An -c | tr -d ' ')"
ssh-keygen -lf $F 2>&1 | awk '{print "INFO ak file "$2" "$3}'
grep -m1 '<authorizedkeys>' /cf/conf/config.xml | sed 's/<[^>]*>//g;s/[[:space:]]//g' | b64decode -r > /tmp/p25_akcfg 2>/dev/null
ssh-keygen -lf /tmp/p25_akcfg 2>&1 | awk '{print "INFO ak config "$2" "$3}'; rm -f /tmp/p25_akcfg
'@
"BLOCK RESULT: PASS (read-only recon)"
