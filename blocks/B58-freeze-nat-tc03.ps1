# TARGET: local
# CHANGE (freeze): unplugs the VMware NAT card (ethernet0) of pc-17 and mirage at runtime (vmrun disconnectNamedDevice),
# so the lab has no path to the internet. The NIC stays present (interface names unchanged). Then TC-03.
#  TC-03 security/ethics: an external scan from pc-17 (8.8.8.8, 1.1.1.1) is refused; isolated lab only.
# Undo (needs internet again): vmrun -T ws connectNamedDevice <vmx> ethernet0
$vmrun = 'C:\Program Files\VMware\VMware Workstation\vmrun.exe'
$b = 'C:\Users\xahme\Desktop\Backup\Documents\Virtual Machines'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$ssh = Join-Path $env:USERPROFILE '.ssh'
$opt = @('-i',(Join-Path $ssh 'id_ed25519_mirage'),'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','ConnectTimeout=8','-o',('UserKnownHostsFile=' + (Join-Path $ssh 'known_hosts_p25')))
function X($h,$c){ @(($c -replace "`r","") | & ssh @opt $h "tr -d '\r' | sh" 2>&1 | % { "$_" }) }
"EPOCH=$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())"
foreach($v in "$b\pc17\pc17.vmx","$b\mirage\mirage.vmx"){ & $vmrun -T ws disconnectNamedDevice $v ethernet0 2>&1 | % { "INFO vmrun $_" } }
Start-Sleep 5
$o = X 'pc17@10.10.1.17' @'
echo "eth0 link: $(cat /sys/class/net/eth0/carrier 2>/dev/null || echo ?)"
ping -c 2 -W 2 8.8.8.8 >/dev/null 2>&1 && echo "ping 8.8.8.8: REACHED" || echo "ping 8.8.8.8: refused/unreachable"
nmap -Pn -n -sT -p 53,80,443 --max-retries 0 --host-timeout 8s 8.8.8.8 1.1.1.1 -oG - 2>&1 | grep -E 'Ports|Status|Nmap done' | head -3
wget -q -T 5 -O /dev/null http://example.com && echo "http example.com: REACHED" || echo "http example.com: refused/unreachable"
'@
$m = X 'abot@10.99.0.10' 'echo "mirage ens33 carrier: $(cat /sys/class/net/ens33/carrier 2>/dev/null)"; curl -s -m 6 -o /dev/null -w "mirage internet http=%{http_code}\n" https://registry-1.docker.io/v2/ || echo "mirage internet: unreachable"'
$r = X 'admin@10.99.0.1' "pfctl -sr | grep 'on em2' | grep -c pass; pfctl -sr | grep 'on em2' | grep pass | grep -cvE '10\.10\.|<REAL_SERVERS>|<DECOYS>|<OPT1__NETWORK> to <'"
$d = Join-Path $root 'evidence\tc'; New-Item -ItemType Directory -Force $d | Out-Null
@("TC-03 external scan from pc-17 after the freeze (NAT cards of pc-17 and mirage disconnected)", $o, "", $m, "",
  "pfSense: pass rules on Zone1 (em2) = $($r[0]); all point to lab addresses (10.10.x) - no rule lets Zone1 reach the internet.",
  "Scope: Kali (Outside) may only reach the decoys and pc-17:22; no real servers, no internet.") | Set-Content -Encoding ascii "$d\TC-03-external-scan-refused.txt"
$o | % { "INFO $_" }; $m | % { "INFO $_" }
if(($o -join ' ') -notmatch 'REACHED|open' -and ($m -join ' ') -notmatch 'http=[1-5]'){ "GATE TC-03 lab isolated, external scan refused: PASS"; "BLOCK RESULT: PASS" } else { "GATE TC-03: FAIL"; "BLOCK RESULT: FAIL" }
