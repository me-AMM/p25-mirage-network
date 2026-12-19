# TARGET: local
# B61 attacks from Kali (Outside 10.66.0.66), brief step 3: Nmap, Hydra (Cowrie decoy only), web scanner (Nikto on decoy d2-110).
#  K1 profile B (alerts only): every tool runs to the end -> which sensor sees which tool (detection coverage)
#  K2 profile C (full Mirage): same attack -> first touch quarantines Kali, the rest is blocked by pfSense (response)
# Targets are lab decoys only (pfSense allows Outside -> DECOYS and pc-17:22 only). Evidence -> evidence\kali\
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$ssh = Join-Path $env:USERPROFILE '.ssh'
$opt = @('-i',(Join-Path $ssh 'id_ed25519_mirage'),'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','ConnectTimeout=8','-o',('UserKnownHostsFile=' + (Join-Path $ssh 'known_hosts_p25')),'-o','StrictHostKeyChecking=accept-new')
$mi = 'abot@10.99.0.10'; $ka = 'kali@10.66.0.66'; $pf = 'admin@10.99.0.1'
function X($h,$c){ @(($c -replace "`r","") | & ssh @opt $h "tr -d '\r' | bash" 2>&1 | % { "$_" }) }
function XP($c){ @(($c -replace "`r","") | & ssh @opt $pf "tr -d '\r' | sh" 2>&1 | % { "$_" }) }
"EPOCH=$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())"
$k = X $ka 'echo ok; command -v nmap hydra nikto | wc -l'
if(($k -join ' ') -notmatch 'ok\s+3'){ "GATE Kali ssh + tools (nmap, hydra, nikto): FAIL ($($k -join ' '))"; "BLOCK RESULT: FAIL"; exit 1 }
"GATE Kali ssh + tools: PASS"
$atk = @'
printf 'admin\n123456\npassword\nqwerty\nletmein\nbackup\nchangeme\nwelcome\n' > /tmp/p25_pw.txt
echo "=== nmap"; timeout 90 nmap -sT -Pn -n -T4 --max-retries 1 --host-timeout 15s -p 22,80,443,445,3389 10.10.2.101-112 10.10.3.31-33 -oG - 2>&1 | grep -c '/open/' | sed 's/^/hosts_with_open_ports=/'
echo "=== hydra (Cowrie decoy 10.10.2.101)"; timeout 60 hydra -l root -P /tmp/p25_pw.txt -t 4 -f -I ssh://10.10.2.101 2>&1 | grep -E 'login:|successfully|attempt|ERROR|completed' | head -4
echo "=== nikto (decoy 10.10.2.110:80)"; timeout 60 nikto -h http://10.10.2.110 -maxtime 45s -nointeractive 2>&1 | grep -E '^\+ (Target|Start|End|[0-9]+ (requests|host))|ERROR' | head -5
rm -f /tmp/p25_pw.txt
'@
$d = Join-Path $root 'evidence\kali'; New-Item -ItemType Directory -Force $d | Out-Null
$bad = 0
foreach($run in @(@('K1','B'),@('K2','C'))){
  $id = $run[0]; $p = $run[1]
  X $mi "mirage profile $p >/dev/null; sleep 25; mirage reset >/dev/null; mirage release 10.66.0.66 >/dev/null" | Out-Null
  $e0 = [int](("" + (X $mi 'sudo -n cat /home/abot/p25/logs/suricata/eve.json | wc -l')).Trim())
  $b0 = [int](("" + (XP "grep -c '10.66.0.66,' /var/log/filter.log")).Trim())
  $t0 = Get-Date; $out = X $ka $atk; $secs = [math]::Round(((Get-Date)-$t0).TotalSeconds,1)
  Start-Sleep 4
  $al = X $mi "sudo -n tail -n +$($e0+1) /home/abot/p25/logs/suricata/eve.json | grep event_type.:.alert | grep src_ip.:.10.66.0.66"
  $sids = $al | % { if($_ -match '"signature_id":(\d+),.*?"signature":"([^"]+)"'){ "$($matches[1]) $($matches[2])" } } | Group-Object | Sort Count -Desc | % { "$($_.Count)x $($_.Name)" }
  $tl = @(X $mi 'sudo -n cat /home/abot/p25/evidence/timeline.jsonl' | ? { $_.StartsWith('{') } | % { $_ | ConvertFrom-Json } | ? { $_.src -eq '10.66.0.66' })
  $tch = @($tl | ? event -eq 'touch'); $q = $tl | ? { $_.event -eq 'quarantine' -and $_.ok } | Select -First 1
  $sens = ($tch | % { if("$($_.decoy)".StartsWith('ids:')){'ids'}elseif($_.decoy -in 'd2-101','d2-102','d2-103','d3-31','d3-32'){'cowrie'}else{'shallow'} } | Group-Object | % { "$($_.Name)=$($_.Count)" }) -join ' '
  $blk = [int](("" + (XP "grep ',block,' /var/log/filter.log | grep -c '10.66.0.66,'")).Trim()) - 0
  $sum = "profile=$p attack_s=$secs touches=$($tch.Count) [$sens] first_sensor=$(($tch|Select -First 1).decoy) alarm_s=$(($tch|Select -First 1).alarm_delay_s) quarantined=$([bool]$q) touch_to_q_s=$($q.touch_to_quarantine_s) ids_alerts=$(@($al).Count) pf_block_lines_from_kali=$blk"
  @("$id attack from Kali 10.66.0.66 ($(Get-Date -Format s))", $sum, "", "--- tool output", $out, "", "--- IDS signatures (count x sid signature)", $sids, "", "--- pfSense block lines from Kali (last 3)", (XP "grep ',block,' /var/log/filter.log | grep '10.66.0.66,' | tail -3 | cut -c1-170")) | Set-Content -Encoding ascii "$d\$id-profile-$p.txt"
  $al | Set-Content -Encoding ascii "$d\$id-ids-alerts.jsonl"
  "INFO $id $sum"; $sids | Select -First 6 | % { "INFO $id sig $_" }
  if($p -eq 'B' -and $tch.Count -gt 0 -and -not $q){ "GATE $id detection, no response: PASS" } elseif($p -eq 'C' -and $q){ "GATE $id Kali quarantined: PASS" } else { "GATE ${id}: FAIL"; $bad++ }
}
X $mi 'mirage release 10.66.0.66 >/dev/null; mirage profile C >/dev/null' | Out-Null
Get-ChildItem $d -File | ? Name -ne 'SHA256SUMS.txt' | Get-FileHash | % { "{0}  {1}" -f $_.Hash.ToLower(),(Split-Path $_.Path -Leaf) } | Set-Content -Encoding ascii "$d\SHA256SUMS.txt"
if($bad -eq 0){ "BLOCK RESULT: PASS" } else { "BLOCK RESULT: FAIL" }
