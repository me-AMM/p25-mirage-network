# TARGET: local
# B64 (stretch) detection coverage: which sensor detects which attack technique (MITRE ATT&CK), from the recorded evidence
# (V7 final runs, Kali K1) plus one new TI check (Kali pings decoy 10.10.2.104 under profile B -> TI feed + decoy rule).
# Output: evidence\coverage\coverage.csv + coverage.md + SHA256SUMS. Sensors: Cowrie, shallow decoys, Suricata P25 rules,
# Suricata ET Open, TI feed (sid 2500010).
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$ssh = Join-Path $env:USERPROFILE '.ssh'
$opt = @('-i',(Join-Path $ssh 'id_ed25519_mirage'),'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','ConnectTimeout=8','-o',('UserKnownHostsFile=' + (Join-Path $ssh 'known_hosts_p25')))
$mi = 'abot@10.99.0.10'; $ka = 'kali@10.66.0.66'
function X($h,$c){ @(($c -replace "`r","") | & ssh @opt $h "tr -d '\r' | bash" 2>&1 | % { "$_" }) }
"EPOCH=$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())"
$d = Join-Path $root 'evidence\coverage'; New-Item -ItemType Directory -Force $d | Out-Null
# TI check
X $mi 'mirage profile B >/dev/null; sleep 25; mirage reset >/dev/null' | Out-Null
$e0 = [int](("" + (X $mi 'sudo -n cat /home/abot/p25/logs/suricata/eve.json | wc -l')).Trim())
X $ka 'ping -c 2 -W 1 10.10.2.104 >/dev/null 2>&1; true' | Out-Null; Start-Sleep 4
X $mi "sudo -n tail -n +$($e0+1) /home/abot/p25/logs/suricata/eve.json | grep event_type.:.alert | grep 10.66.0.66" | Set-Content -Encoding ascii "$d\TI-check-ids-alerts.jsonl"
X $mi 'sudo -n cat /home/abot/p25/evidence/timeline.jsonl' | Set-Content -Encoding ascii "$d\TI-check-timeline.jsonl"
X $mi 'mirage profile C >/dev/null' | Out-Null
function Sens($tlFile, $idsFile){
  $s = @{cowrie=0; shallow=0; p25=0; et=0; ti=0}; $first = $null
  if($tlFile -and (Test-Path $tlFile -PathType Leaf)){ foreach($l in Get-Content $tlFile){ if($l -match '"event": "touch"'){ $j = $l | ConvertFrom-Json
    if(-not $first){ $first = $j.alarm_delay_s }
    if("$($j.decoy)" -notlike 'ids:*'){ if($j.decoy -in 'd2-101','d2-102','d2-103','d3-31','d3-32'){ $s.cowrie++ } else { $s.shallow++ } } } } }
  if($idsFile -and (Test-Path $idsFile -PathType Leaf)){ foreach($l in Get-Content $idsFile){ if($l -match '"signature_id":(\d+)'){ $id = [int]$matches[1]
    if($id -eq 2500010){ $s.ti++ } elseif($id -ge 2500000 -and $id -lt 2600000){ $s.p25++ } else { $s.et++ } } } }
  $s.first = $first; $s }
$runs = @(
  @('Network service discovery (nmap sweep) + SSH to decoys, from office PC', 'T1046, T1021.004', 'V7-M-B-loud', 'evidence\runs\V7-M-B-loud\timeline.jsonl', 'evidence\runs\V7-M-B-loud\ids-alerts.jsonl'),
  @('Valid accounts: stolen credential, bulk read of the real DB (quiet)', 'T1078, T1213', 'V7-M-B-quiet', 'evidence\runs\V7-M-B-quiet\timeline.jsonl', 'evidence\runs\V7-M-B-quiet\ids-alerts.jsonl'),
  @('Kali: scan + SSH brute force (Hydra) + web scan (Nikto) on decoys', 'T1046, T1110.001, T1595.002', 'K1 (profile B)', '', 'evidence\kali\K1-ids-alerts.jsonl'),
  @('Kali: ICMP host discovery of a decoy (TI watchlisted source)', 'T1018', 'TI check', "evidence\coverage\TI-check-timeline.jsonl", 'evidence\coverage\TI-check-ids-alerts.jsonl'))
$rows = foreach($r in $runs){ $s = Sens (Join-Path $root $r[3]) (Join-Path $root $r[4])
  if($r[2] -like 'K1*'){ $k = Get-Content (Join-Path $root 'evidence\kali\K1-profile-B.txt') -TotalCount 2 | Select -Last 1
    if($k -match 'shallow=(\d+)'){ $s.shallow = [int]$matches[1] }; if($k -match 'cowrie=(\d+)'){ $s.cowrie = [int]$matches[1] }; if($k -match 'alarm_s=([\d.]+)'){ $s.first = $matches[1] } }
  $n = @('cowrie','shallow','p25','et','ti' | ? { $s[$_] -gt 0 }).Count
  [pscustomobject]@{ attack=$r[0]; attck=$r[1]; evidence=$r[2]; cowrie=$s.cowrie; shallow_decoys=$s.shallow; suricata_p25=$s.p25; suricata_et=$s.et; ti_feed=$s.ti; sensors_detecting="$n/5"; first_alarm_s=$s.first } }
$rows | Export-Csv -NoTypeInformation -Encoding ascii "$d\coverage.csv"
$det = @($rows | ? { $_.sensors_detecting -notlike '0/*' }).Count
$md = @('# Detection coverage (counts of events per sensor; 0 = not seen)', '', '| Attack | ATT&CK | Evidence | Cowrie | Shallow decoys | Suricata P25 | Suricata ET | TI feed | Sensors | First alarm (s) |', '|---|---|---|---|---|---|---|---|---|---|')
$md += $rows | % { "| $($_.attack) | $($_.attck) | $($_.evidence) | $($_.cowrie) | $($_.shallow_decoys) | $($_.suricata_p25) | $($_.suricata_et) | $($_.ti_feed) | $($_.sensors_detecting) | $($_.first_alarm_s) |" }
$md += @('', "Attack scenarios detected by at least one sensor: $det of $($rows.Count). Quiet valid-account access is seen only by the P25 bulk-read rule (single point of detection).")
$md | Set-Content -Encoding ascii "$d\coverage.md"
Get-ChildItem $d -File | ? Name -ne 'SHA256SUMS.txt' | Get-FileHash | % { "{0}  {1}" -f $_.Hash.ToLower(),(Split-Path $_.Path -Leaf) } | Set-Content -Encoding ascii "$d\SHA256SUMS.txt"
$rows | % { "INFO $($_.evidence): cowrie=$($_.cowrie) shallow=$($_.shallow_decoys) p25=$($_.suricata_p25) et=$($_.suricata_et) ti=$($_.ti_feed) [$($_.sensors_detecting)]" }
$ti = ($rows | Select -Last 1).ti_feed
if($det -eq $rows.Count -and $ti -gt 0){ "GATE coverage $det/$($rows.Count), TI feed fired: PASS"; "BLOCK RESULT: PASS" } else { "GATE coverage: FAIL (det $det, ti $ti)"; "BLOCK RESULT: FAIL" }
