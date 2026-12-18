# TARGET: local
# B57 brief example checks (profile C). Evidence -> evidence\tc\  (TC-03 external-scan refusal runs after the NAT cards are removed: B59)
#  TC-01 normal: O1 query pc-17 -> hr-db:5432 works and the pass is in the pfSense log
#  TC-02 invalid: pc-17 -> hr-db:22 (port not allowed) is denied and the block is in the pfSense log
#  TC-04 edge: 2-minute baseline of 12 normal O1 queries -> 0 IDS alerts, 0 decoy touches, 0 quarantines
#  TC-05 repeatability: the same loud attack 5 times (setup C) -> consistent alerts and quarantines (results-tc05.csv)
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$ssh = Join-Path $env:USERPROFILE '.ssh'
$opt = @('-i',(Join-Path $ssh 'id_ed25519_mirage'),'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','ConnectTimeout=8','-o',('UserKnownHostsFile=' + (Join-Path $ssh 'known_hosts_p25')))
$mi = 'abot@10.99.0.10'; $pc = 'pc17@10.10.1.17'; $pf = 'admin@10.99.0.1'
function X($h,$c){ @(($c -replace "`r","") | & ssh @opt $h "tr -d '\r' | sh" 2>&1 | % { "$_" }) }
$d = Join-Path $root 'evidence\tc'; New-Item -ItemType Directory -Force $d | Out-Null
"EPOCH=$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())"
X $mi 'mirage profile C >/dev/null; sleep 25; mirage reset >/dev/null' | Out-Null
$bad = 0
# TC-01
$o = X $pc "psql -h 10.10.3.20 -U hrapp -d hr -w -tAc 'select count(*) from salaries'"
Start-Sleep 2
$log = X $pf "grep ',pass,' /var/log/filter.log | grep '10.10.1.17,10.10.3.20' | grep ',5432,' | tail -1"
@("TC-01 command: psql -h 10.10.3.20 -U hrapp -d hr -c 'select count(*) from salaries'", "result rows: $($o -join ' ')", "pfSense pass log:", $log) | Set-Content -Encoding ascii "$d\TC-01-allowed-service.txt"
if(($o -join '') -match '^\s*60\s*$' -and ($log -join '') -match 'pass'){ "GATE TC-01 allowed service reachable + logged: PASS" } else { "GATE TC-01: FAIL"; $bad++ }
# TC-02
$o = X $pc 'nc -w 3 10.10.3.20 22 </dev/null >/dev/null 2>&1 && echo CONNECTED || echo DENIED'
Start-Sleep 2
$log = X $pf "grep ',block,' /var/log/filter.log | grep '10.10.1.17,10.10.3.20' | grep ',22,' | tail -1"
@("TC-02 command: nc -w 3 10.10.3.20 22  (port 22 on the real server is not allowed from the office)", "result: $($o -join ' ')", "pfSense block log:", $log) | Set-Content -Encoding ascii "$d\TC-02-blocked-port.txt"
if(($o -join '') -match 'DENIED' -and ($log -join '') -match 'block'){ "GATE TC-02 blocked port denied + logged: PASS" } else { "GATE TC-02: FAIL"; $bad++ }
# TC-04
$e0 = [int](("" + (X $mi 'sudo -n cat /home/abot/p25/logs/suricata/eve.json | grep -c event_type.:.alert')).Trim())
X $mi 'mirage reset >/dev/null' | Out-Null
X $pc "for i in 1 2 3 4 5 6 7 8 9 10 11 12; do psql -h 10.10.3.20 -U hrapp -d hr -w -tAc 'select count(*) from salaries' >/dev/null; sleep 10; done" | Out-Null
Start-Sleep 3
$e1 = [int](("" + (X $mi 'sudo -n cat /home/abot/p25/logs/suricata/eve.json | grep -c event_type.:.alert')).Trim())
$tl = X $mi 'sudo -n cat /home/abot/p25/evidence/timeline.jsonl'
$t = @($tl | ? { $_ -match '"event": "touch"' }).Count; $q = @($tl | ? { $_ -match '"event": "quarantine"' }).Count
@("TC-04 baseline: 12 normal O1 queries from pc-17, one every 10 s (2 minutes), profile C",
  "IDS alerts during baseline: $($e1-$e0)", "decoy/IDS touches in timeline: $t", "quarantines: $q",
  "Before tuning (B33 first run, 2026-12-18): ET sid 2010939 alerted on the same query and quarantined the user (false positive). Fixed by B34.") | Set-Content -Encoding ascii "$d\TC-04-baseline.txt"
if(($e1 -eq $e0) -and $t -eq 0 -and $q -eq 0){ "GATE TC-04 baseline 0 alerts/0 touches/0 quarantines: PASS" } else { "GATE TC-04: FAIL (alerts $($e1-$e0), touches $t, q $q)"; $bad++ }
# TC-05
$ex = Join-Path $root 'interactive\run-experiment.ps1'
1..5 | % { & $ex -Setup C -Style loud -Id "TC05-C-loud-$_" -Results 'results-tc05.csv' | Out-Null }
$r = @(Import-Csv (Join-Path $root 'evidence\results-tc05.csv') | ? { $_.run -like 'TC05-*' } | Select -Last 5)
$qs = @($r | ? { $_.quarantined -eq 'True' } | % { [double]$_.touch_to_quarantine_s }); $as = @($r | % { [double]$_.alarm_delay_s })
$safe = @($r | ? { $_.real_file_access -eq 'False' -and $_.twin_access -eq 'True' }).Count
$st = "runs=$($r.Count) quarantined=$($qs.Count) real_safe+twin=$safe alarm_s min/mean/max=$([math]::Round(($as|Measure -Min).Minimum,3))/$([math]::Round(($as|Measure -Ave).Average,3))/$([math]::Round(($as|Measure -Max).Maximum,3)) touch_to_q_s min/mean/max=$([math]::Round(($qs|Measure -Min).Minimum,3))/$([math]::Round(($qs|Measure -Ave).Average,3))/$([math]::Round(($qs|Measure -Max).Maximum,3))"
@("TC-05 repeatability: same loud attack 5 times, setup C", $st, "", ($r | Format-Table run,alarm_delay_s,touch_to_quarantine_s,real_file_access,twin_access,first_sensor,ids_alerts -AutoSize | Out-String -Width 200)) | Set-Content -Encoding ascii "$d\TC-05-repeatability.txt"
"INFO TC-05 $st"
if($r.Count -eq 5 -and $qs.Count -eq 5 -and $safe -eq 5){ "GATE TC-05 5/5 consistent: PASS" } else { "GATE TC-05: FAIL"; $bad++ }
Get-ChildItem $d -File | ? Name -ne 'SHA256SUMS.txt' | Get-FileHash | % { "{0}  {1}" -f $_.Hash.ToLower(),(Split-Path $_.Path -Leaf) } | Set-Content -Encoding ascii "$d\SHA256SUMS.txt"
if($bad -eq 0){ "BLOCK RESULT: PASS" } else { "BLOCK RESULT: FAIL" }
