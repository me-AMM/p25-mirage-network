# TARGET: local
# B33 IDS gate tests from pc-17 (profile C). Each test is released afterwards (mirage release 10.10.1.17).
#  T1 ICMP ping to decoy 10.10.2.104            -> quarantined by Suricata (sid 2500001)
#  T2 TCP to a CLOSED port 10.10.2.105:9999     -> quarantined by Suricata
#  T3 baseline O1 query (count(*)) to hr-db     -> NO alert, NOT quarantined (TC-04)
#  T4 bulk read SELECT * FROM salaries (quiet)  -> alert sid 2500002 -> quarantined (after the read)
# Undo: nothing persistent (all quarantines released at the end).
$ssh = Join-Path $env:USERPROFILE '.ssh'
$opt = @('-i',(Join-Path $ssh 'id_ed25519_mirage'),'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','ConnectTimeout=8','-o',('UserKnownHostsFile=' + (Join-Path $ssh 'known_hosts_p25')),'-o','StrictHostKeyChecking=accept-new')
$mi = 'abot@10.99.0.10'; $pc = 'pc17@10.10.1.17'
function M($c){ @(& ssh @opt $mi $c 2>&1 | % { "$_" }) }
function P($c){ @(& ssh @opt $pc $c 2>&1 | % { "$_" }) }
"EPOCH=$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())"
M 'mirage profile C >/dev/null; sleep 12; mirage release 10.10.1.17 >/dev/null' | Out-Null
$bad = 0
function Test($name, $cmd, $wantQ){
  Start-Sleep 6
  $n0 = [int](("" + (M 'sudo -n wc -l < ~/p25/evidence/timeline.jsonl')).Trim())
  $a0 = [int](("" + (M 'sudo -n grep -c ''event_type.:.alert'' ~/p25/logs/suricata/eve.json')).Trim())
  P $cmd | Out-Null
  Start-Sleep 3
  $new = @(M "sudo -n tail -n +$($n0+1) ~/p25/evidence/timeline.jsonl" | ? { $_.StartsWith('{') } | % { $_ | ConvertFrom-Json })
  $a1 = [int](("" + (M 'sudo -n grep -c ''event_type.:.alert'' ~/p25/logs/suricata/eve.json')).Trim())
  $t = $new | ? { $_.event -eq 'touch' -and $_.src -eq '10.10.1.17' } | Select -First 1
  $q = $new | ? { $_.event -eq 'quarantine' -and $_.src -eq '10.10.1.17' -and $_.ok } | Select -First 1
  $inq = [bool]((M 'mirage status' | Select-String 'quarantined in state') -match '10\.10\.1\.17')
  $sid = (M 'sudo -n tail -n 400 ~/p25/logs/suricata/eve.json | grep ''event_type.:.alert'' | tail -1 | jq -r ''.alert.signature_id'' 2>/dev/null')
  "INFO $name alerts_new=$($a1-$a0) first_sensor=$($t.decoy) alarm_s=$($t.alarm_delay_s) quarantined=$inq touch_to_q_s=$($q.touch_to_quarantine_s) last_sid=$sid"
  if($inq -eq $wantQ -and ($wantQ -or ($a1 -eq $a0))){ "GATE ${name}: PASS" } else { "GATE ${name}: FAIL"; $script:bad++ }
  M 'mirage release 10.10.1.17 >/dev/null' | Out-Null
}
Test 'T1-icmp-decoy' 'ping -c 2 -W 1 10.10.2.104 >/dev/null 2>&1' $true
Test 'T2-closed-port-decoy' 'nc -w 2 10.10.2.105 9999 </dev/null >/dev/null 2>&1; true' $true
Test 'T3-baseline-O1' "psql -h 10.10.3.20 -U hrapp -d hr -w -tAc 'select count(*) from salaries' >/dev/null 2>&1" $false
Test 'T4-bulk-read' "psql -h 10.10.3.20 -U hrapp -d hr -w -tAc 'SELECT * FROM salaries' >/dev/null 2>&1" $true
"INFO final $(M 'mirage status' | Select-String 'quarantined in state')"
if($bad -eq 0){ "BLOCK RESULT: PASS" } else { "BLOCK RESULT: FAIL" }
