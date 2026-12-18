# TARGET: local
# B45 gate for B42-B44 (profile C), from pc-17. Restores ttl 600 and releases pc-17 at the end.
#  T5 6 quick SSH attempts to pfSense 10.10.1.1:22 (blocked) -> IDS sid 2500003 seen on zone1, tier alert, NOT quarantined
#  T6 shallow decoy on gVisor logs a TCP touch (nc 10.10.2.104:22) -> quarantined by the decoy log or IDS
#  T7 auto-release: ttl 15 s -> pc-17 released automatically (auto_release event)
$ssh = Join-Path $env:USERPROFILE '.ssh'
$opt = @('-i',(Join-Path $ssh 'id_ed25519_mirage'),'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','ConnectTimeout=8','-o',('UserKnownHostsFile=' + (Join-Path $ssh 'known_hosts_p25')))
$mi = 'abot@10.99.0.10'; $pc = 'pc17@10.10.1.17'
function M($c){ @(($c -replace "`r","") | & ssh @opt $mi "tr -d '\r' | bash" 2>&1 | % { "$_" }) }
function P($c){ @(($c -replace "`r","") | & ssh @opt $pc "tr -d '\r' | sh" 2>&1 | % { "$_" }) }
function NewEv($n0){ @(M "sudo -n tail -n +$($n0+1) ~/p25/evidence/timeline.jsonl" | ? { $_.StartsWith('{') } | % { $_ | ConvertFrom-Json }) }
function N0(){ [int](("" + (M 'sudo -n cat ~/p25/evidence/timeline.jsonl | wc -l')).Trim()) }
function InQ(){ [bool]((M 'mirage status' | Select-String 'quarantined in state') -match '10\.10\.1\.17') }
"EPOCH=$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())"
M "mirage profile C >/dev/null; sleep 25; mirage release 10.10.1.17 >/dev/null; mirage ttl 600 >/dev/null" | Out-Null
$bad = 0
$n0 = N0; P 'for i in 1 2 3 4 5 6 7; do nc -w 1 10.10.1.1 22 </dev/null >/dev/null 2>&1; done; true' | Out-Null; Start-Sleep 4
$e = NewEv $n0 | ? { $_.event -eq 'touch' -and $_.src -eq '10.10.1.17' }; $q = InQ
"INFO T5 touches=$(@($e).Count) tiers=$((@($e) | % tier | Select -Unique) -join ',') sensor=$((@($e) | Select -First 1).decoy) quarantined=$q"
if((@($e) | ? { $_.decoy -like 'ids:2500003*' }) -and -not $q){ "GATE T5 ssh brute force alert-only: PASS" } else { "GATE T5: FAIL"; $bad++ }
M 'mirage release 10.10.1.17 >/dev/null' | Out-Null; Start-Sleep 6
$n0 = N0; P 'nc -w 2 10.10.2.104 22 </dev/null >/dev/null 2>&1; true' | Out-Null; Start-Sleep 4
$e = NewEv $n0 | ? { $_.event -eq 'touch' -and $_.src -eq '10.10.1.17' }; $q = InQ
"INFO T6 sensors=$((@($e) | % decoy | Select -Unique) -join ',') quarantined=$q"
if($q -and (@($e) | ? { $_.decoy -eq 'd2-104' })){ "GATE T6 gVisor decoy logs touch + quarantine: PASS" } else { "GATE T6: FAIL"; $bad++ }
$n0 = N0; M 'mirage ttl 15 >/dev/null' | Out-Null; Start-Sleep 22
$ar = NewEv $n0 | ? { $_.event -eq 'auto_release' -and $_.src -eq '10.10.1.17' }; $q = InQ
"INFO T7 auto_release=$([bool]$ar) still_quarantined=$q"
if($ar -and -not $q){ "GATE T7 auto-release: PASS" } else { "GATE T7: FAIL"; $bad++ }
M 'mirage ttl 600 >/dev/null; mirage release 10.10.1.17 >/dev/null' | Out-Null
if($bad -eq 0){ "BLOCK RESULT: PASS" } else { "BLOCK RESULT: FAIL" }
