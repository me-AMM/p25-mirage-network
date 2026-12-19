# TARGET: local
# CHANGE: installs the Week 14 live-test kit on mirage: src\livetest.py -> ~/p25/livetest/livetest.py, CLI /usr/local/bin/mirage-livetest
# (pcap replay through the same Suricata rules, nmap scan triage against the decoy list, log triage). PC side: interactive\livetest.ps1
# Gate: runs all three modes on existing V7 evidence. Undo: sudo rm /usr/local/bin/mirage-livetest ; rm -r ~/p25/livetest
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$ssh = Join-Path $env:USERPROFILE '.ssh'
$opt = @('-i',(Join-Path $ssh 'id_ed25519_mirage'),'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','ConnectTimeout=8','-o',('UserKnownHostsFile=' + (Join-Path $ssh 'known_hosts_p25')))
$mi = 'abot@10.99.0.10'
"EPOCH=$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())"
& ssh @opt $mi 'mkdir -p ~/p25/livetest' | Out-Null
& scp @opt (Join-Path $root 'src\livetest.py') "${mi}:p25/livetest/livetest.py" | Out-Null
$i = @(("sed -i 's/\r`$//' ~/p25/livetest/livetest.py; python3 -m py_compile ~/p25/livetest/livetest.py && echo COMPILED; printf '#!/bin/sh\nexec /usr/bin/python3 /home/abot/p25/livetest/livetest.py `"`$@`"\n' | sudo -n tee /usr/local/bin/mirage-livetest >/dev/null; sudo -n chmod 755 /usr/local/bin/mirage-livetest; echo INSTALLED") | & ssh @opt $mi "tr -d '\r' | bash" 2>&1 | % { "$_" })
if(($i -join ' ') -match 'COMPILED.*INSTALLED'){ "GATE livetest installed: PASS" } else { "GATE livetest install: FAIL ($i)"; "BLOCK RESULT: FAIL"; exit 1 }
$lt = Join-Path $root 'interactive\livetest.ps1'; $run = Join-Path $root 'evidence\runs\V7-M-C-loud'; $bad = 0
$a = & $lt -Kind pcap -File (Join-Path $run 'zone1.pcap'); if(($a -join ' ') -match 'alerts: [1-9]'){ "GATE pcap replay ($((($a | ? { $_ -match '^alerts:' }) -join ''))): PASS" } else { "GATE pcap replay: FAIL"; $bad++ }
$a = & $lt -Kind scan -File (Join-Path $run 'pc17-artifacts.txt'); if(($a -join ' ') -match 'DECOY'){ "GATE scan triage ($((($a | ? { $_ -match '^decoys in' }) -join '').Substring(0,40))): PASS" } else { "GATE scan triage: FAIL"; $bad++ }
$a = & $lt -Kind log -File (Join-Path $root 'evidence\runs\V7-M-A-quiet\hr-db.log'); if(($a -join ' ') -match 'distinct IPs: [1-9]'){ "GATE log triage: PASS" } else { "GATE log triage: FAIL"; $bad++ }
if($bad -eq 0){ "BLOCK RESULT: PASS" } else { "BLOCK RESULT: FAIL" }
