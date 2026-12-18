# One measured run. Usage: .\interactive\run-experiment.ps1 -Setup A|B|C -Style loud|quiet -Id <name>
# Setup A = no decoys, B = decoys alert only, C = full Mirage. The intruder acts from pc-17 (assumed breach).
# Evidence goes to evidence\runs\<Id>\ (pcaps, timeline, DB logs, scan output, SHA256SUMS) and one row to evidence\results.csv
param([Parameter(Mandatory=$true)][ValidateSet('A','B','C')][string]$Setup,
      [Parameter(Mandatory=$true)][ValidateSet('loud','quiet')][string]$Style,
      [Parameter(Mandatory=$true)][string]$Id, [string]$Results='results.csv')
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$ssh = Join-Path $env:USERPROFILE '.ssh'; $kh = Join-Path $ssh 'known_hosts_p25'
$opt = @('-i',(Join-Path $ssh 'id_ed25519_mirage'),'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','ConnectTimeout=8','-o',"UserKnownHostsFile=$kh",'-o','StrictHostKeyChecking=accept-new')
$pf = 'admin@10.99.0.1'; $mi = 'abot@10.99.0.10'; $pc = 'pc17@10.10.1.17'
$dir = Join-Path $root "evidence\runs\$Id"; if(Test-Path $dir){ $Id = "$Id-" + (Get-Date -Format HHmmss); $dir = Join-Path $root "evidence\runs\$Id" }; New-Item -ItemType Directory -Force -Path $dir | Out-Null
function SshOut($t,$cmd){ @(& ssh @opt $t $cmd 2>&1 | ForEach-Object { "$_" }) }
"RUN $Id  setup=$Setup  style=$Style"

# 1. set the setup on mirage, clean state
SshOut $mi "mirage profile $Setup; sleep 25; mirage reset" | Out-Null
# 2. attack scripts onto pc-17
$loud = @'
#!/bin/sh
echo "loud: sweep zones 2 and 3"
nmap -sT -Pn -n -T4 --max-retries 1 --host-timeout 10s -p 22,80,445,3389,5432 10.10.2.96-127 10.10.3.16-47 -oG /tmp/loud-scan.gnmap >/tmp/loud-scan.txt 2>&1
echo "loud: poke ssh servers"
for h in 10.10.2.101 10.10.2.102 10.10.2.103; do ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=3 admin@$h true 2>&1 | tail -1; done
echo "loud: go for the database"
sleep 2
PGCONNECT_TIMEOUT=10 psql -h 10.10.3.20 -U hrapp -d hr -w -tAc 'SELECT * FROM salaries' > /tmp/attack-dump.txt 2>/tmp/attack-err.txt
echo "dump_lines=$(wc -l < /tmp/attack-dump.txt)"
'@
$quiet = @'
#!/bin/sh
echo "quiet: use the stored credentials, touch nothing else"
PGCONNECT_TIMEOUT=10 psql -h 10.10.3.20 -U hrapp -d hr -w -tAc 'SELECT * FROM salaries' > /tmp/attack-dump.txt 2>/tmp/attack-err.txt
echo "dump_lines=$(wc -l < /tmp/attack-dump.txt)"
'@
($loud  -replace "`r","") | & ssh @opt $pc "tr -d '\r' > /tmp/p25_loud.sh"
($quiet -replace "`r","") | & ssh @opt $pc "tr -d '\r' > /tmp/p25_quiet.sh"
SshOut $pc "rm -f /tmp/loud-scan* /tmp/attack-*" | Out-Null
# 3. packet captures on pfSense: Zone1 (em2) and Twins (em5)
SshOut $pf "pkill tcpdump; rm -f /tmp/p25-z1.pcap /tmp/p25-tw.pcap; (timeout 420 tcpdump -i em2 -n -s 200 -w /tmp/p25-z1.pcap </dev/null >/dev/null 2>&1 &); (timeout 420 tcpdump -i em5 -n -s 200 -w /tmp/p25-tw.pcap </dev/null >/dev/null 2>&1 &); sleep 1; echo capture-started" | Out-Null
$t0 = ("" + (SshOut $mi 'date +%s' | Select-Object -Last 1)).Trim()
$e0 = [int](("" + (SshOut $mi 'sudo -n cat /home/abot/p25/logs/suricata/eve.json 2>/dev/null | wc -l' | Select-Object -Last 1)).Trim())
$sw = [Diagnostics.Stopwatch]::StartNew()
$att = SshOut $pc "sh /tmp/p25_$Style.sh"
$sw.Stop()
$att | Set-Content -Encoding ascii (Join-Path $dir 'attack-output.txt')
Start-Sleep -Seconds 3
# 5. collect evidence
SshOut $pf "pkill tcpdump; sleep 1; echo QUARANTINE table:; pfctl -t QUARANTINE -T show; echo; echo states from pc-17: `$(pfctl -ss | grep -c 10.10.1.17)" | Out-File -Encoding ascii (Join-Path $dir 'pfsense-state.txt')
foreach($p in @(@('p25-z1.pcap','zone1.pcap'),@('p25-tw.pcap','twins.pcap'))){
  $b64 = ("" + (& ssh @opt $pf "openssl base64 -A -in /tmp/$($p[0])")).Trim()
  if($b64.Length -gt 20){ [IO.File]::WriteAllBytes((Join-Path $dir $p[1]),[Convert]::FromBase64String($b64)) } else { "WARN no pcap $($p[1])" }
}
SshOut $mi 'sudo -n cat ~/p25/evidence/timeline.jsonl' | Set-Content -Encoding ascii (Join-Path $dir 'timeline.jsonl')
SshOut $mi "sudo -n docker logs --timestamps --since $t0 hr-db 2>&1" | Set-Content -Encoding ascii (Join-Path $dir 'hr-db.log')
SshOut $mi "sudo -n docker logs --timestamps --since $t0 twin-hr-db 2>&1" | Set-Content -Encoding ascii (Join-Path $dir 'twin-hr-db.log')
SshOut $mi "sudo -n tail -n +$($e0+1) /home/abot/p25/logs/suricata/eve.json | grep event_type.:.alert" | Set-Content -Encoding ascii (Join-Path $dir 'ids-alerts.jsonl')
SshOut $mi 'mirage status' | Set-Content -Encoding ascii (Join-Path $dir 'mirage-status.txt')
SshOut $pc 'cat /tmp/loud-scan.gnmap 2>/dev/null; echo ---; head -3 /tmp/attack-err.txt 2>/dev/null; wc -l /tmp/attack-dump.txt' | Set-Content -Encoding ascii (Join-Path $dir 'pc17-artifacts.txt')
foreach($f in 'hr-db.log','twin-hr-db.log'){ $p = Join-Path $dir $f; if(-not (Test-Path $p)){ '' | Set-Content -Encoding ascii $p } }
# 6. metrics
$tl = @(Get-Content (Join-Path $dir 'timeline.jsonl') | Where-Object { $_.Trim().StartsWith('{') } | ForEach-Object { $_ | ConvertFrom-Json })
$ft = $tl | Where-Object { $_.event -eq 'touch' -and $_.src -eq '10.10.1.17' } | Select-Object -First 1
$q  = $tl | Where-Object { $_.event -eq 'quarantine' -and $_.src -eq '10.10.1.17' -and $_.ok } | Select-Object -First 1
$real = @(Select-String -Path (Join-Path $dir 'hr-db.log') -Pattern '10\.10\.1\.17.*statement: .*salaries')
$twin = @(Select-String -Path (Join-Path $dir 'twin-hr-db.log') -Pattern '10\.10\.1\.17.*statement: .*salaries')
$row = [pscustomobject]@{ run=$Id; setup=$Setup; style=$Style; decoy_touched=[bool]$ft
  alarm_delay_s=$(if($ft){$ft.alarm_delay_s}else{''}); quarantined=[bool]$q
  touch_to_quarantine_s=$(if($q){$q.touch_to_quarantine_s}else{''}); real_file_access=($real.Count -gt 0)
  twin_access=($twin.Count -gt 0); attack_seconds=[math]::Round($sw.Elapsed.TotalSeconds,1); first_sensor=$(if($ft){$ft.decoy}else{''}); ids_alerts=@(Get-Content (Join-Path $dir 'ids-alerts.jsonl') | Where-Object { $_ -match 'alert' }).Count }
$row | Export-Csv -Append -NoTypeInformation -Encoding ascii (Join-Path $root "evidence\$Results")
$row | ConvertTo-Json | Set-Content -Encoding ascii (Join-Path $dir 'summary.json')
Get-ChildItem $dir -File | Where-Object { $_.Name -ne 'SHA256SUMS.txt' } | Get-FileHash -Algorithm SHA256 |
  ForEach-Object { "{0}  {1}" -f $_.Hash.ToLower(),(Split-Path $_.Path -Leaf) } | Set-Content -Encoding ascii (Join-Path $dir 'SHA256SUMS.txt')
$row | Format-List | Out-String
