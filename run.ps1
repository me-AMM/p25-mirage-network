# P25 block runner.   .\run.ps1 B01   = one block      .\run.ps1 B0   = every block starting with B0, in order
# Blocks live in .\blocks. First line "# TARGET: pfsense|mirage|pc17|local" picks where it runs.
# Blocks print GATE / WARN / BLOCK RESULT lines. A FAIL stops a multi-block run (B0* keeps going).
# Rule enforced here: pfSense config.xml is saved to .\backups before EVERY pfSense block.
param([Parameter(Mandatory=$true)][string]$Block,[switch]$KeepGoing)
$ErrorActionPreference = 'Continue'
if($Block -like 'B0*'){ $KeepGoing = $true }
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$ssh  = Join-Path $env:USERPROFILE '.ssh'
$opt  = @('-i',(Join-Path $ssh 'id_ed25519_mirage'),'-o','IdentitiesOnly=yes','-o','BatchMode=yes',
          '-o','ConnectTimeout=8','-o',('UserKnownHostsFile=' + (Join-Path $ssh 'known_hosts_p25')),
          '-o','StrictHostKeyChecking=accept-new')
foreach($d in 'logs','backups','evidence'){ New-Item -ItemType Directory -Force -Path (Join-Path $root $d) | Out-Null }
$aiLog = Join-Path ([Environment]::GetFolderPath('Desktop')) 'AI context\logs\p25-runs.log'

function Test-Port([string]$ip,[int]$port=22,[int]$ms=1500){
  try{ $c = New-Object Net.Sockets.TcpClient; $a = $c.BeginConnect($ip,$port,$null,$null)
       $ok = $a.AsyncWaitHandle.WaitOne($ms) -and $c.Connected; $c.Close(); return $ok }catch{ return $false } }
function Get-Addr([string]$t){
  switch($t){
    'pfsense' { return 'admin@10.99.0.1' }
    'mirage'  { return 'abot@10.99.0.10' }
    'pc17'    { if(Test-Port '10.10.1.17'){ return 'pc17@10.10.1.17' } else { return 'pc17@192.168.96.134' } }
    default   { return $null }
  } }

$files = Get-ChildItem (Join-Path $root 'blocks') -File | Where-Object { $_.Name -like "$Block*" } | Sort-Object Name
if(-not $files){ Write-Host "No block matches '$Block'" -ForegroundColor Red; exit 2 }
$ts  = Get-Date -Format 'yyyyMMdd-HHmmss'
$all = Join-Path $root "logs\$Block-$ts.txt"
$failed = $false
foreach($f in $files){
  $txt = Get-Content -Raw -LiteralPath $f.FullName
  $tgt = 'local'; if($txt -match '(?m)^#\s*TARGET:\s*(\w+)'){ $tgt = $Matches[1] }
  Write-Host ("=== {0}  [{1}] ===" -f $f.Name,$tgt) -ForegroundColor Cyan
  $out = @()
  if($tgt -eq 'local'){
    $out = & powershell -NoProfile -ExecutionPolicy Bypass -File $f.FullName 2>&1 | ForEach-Object { Write-Host $_; "$_" }
  } else {
    $addr = Get-Addr $tgt
    if(-not $addr){ Write-Host "unknown target $tgt" -ForegroundColor Red; $failed=$true; if($KeepGoing){continue}else{break} }
    if($tgt -eq 'pfsense'){
      $bk = Join-Path $root ("backups\pfsense-{0}-{1}.xml" -f $f.BaseName,$ts)
      & ssh @opt $addr 'cat /cf/conf/config.xml' | Set-Content -Encoding utf8 -LiteralPath $bk
      if(-not (Test-Path -LiteralPath $bk) -or (Get-Item -LiteralPath $bk).Length -lt 1000){
        Write-Host 'config.xml backup FAILED - block not run' -ForegroundColor Red; $failed=$true; if($KeepGoing){continue}else{break} }
      Write-Host ("config.xml backup: {0}  sha256 {1}" -f $bk,(Get-FileHash -LiteralPath $bk).Hash.Substring(0,16))
    }
    $remote = '/tmp/p25_' + $f.BaseName + '.sh'
    ($txt -replace "`r",'') | & ssh @opt $addr "tr -d '\r' > $remote"
    $shell = 'sh'; if($tgt -eq 'mirage'){ $shell = 'bash' }
    $out = & ssh @opt $addr "$shell $remote" 2>&1 | ForEach-Object { Write-Host $_; "$_" }
  }
  $out | Set-Content -Encoding utf8 -LiteralPath (Join-Path $root ("logs\{0}-{1}.log" -f $f.BaseName,$ts))
  "##### $($f.Name)" | Add-Content -Encoding utf8 -LiteralPath $all
  $out | Add-Content -Encoding utf8 -LiteralPath $all
  $e = $out | Select-String '^EPOCH=(\d+)' | Select-Object -First 1
  if($e){ $dl = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - [int64]$e.Matches[0].Groups[1].Value
          Write-Host "clock delta vs this PC: $dl s (includes ssh latency)" -ForegroundColor Yellow }
  $res  = $out | Select-String '^BLOCK RESULT:' | Select-Object -Last 1
  $line = 'BLOCK RESULT: FAIL (no result line - ssh or script error)'; if($res){ $line = $res.Line }
  $col = 'Green'; if($line -match 'FAIL'){ $col = 'Red'; $failed = $true }
  Write-Host $line -ForegroundColor $col
  try{ New-Item -ItemType Directory -Force -Path (Split-Path $aiLog) | Out-Null
       Add-Content -LiteralPath $aiLog ("{0}  {1}  {2}  {3}" -f (Get-Date -Format s),$f.Name,$tgt,$line) }catch{}
  if($line -match 'FAIL' -and -not $KeepGoing){ Write-Host 'STOPPED at first failed gate.' -ForegroundColor Red; break }
}
if(Test-Path -LiteralPath $all){ Copy-Item -LiteralPath $all -Destination (Join-Path $root 'logs\LATEST.txt') -Force }
Write-Host "Full output: $all   (copy: logs\LATEST.txt)"
if($failed){ exit 1 }
