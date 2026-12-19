# Week 14 live test: analyse the instructor's fresh input on mirage.
# Usage: .\interactive\livetest.ps1 -Kind pcap|scan|log -File <path on this PC>
# Copies the file to mirage, runs mirage-livetest, prints the summary, and copies the evidence folder back to evidence\livetest\
param([Parameter(Mandatory=$true)][ValidateSet('pcap','scan','log')][string]$Kind, [Parameter(Mandatory=$true)][string]$File)
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$ssh = Join-Path $env:USERPROFILE '.ssh'
$opt = @('-i',(Join-Path $ssh 'id_ed25519_mirage'),'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','ConnectTimeout=8','-o',('UserKnownHostsFile=' + (Join-Path $ssh 'known_hosts_p25')))
$mi = 'abot@10.99.0.10'
if(-not (Test-Path $File)){ "file not found: $File"; exit 1 }
$name = [IO.Path]::GetFileName($File) -replace '[^A-Za-z0-9._-]','_'
& ssh @opt $mi 'mkdir -p /tmp/p25_live && rm -f /tmp/p25_live/*' | Out-Null
& scp @opt $File "${mi}:/tmp/p25_live/$name" | Out-Null
$out = @(& ssh @opt $mi "sudo -n /usr/local/bin/mirage-livetest $Kind /tmp/p25_live/$name" 2>&1 | % { "$_" })
$out
$ev = ($out | ? { $_ -like 'evidence: *' } | Select -Last 1) -replace '^evidence: ',''
if($ev){ $dst = Join-Path $root 'evidence\livetest'; New-Item -ItemType Directory -Force $dst | Out-Null
  & ssh @opt $mi "sudo -n chown -R abot $ev" | Out-Null
  & scp @opt -r "${mi}:$ev" $dst | Out-Null; "copied to $dst\$(Split-Path $ev -Leaf)" }
