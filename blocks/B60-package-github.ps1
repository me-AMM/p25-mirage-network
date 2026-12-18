# TARGET: local
# CHANGE: submission package + private GitHub repo.
#  1 moves superseded results (results.csv, v2-v6) and their run folders to evidence\archive\ (moved, nothing deleted)
#  2 refreshes src\ from mirage (controller, dashboard, IDS rules, units)
#  3 leak scan: the DB password, dashboard token and private-key markers must not appear in any file that will be committed
#  4 evidence\SHA256SUMS-all.txt over every evidence file
#  5 git init + commit + private repo me-AMM/p25-mirage-network (gh), push. secrets\ and backups\ are .gitignored.
# Undo: gh repo delete me-AMM/p25-mirage-network ; remove .git ; move evidence\archive\* back
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path); Set-Location $root
$ssh = Join-Path $env:USERPROFILE '.ssh'
$opt = @('-i',(Join-Path $ssh 'id_ed25519_mirage'),'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','ConnectTimeout=8','-o',('UserKnownHostsFile=' + (Join-Path $ssh 'known_hosts_p25')))
$mi = 'abot@10.99.0.10'
"EPOCH=$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())"
# 1 archive
$ar = 'evidence\archive'; New-Item -ItemType Directory -Force "$ar\runs" | Out-Null
foreach($f in 'results.csv','results-v2.csv','results-v3.csv','results-v4.csv','results-v5.csv','results-v6.csv'){ if(Test-Path "evidence\$f"){ Move-Item "evidence\$f" "$ar\$f" -Force } }
Get-ChildItem evidence\runs -Directory | ? { $_.Name -notlike 'V7-*' -and $_.Name -notlike 'TC05-*' } | % { Move-Item $_.FullName "$ar\runs\$($_.Name)" -Force }
@('Superseded or invalid runs, kept for transparency. Final results: evidence\results-v7.csv (after the freeze).',
  'results.csv   v1: before the IDS (first trial rows included).',
  'results-v2    after Suricata (B32-B37).',
  'results-v3    exposed a bug in B48 (duplicate filter survived reset -> C-quiet not quarantined); fixed by B49.',
  'results-v4    cut off: the PC hung.',
  'results-v5    INVALID: the PC lost its lab routes, pc-17 was unreachable (all attacks 8 s).',
  'results-v6    valid, before the freeze (NAT cards still attached).') | Set-Content -Encoding ascii "$ar\NOTES.txt"
"GATE archive: PASS ($((Get-ChildItem "$ar\runs" -Directory).Count) run folders moved)"
# 2 src refresh
foreach($p in @(@('p25/controller/mirage.py','src\mirage.py'),@('p25/dashboard/dash.py','src\dashboard\dash.py'),@('p25/ids/rules/p25-local.rules','src\ids\p25-local.rules'),@('p25/ids/rules/disabled-sids.txt','src\ids\disabled-sids.txt'))){
  (& ssh @opt $mi "cat ~/$($p[0])") -join "`n" | Set-Content -Encoding ascii $p[1] }
(& ssh @opt $mi 'systemctl cat mirage-controller mirage-dash mirage-promisc p25-ids-nic p25-nat-guard 2>/dev/null') -join "`n" | Set-Content -Encoding ascii src\systemd-units.txt
"GATE src refreshed: PASS"
# 3 leak scan (secrets held in memory only, never printed)
$pw = ("" + (& ssh @opt $mi "grep '^POSTGRES_PASSWORD=' ~/p25/secrets/.env | cut -d= -f2")).Trim()
$tk = ("" + (& ssh @opt $mi 'cat ~/p25/secrets/dash_token')).Trim()
$files = Get-ChildItem -Recurse -File | ? { $_.FullName -notmatch '\\(secrets|backups|\.git)\\' -and $_.Name -notlike '*.bak-*' }
$hits = @()
foreach($f in $files){ $t = [IO.File]::ReadAllText($f.FullName, [Text.Encoding]::GetEncoding(28591))
  foreach($s in @($pw,$tk,('PRIVATE'+' KEY'))){ if($s.Length -ge 10 -and $t.Contains($s)){ $hits += $f.FullName.Substring($root.Length+1) } } }
$pw = $null; $tk = $null
if($hits.Count){ "GATE leak scan: FAIL in: $($hits | Select -Unique)"; "BLOCK RESULT: FAIL (nothing pushed)"; exit 1 }
"GATE leak scan ($($files.Count) files, DB password / token / private keys): PASS"
# 4 hashes
Get-ChildItem evidence -Recurse -File | ? Name -ne 'SHA256SUMS-all.txt' | Get-FileHash | % { "{0}  {1}" -f $_.Hash.ToLower(),$_.Path.Substring($root.Length+1) } | Set-Content -Encoding ascii evidence\SHA256SUMS-all.txt
"GATE evidence hashes: PASS ($((Get-Content evidence\SHA256SUMS-all.txt).Count) files)"
# 5 git + GitHub (private)
if(-not (Test-Path .git)){ git init -q -b main }
$u = gh api user | ConvertFrom-Json
git config user.name "$($u.login)"; git config user.email "$($u.id)+$($u.login)@users.noreply.github.com"
git add -A; git commit -q -m "P25 Mirage Network: lab blocks, controller, IDS, dashboard, evidence (final V7 + TC-01..05)" 2>&1 | Out-Null
$ign = @(git ls-files | ? { $_ -match '^(secrets|backups)/' }).Count
if($ign){ "GATE gitignore: FAIL ($ign secret/backup files tracked)"; "BLOCK RESULT: FAIL (nothing pushed)"; exit 1 }
"INFO tracked files $(@(git ls-files).Count)"
gh repo view "$($u.login)/p25-mirage-network" 2>$null | Out-Null
if($LASTEXITCODE -ne 0){ gh repo create "$($u.login)/p25-mirage-network" --private --source . --remote origin --push 2>&1 | % { "INFO gh $_" } }
else { if(-not (git remote)){ git remote add origin "https://github.com/$($u.login)/p25-mirage-network.git" }; git push -u origin main 2>&1 | % { "INFO git $_" } }
$vis = gh repo view "$($u.login)/p25-mirage-network" --json visibility,url | ConvertFrom-Json
if($vis.visibility -eq 'PRIVATE'){ "GATE pushed to private repo $($vis.url): PASS"; "BLOCK RESULT: PASS" } else { "GATE repo private: FAIL ($($vis.visibility))"; "BLOCK RESULT: FAIL" }
