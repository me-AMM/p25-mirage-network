# TARGET: local
# V7 FINAL: after the freeze (B58, NAT cards disconnected), same matrix (5-NIC IDS, gVisor decoys, tiers, dedupe, dashboard): same matrix, results in evidence\results-v7.csv. O1: setup A, quiet, 3 repeats.  O4: the 6 measured runs (A/B/C x loud/quiet).  About 20 minutes.  Results: evidence\results-v7.csv
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$ex = Join-Path $root 'interactive\run-experiment.ps1'
1..3 | ForEach-Object { & $ex -Setup A -Style quiet -Id "V7-O1-A-quiet-$_" -Results 'results-v7.csv' }
foreach($s in 'A','B','C'){ foreach($st in 'loud','quiet'){ & $ex -Setup $s -Style $st -Id "V7-M-$s-$st" -Results 'results-v7.csv' } }
function Get-Run($id){ $dd = Get-ChildItem (Join-Path $root 'evidence\runs') -Directory | Where-Object { $_.Name -eq $id -or $_.Name -like "$id-??????" } | Sort-Object LastWriteTime -Descending | Select-Object -First 1; if($dd){ $f = Join-Path $dd.FullName 'summary.json'; if(Test-Path $f){ Get-Content $f -Raw | ConvertFrom-Json } } }
$o1 = @(1..3 | ForEach-Object { Get-Run "V7-O1-A-quiet-$_" } | Where-Object { $_ -and $_.real_file_access }).Count
"O1 real route worked with no decoys: $o1 / 3"
if($o1 -eq 3){ "GATE O1 (3 of 3): PASS" } else { "GATE O1: FAIL ($o1/3)" }
$c = Get-Run 'V7-M-C-loud'
if($c -and $c.quarantined -and ([double]$c.touch_to_quarantine_s -le 5)){ "GATE O2 (quarantine <= 5 s, $($c.touch_to_quarantine_s) s): PASS" } else { "GATE O2: FAIL" }
if($c -and $c.twin_access -and (-not $c.real_file_access)){ "GATE O3 (redirected to twin, real file safe): PASS" } else { "GATE O3: FAIL" }
$n = @(Import-Csv (Join-Path $root 'evidence\results-v7.csv') | Where-Object { $_.run -like 'V7-M-*' } | ForEach-Object { $_.run -replace '^(V7-M-[ABC]-(loud|quiet)).*$','$1' } | Select-Object -Unique).Count
if($n -ge 6){ "GATE O4 (6 measured runs recorded): PASS"; "BLOCK RESULT: PASS" } else { "GATE O4: FAIL ($n/6)"; "BLOCK RESULT: FAIL" }
Import-Csv (Join-Path $root 'evidence\results-v7.csv') | Format-Table -AutoSize | Out-String -Width 200
