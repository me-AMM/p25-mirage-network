# TARGET: local
# One trial run (setup C, loud intruder) to prove the whole pipeline before the full matrix. Takes ~2 minutes.
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
& (Join-Path $root 'interactive\run-experiment.ps1') -Setup C -Style loud -Id trial-C-loud
$dd = Get-ChildItem (Join-Path $root 'evidence\runs') -Directory | Where-Object { $_.Name -like 'trial-C-loud*' } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
$f = if($dd){ Join-Path $dd.FullName 'summary.json' } else { 'missing' }
if(-not (Test-Path $f)){ "GATE trial: FAIL (no summary)"; "BLOCK RESULT: FAIL"; exit 1 }
$s = Get-Content $f -Raw | ConvertFrom-Json
$ok = ($s.quarantined -and (-not $s.real_file_access) -and $s.twin_access -and ([double]$s.touch_to_quarantine_s -le 5))
"quarantined=$($s.quarantined) real_file_access=$($s.real_file_access) twin_access=$($s.twin_access) touch_to_quarantine_s=$($s.touch_to_quarantine_s)"
if($ok){ "GATE trial C-loud (O2 and O3): PASS"; "BLOCK RESULT: PASS" } else { "GATE trial C-loud: FAIL"; "BLOCK RESULT: FAIL" }
