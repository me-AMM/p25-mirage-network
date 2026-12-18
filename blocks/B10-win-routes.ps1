# TARGET: local
# CHANGE (temporary): routes from this PC to the lab zones via pfSense Admin IP 10.99.0.1.
# Needs an ELEVATED PowerShell. Routes are NOT persistent (gone after reboot).
# Undo: route delete 10.10.0.0 ; route delete 10.66.0.0
$adm = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if(-not $adm){ "GATE elevated: FAIL - open PowerShell as Administrator and rerun"; "BLOCK RESULT: FAIL (not admin)"; exit 1 }
$have = (route print) -join "`n"
if($have -notmatch '10\.10\.0\.0\s+255\.255\.0\.0'){ route add 10.10.0.0 mask 255.255.0.0 10.99.0.1 }
if($have -notmatch '10\.66\.0\.0\s+255\.255\.255\.0'){ route add 10.66.0.0 mask 255.255.255.0 10.99.0.1 }
route print | Select-String '10\.10\.0\.0|10\.66\.0\.0' | ForEach-Object { $_.Line }
$ok = Test-Connection -Quiet -Count 2 10.10.1.1
if($ok){ "GATE ping 10.10.1.1 via route: PASS" } else { "GATE ping 10.10.1.1 via route: FAIL" }
if($ok){ "BLOCK RESULT: PASS" } else { "BLOCK RESULT: FAIL" }
