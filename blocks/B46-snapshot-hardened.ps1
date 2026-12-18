# TARGET: local
# Undo point after B39-B45 (Outside NIC, 5-NIC IDS, gVisor decoys, tiers) passed B33/B45: VMware snapshot 'p25-hardened' of mirage and pfSense (with memory). Deletes nothing.
# Undo/cleanup later: vmrun -T ws deleteSnapshot <vmx> p25-hardened
$vmrun = 'C:\Program Files\VMware\VMware Workstation\vmrun.exe'
$b = 'C:\Users\xahme\Desktop\Backup\Documents\Virtual Machines'
$vm = [ordered]@{ pfsense = "$b\FreeBSD version 10 and earlier 64-bit\FreeBSD version 10 and earlier 64-bit.vmx"; mirage = "$b\mirage\mirage.vmx" }
$free = [int]((Get-PSDrive C).Free/1GB); "INFO C: free GB: $free"
if($free -lt 12){ "GATE disk: FAIL (<12 GB free)"; "BLOCK RESULT: FAIL"; exit 1 }
$bad = 0
foreach($k in $vm.Keys){
  & $vmrun -T ws snapshot $vm[$k] 'p25-hardened' 2>&1
  if($LASTEXITCODE -ne 0){ $bad++ ; "GATE snapshot ${k}: FAIL" } else { "GATE snapshot ${k}: PASS" }
}
if($bad -eq 0){ "BLOCK RESULT: PASS" } else { "BLOCK RESULT: FAIL" }
