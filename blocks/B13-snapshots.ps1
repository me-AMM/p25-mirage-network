# TARGET: local
# OPTIONAL undo point: VMware snapshot of the 3 running VMs (includes memory: ~6 GB disk, a few minutes). Deletes nothing.
# Undo/cleanup later: vmrun -T ws deleteSnapshot <vmx> p25-before-policy
$vmrun = 'C:\Program Files\VMware\VMware Workstation\vmrun.exe'
$b = 'C:\Users\xahme\Desktop\Backup\Documents\Virtual Machines'
$vm = [ordered]@{ pfsense = "$b\FreeBSD version 10 and earlier 64-bit\FreeBSD version 10 and earlier 64-bit.vmx"; mirage = "$b\mirage\mirage.vmx"; pc17 = "$b\pc17\pc17.vmx" }
$free = [int]((Get-PSDrive C).Free/1GB); "C: free GB: $free"
if($free -lt 20){ "GATE disk: FAIL (<20 GB free)"; "BLOCK RESULT: FAIL"; exit 1 }
$bad = 0
foreach($k in $vm.Keys){
  "snapshotting $k ..."
  & $vmrun -T ws snapshot $vm[$k] 'p25-before-policy' 2>&1
  if($LASTEXITCODE -ne 0){ $bad++ ; "GATE snapshot ${k}: FAIL" } else { "GATE snapshot ${k}: PASS" }
}
if($bad -eq 0){ "BLOCK RESULT: PASS" } else { "BLOCK RESULT: FAIL" }
