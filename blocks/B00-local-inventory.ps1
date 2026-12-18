# TARGET: local
# READ-ONLY. Inventory of this PC and the 4 VM .vmx network settings. Changes nothing.
$ErrorActionPreference = 'Continue'
$vmrun = 'C:\Program Files\VMware\VMware Workstation\vmrun.exe'
"EPOCH=$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())"
"--- host time / elevation"
Get-Date -Format o
$adm = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
"powershell elevated: $adm"
$os = Get-CimInstance Win32_OperatingSystem
"RAM free/total MB: {0}/{1}" -f [int]($os.FreePhysicalMemory/1024),[int]($os.TotalVisibleMemorySize/1024)
Get-PSDrive C | ForEach-Object { "C: free GB: {0}" -f [int]($_.Free/1GB) }
"--- running VMs"
& $vmrun -T ws list
$vmx = [ordered]@{
  pfsense = 'C:\Users\xahme\Desktop\Backup\Documents\Virtual Machines\FreeBSD version 10 and earlier 64-bit\FreeBSD version 10 and earlier 64-bit.vmx'
  mirage  = 'C:\Users\xahme\Desktop\Backup\Documents\Virtual Machines\mirage\mirage.vmx'
  pc17    = 'C:\Users\xahme\Desktop\Backup\Documents\Virtual Machines\pc17\pc17.vmx'
  kali    = 'C:\Users\xahme\Documents\Virtual Machines\kali\kali.vmx'
}
foreach($k in $vmx.Keys){
  "--- vmx $k"
  if(Test-Path -LiteralPath $vmx[$k]){
    Select-String -LiteralPath $vmx[$k] -Pattern '^(displayName|memsize|numvcpus|ethernet\d+\.(present|connectionType|vnet|pvnID|networkName|address|addressType|generatedAddress|virtualDev|startConnected))\s*=' | ForEach-Object { $_.Line }
    "snapshots:"; & $vmrun -T ws listSnapshots $vmx[$k] 2>&1
  } else { "WARN vmx not found: $($vmx[$k])" }
}
"--- host VMware adapters"
Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -like 'VMware*' } | ForEach-Object { "{0}  {1}/{2}" -f $_.InterfaceAlias,$_.IPAddress,$_.PrefixLength }
"--- routes to lab nets"
route print | Select-String '10\.10\.|10\.66\.|10\.99\.' | ForEach-Object { $_.Line }
"--- tcp/22 from this PC"
foreach($ip in '10.99.0.1','10.99.0.10','192.168.96.134','10.10.1.17'){
  $c = New-Object Net.Sockets.TcpClient; $a = $c.BeginConnect($ip,22,$null,$null)
  $ok = $a.AsyncWaitHandle.WaitOne(1500) -and $c.Connected; $c.Close()
  "{0,-16} {1}" -f $ip,$(if($ok){'open'}else{'no'})
}
"--- ssh client / keys"
ssh -V 2>&1
Test-Path "$env:USERPROFILE\.ssh\id_ed25519_mirage"
"BLOCK RESULT: DONE"
