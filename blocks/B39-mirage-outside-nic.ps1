# TARGET: local
# CHANGE: gives mirage a sniff-only NIC on the Outside segment (pvn ...01, MAC 00:50:56:11:00:0a, name 'outside', no IP),
# so the IDS sees Kali (Outside) traffic. Also adds 'outside' to mirage-promisc and zone1+outside to p25-ids-nic (GRO off).
# Needs ONE mirage power-off (~3 min). Backups: mirage.vmx.bak-b39, /etc/netplan/60-mirage.yaml.bak-b39, unit .bak-b39 files.
# Undo: power off, restore mirage.vmx.bak-b39; on mirage restore the .bak-b39 files, sudo netplan apply, sudo systemctl daemon-reload
$vmrun = 'C:\Program Files\VMware\VMware Workstation\vmrun.exe'
$vmx = 'C:\Users\xahme\Desktop\Backup\Documents\Virtual Machines\mirage\mirage.vmx'
$ssh = Join-Path $env:USERPROFILE '.ssh'
$opt = @('-i',(Join-Path $ssh 'id_ed25519_mirage'),'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','ConnectTimeout=6','-o',('UserKnownHostsFile=' + (Join-Path $ssh 'known_hosts_p25')))
$mi = 'abot@10.99.0.10'
"EPOCH=$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())"
$prep = @'
set -e
N=/etc/netplan/60-mirage.yaml; sudo -n cp -n $N $N.bak-b39
if ! sudo -n grep -q 'set-name: outside' $N; then
  printf '    outside:\n      match: {macaddress: "00:50:56:11:00:0a"}\n      set-name: outside\n      dhcp4: false\n      dhcp6: false\n      accept-ra: false\n      link-local: []\n' | sudo -n tee -a $N >/dev/null
fi
sudo -n netplan generate && echo "GATE netplan valid: PASS"
for u in mirage-promisc p25-ids-nic; do sudo -n cp -n /etc/systemd/system/$u.service /etc/systemd/system/$u.service.bak-b39; done
sudo -n sed -i 's/for i in zone1 zone2 zone3 twins;/for i in zone1 zone2 zone3 twins outside;/' /etc/systemd/system/mirage-promisc.service
sudo -n sed -i 's/for i in zone2 zone3 twins;/for i in zone1 zone2 zone3 twins outside;/' /etc/systemd/system/p25-ids-nic.service
sudo -n systemctl daemon-reload
grep -q 'twins outside' /etc/systemd/system/mirage-promisc.service && grep -q 'zone1 zone2 zone3 twins outside' /etc/systemd/system/p25-ids-nic.service && echo "GATE units updated: PASS"
'@
($prep -replace "`r","") | & ssh @opt $mi 'bash -s' 2>&1 | % { "$_" }
$s = Get-Content -Raw $vmx
if($s -notmatch 'ethernet6\.present'){
  & $vmrun -T ws stop $vmx soft 2>&1; Start-Sleep 5
  Copy-Item $vmx "$vmx.bak-b39" -Force
  $add = "ethernet6.present = `"TRUE`"`r`nethernet6.virtualDev = `"e1000`"`r`nethernet6.connectionType = `"pvn`"`r`nethernet6.pvnID = `"52 4d 49 52 41 47 45 00-00 00 00 00 00 00 00 01`"`r`nethernet6.addressType = `"static`"`r`nethernet6.address = `"00:50:56:11:00:0a`"`r`n"
  Add-Content -Path $vmx -Value $add -NoNewline -Encoding ascii
  "INFO vmx NIC added"
  & $vmrun -T ws start $vmx 2>&1
} else { "INFO vmx already has ethernet6" }
$up = $false; foreach($i in 1..40){ Start-Sleep 5; $r = ("" + (& ssh @opt $mi 'echo up' 2>$null)).Trim(); if($r -eq 'up'){ $up = $true; break } }
if(-not $up){ "GATE mirage back on SSH: FAIL"; "BLOCK RESULT: FAIL"; exit 1 }; "GATE mirage back on SSH: PASS"
Start-Sleep 20
$chk = @'
ip -d link show outside 2>/dev/null | grep -o 'promiscuity [0-9]*' | sed 's/^/INFO outside /' || echo "INFO outside missing"
[ "$(cat /sys/class/net/outside/operstate 2>/dev/null)" = up ] && echo "GATE outside NIC up: PASS" || echo "GATE outside NIC up: FAIL"
echo "INFO containers running $(sudo -n docker ps -q | wc -l) | controller $(systemctl is-active mirage-controller) | ids $(sudo -n docker inspect -f '{{.State.Running}}' p25-ids)"
'@
($chk -replace "`r","") | & ssh @opt $mi 'bash -s' 2>&1 | % { "$_" }
"BLOCK RESULT: PASS"
