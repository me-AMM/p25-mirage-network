# TARGET: local
# CHANGE: creates a NEW ssh key on mirage for the controller (~/p25/secrets/ctl_ed25519) and authorizes its public half
# for user admin on pfSense, restricted to source 10.99.0.10 (from="..."). Backs up pfSense config.xml first.
# Undo (also part of final cleanup): pfSense GUI > System > User Manager > admin > remove the "mirage-ctl" key line.
$ssh = Join-Path $env:USERPROFILE '.ssh'
$opt = @('-i',(Join-Path $ssh 'id_ed25519_mirage'),'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','ConnectTimeout=8','-o',('UserKnownHostsFile=' + (Join-Path $ssh 'known_hosts_p25')),'-o','StrictHostKeyChecking=accept-new')
$pf = 'admin@10.99.0.1'; $mi = 'abot@10.99.0.10'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
"EPOCH=$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())"
$bk = Join-Path $root ('backups\pfsense-B30-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.xml')
& ssh @opt $pf 'cat /cf/conf/config.xml' | Set-Content -Encoding utf8 -LiteralPath $bk
if((Get-Item -LiteralPath $bk).Length -lt 1000){ "GATE config.xml backup: FAIL"; "BLOCK RESULT: FAIL"; exit 1 }
"config.xml backup: $bk"
& ssh @opt $mi "mkdir -p ~/p25/secrets; [ -f ~/p25/secrets/ctl_ed25519 ] || ssh-keygen -q -t ed25519 -N '' -f ~/p25/secrets/ctl_ed25519 -C mirage-ctl; chmod 600 ~/p25/secrets/ctl_ed25519"
$pub = ("" + (& ssh @opt $mi 'cat ~/p25/secrets/ctl_ed25519.pub')).Trim()
if($pub -notmatch '^ssh-ed25519 '){ "GATE controller key: FAIL"; "BLOCK RESULT: FAIL"; exit 1 }
('from="10.99.0.10" ' + $pub) | & ssh @opt $pf "tr -d '\r' > /tmp/p25_ctl.pub"
$php = @'
<?php
require_once("config.inc"); require_once("functions.inc");
global $config;
if (!function_exists('parse_config') && getenv('P25_PC')) { require_once(getenv('P25_PC')); }
if (function_exists('parse_config')) { $config = parse_config(true); }
$key = trim(file_get_contents('/tmp/p25_ctl.pub')); $done = 0;
foreach ($config['system']['user'] as $i => $u) {
  if ($u['name'] === 'admin') {
    $cur = base64_decode(isset($u['authorizedkeys']) ? $u['authorizedkeys'] : '');
    if (strpos($cur, 'mirage-ctl') === false) { $config['system']['user'][$i]['authorizedkeys'] = base64_encode(rtrim($cur) . "\n" . $key . "\n"); $done = 1; }
    else { $done = 2; }
  }
}
if ($done == 1) { write_config('P25: mirage controller ssh key'); }
echo "KEY_STATE=$done\n";
'@
($php -replace "`r","") | & ssh @opt $pf "tr -d '\r' > /tmp/p25_key.php"
& ssh @opt $pf "PC=`$(grep -rl 'function parse_config' /etc/inc | head -1); P25_PC=`$PC php -q /tmp/p25_key.php; grep -q mirage-ctl /root/.ssh/authorized_keys || cat /tmp/p25_ctl.pub >> /root/.ssh/authorized_keys; grep -c mirage-ctl /root/.ssh/authorized_keys"
$n = ("" + (& ssh @opt $pf "grep -c mirage-ctl /root/.ssh/authorized_keys")).Trim()
if($n -eq '1'){ "GATE controller key authorized on pfSense: PASS"; "BLOCK RESULT: PASS" } else { "GATE controller key authorized: FAIL ($n)"; "BLOCK RESULT: FAIL" }
