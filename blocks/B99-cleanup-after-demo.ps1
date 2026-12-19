# TARGET: local
# B99 CLEANUP - run ONLY after the Week 14 demo and viva. It removes every access path built for P25. Not reversible (except snapshots
# deleted last). Guard: refuses to run without -DemoIsDone. Keeps AMM's own key 'botlab' and the pre-existing /etc/sudoers.d/abot.
#  pfSense : stop the controller first; remove both P25 keys from user admin in config.xml + file, delete /tmp/p25_* and
#            authorized_keys.bak-p25, disable SSH (GUI/console stay). Rules/aliases stay (they ARE the lab config).
#  mirage  : stop+disable mirage-controller, mirage-dash, p25-ids (container); remove claude-p25 key line, 90-p25-temp sudoers,
#            controller key + known_hosts, dashboard token
#  pc-17   : remove authorized_keys (claude-p25), /etc/doas.d/90-p25-temp.conf, breadcrumbs (.pgpass etc.)
#  Kali    : remove the claude-p25 key line
#  PC      : routes 10.10.0.0/16 + 10.66.0.0/24, known_hosts_p25, id_ed25519_mirage(.pub), p25\secrets\, p25\backups\
# Snapshots (p25-before-policy, p25-before-ids, p25-ids-working, p25-hardened) are listed, not deleted: delete them in VMware yourself.
param([switch]$DemoIsDone)
if(-not $DemoIsDone){ "Refusing: run with -DemoIsDone only after the Week 14 demo and viva."; "BLOCK RESULT: FAIL (guard)"; exit 1 }
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$ssh = Join-Path $env:USERPROFILE '.ssh'; $key = Join-Path $ssh 'id_ed25519_mirage'
$opt = @('-i',$key,'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','ConnectTimeout=8','-o',('UserKnownHostsFile=' + (Join-Path $ssh 'known_hosts_p25')))
function X($h,$sh,$c){ @(($c -replace "`r","") | & ssh @opt $h "tr -d '\r' | $sh" 2>&1 | % { "$_" }) }
"--- mirage"; X 'abot@10.99.0.10' 'bash' @'
sudo -n systemctl disable --now mirage-dash mirage-controller 2>/dev/null; sudo -n docker rm -f p25-ids >/dev/null 2>&1
rm -f ~/p25/secrets/ctl_ed25519 ~/p25/secrets/ctl_ed25519.pub ~/p25/secrets/known_hosts_ctl ~/p25/secrets/dash_token
sudo -n rm -f /etc/sudoers.d/90-p25-temp
sed -i '/claude-p25$/d' ~/.ssh/authorized_keys; echo "mirage keys left: $(grep -c . ~/.ssh/authorized_keys) (botlab kept)"
'@
"--- pc-17"; X 'pc17@10.10.1.17' 'sh' @'
rm -f ~/.pgpass ~/it-notes.txt ~/.ash_history ~/.ssh/config /tmp/p25_*; doas rm -f /etc/doas.d/90-p25-temp.conf; sed -i '/claude-p25$/d' ~/.ssh/authorized_keys; echo "pc-17 cleaned"
'@
"--- Kali"; X 'kali@10.66.0.66' 'sh' "sed -i '/claude-p25`$/d' ~/.ssh/authorized_keys; echo kali cleaned"
"--- pfSense (last: removes this key)"; X 'admin@10.99.0.1' 'sh' @'
cat > /tmp/p25_c.php <<'EOF'
<?php
require_once("config.inc"); require_once("functions.inc"); require_once("auth.inc"); global $config;
if (!function_exists('parse_config') && getenv('P25_PC')) { require_once(getenv('P25_PC')); }
if (function_exists('parse_config')) { $config = parse_config(true); }
foreach ($config['system']['user'] as $i => $u) { if ($u['name'] === 'admin') {
  $k = array_filter(explode("\n", base64_decode($u['authorizedkeys'] ?? '')), function($l) { return trim($l) !== '' && strpos($l, 'claude-p25') === false && strpos($l, 'mirage-ctl') === false; });
  $config['system']['user'][$i]['authorizedkeys'] = base64_encode(implode("\n", $k) . (count($k) ? "\n" : ''));
  local_user_set($config['system']['user'][$i]); } }
unset($config['system']['ssh']['enable']);
write_config('P25 cleanup: remove P25 keys, disable SSH'); echo "PHP_OK\n";
EOF
PC=$(grep -rl 'function parse_config' /etc/inc /usr/local/pfSense/include 2>/dev/null | head -1)
rm -f /root/.ssh/authorized_keys.bak-p25 /tmp/p25_B* /tmp/p25_ctl.pub /tmp/p25_key.php /tmp/p25_pf*.php /tmp/p25-*.pcap
P25_PC="$PC" php -q /tmp/p25_c.php; rm -f /tmp/p25_c.php; (sleep 2; /etc/rc.d/sshd onestop >/dev/null 2>&1) &
'@
"--- PC"
route delete 10.10.0.0 2>&1 | Out-Null; route delete 10.66.0.0 2>&1 | Out-Null
Remove-Item -Force (Join-Path $ssh 'known_hosts_p25'), $key, "$key.pub" -EA SilentlyContinue
Remove-Item -Recurse -Force (Join-Path $root 'secrets'), (Join-Path $root 'backups') -EA SilentlyContinue
"Snapshots to delete yourself in VMware: p25-before-policy, p25-before-ids, p25-ids-working, p25-hardened"
"BLOCK RESULT: PASS (check each VM: ssh with the P25 key must now fail)"
