# TARGET: pfsense
# CHANGE: (1) TC-01: every P25 pass rule now logs (allowed traffic appears in the firewall log).
# (2) Outside (Kali) rules, in order: block+log QUARANTINE (a quarantined attacker is cut off), pass+log Outside -> DECOYS
#     (Kali can reach the decoys for Nmap/Hydra/web scans; real servers stay unreachable), pass+log Outside -> pc-17:22 (foothold).
# The runner saved config.xml to backups\ first. Undo: restore that xml (Diagnostics > Backup & Restore) or re-run B14.
echo "EPOCH=$(date +%s)"
cat > /tmp/p25_pf56.php <<'EOF'
<?php
require_once("config.inc"); require_once("functions.inc"); require_once("filter.inc"); require_once("shaper.inc");
global $config;
if (!function_exists('parse_config') && getenv('P25_PC')) { require_once(getenv('P25_PC')); }
if (function_exists('parse_config')) { $config = parse_config(true); }
if (!isset($config['system'])) { echo "NO_CONFIG_LOADED\n"; exit(1); }
$keep = array(); $t = time(); $n = 0;
foreach ($config['filter']['rule'] as $r) {
  $p25 = isset($r['descr']) && strpos($r['descr'], 'P25 ') === 0;
  if ($p25 && $r['interface'] === 'opt5') { continue; }
  if ($p25) { $r['log'] = ''; }
  $keep[] = $r;
}
function mk($type, $src, $dst, $proto, $port, $descr) {
  global $t, $n; $n++;
  $r = array('type' => $type, 'interface' => 'opt5', 'ipprotocol' => 'inet', 'tracker' => (string)($t + $n), 'log' => '',
    'descr' => 'P25 ' . $descr, 'source' => $src, 'destination' => $dst);
  if ($type === 'pass') { $r['statetype'] = 'keep state'; }
  if ($proto) { $r['protocol'] = $proto; }
  if ($port) { $r['destination']['port'] = $port; }
  return $r;
}
$keep[] = mk('block', array('address' => 'QUARANTINE'), array('any' => ''), '', '', 'quarantined attacker on Outside blocked');
$keep[] = mk('pass', array('network' => 'opt5'), array('address' => 'DECOYS'), '', '', 'attacker to decoys');
$keep[] = mk('pass', array('network' => 'opt5'), array('address' => '10.10.1.17'), 'tcp', '22', 'attacker foothold to pc-17');
$config['filter']['rule'] = $keep;
write_config('P25: log P25 pass rules, Outside rules (quarantine block, decoys, pc-17)');
filter_configure();
echo "PHP_OK\n";
EOF
PC=$(grep -rl 'function parse_config' /etc/inc /usr/local/pfSense/include 2>/dev/null | head -1)
P25_PC="$PC" php -q /tmp/p25_pf56.php 2>&1 | tail -2
sleep 4
l=$(pfctl -sr 2>/dev/null | grep 'P25 ' | grep -c ' log ')
o=$(pfctl -sr 2>/dev/null | grep 'on em6' | grep -c 'P25 ')
q=$(pfctl -sr 2>/dev/null | grep 'on em6' | grep 'QUARANTINE' | grep -c '^block')
echo "INFO p25 rules logging=$l  em6 p25 rules=$o  em6 quarantine block=$q"
pfctl -sr 2>/dev/null | grep 'on em6' | grep 'P25' | cut -c1-120 | sed 's/^/INFO /'
rm -f /tmp/p25_pf56.php
[ "$l" -ge 7 ] && [ "$o" = 3 ] && [ "$q" = 1 ] && echo "BLOCK RESULT: PASS" || echo "BLOCK RESULT: FAIL"
