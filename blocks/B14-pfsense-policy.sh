# TARGET: pfsense
# CHANGE: aliases (REAL_SERVERS, DECOYS x15, QUARANTINE, TWIN_NET), pass rules on Zone1/Outside,
# NAT redirect QUARANTINE (flat table the controller fills) -> real server hr-db 10.10.3.20:5432 becomes twin 10.10.9.20. Everything is tagged "P25 ".
# The runner saved config.xml to backups\ first. Admin/LAN rules are untouched (SSH stays up).
# Undo: pfSense GUI > Diagnostics > Backup & Restore > restore the xml from backups\ (or rerun this block: it replaces its own items).
echo "EPOCH=$(date +%s)"
cat > /tmp/p25_pf.php <<'EOF'
<?php
require_once("config.inc"); require_once("functions.inc"); require_once("filter.inc"); require_once("shaper.inc");
global $config;
if (!function_exists('parse_config') && getenv('P25_PC')) { require_once(getenv('P25_PC')); }
if (function_exists('parse_config')) { $config = parse_config(true); }
if (!isset($config['system'])) { echo "NO_CONFIG_LOADED\n"; exit(1); }
$mine = array('REAL_SERVERS','DECOYS','QUARANTINE','MIRAGE_SRC','TWIN_NET');
foreach (array('aliases','filter','nat') as $k) { if (!is_array($config[$k])) { $config[$k] = array(); } }
if (!is_array($config['aliases']['alias'])) { $config['aliases']['alias'] = array(); }
if (!is_array($config['filter']['rule'])) { $config['filter']['rule'] = array(); }
if (!is_array($config['nat']['rule'])) { $config['nat']['rule'] = array(); }
$config['aliases']['alias'] = array_values(array_filter($config['aliases']['alias'], function($x) use ($mine) { return !in_array($x['name'], $mine); }));
$config['filter']['rule'] = array_values(array_filter($config['filter']['rule'], function($r) { return !(isset($r['descr']) && strpos($r['descr'], 'P25 ') === 0); }));
$config['nat']['rule'] = array_values(array_filter($config['nat']['rule'], function($r) { return !(isset($r['descr']) && strpos($r['descr'], 'P25 ') === 0); }));
$decoys = array();
for ($i = 101; $i <= 112; $i++) { $decoys[] = "10.10.2.$i"; }
for ($i = 31; $i <= 33; $i++) { $decoys[] = "10.10.3.$i"; }
function al($name, $type, $addrs, $descr) {
  global $config;
  $config['aliases']['alias'][] = array('name' => $name, 'type' => $type, 'address' => implode(' ', $addrs),
    'descr' => 'P25 ' . $descr, 'detail' => implode('||', array_fill(0, count($addrs), $descr)));
}
al('REAL_SERVERS', 'host', array('10.10.3.20'), 'real server hr-db');
al('DECOYS', 'host', $decoys, 'decoy');
al('QUARANTINE', 'host', array('192.0.2.254'), 'placeholder, controller adds sources');
// MIRAGE_SRC dropped: pfSense flattens nested aliases, so QUARANTINE entries added later never reached it
al('TWIN_NET', 'network', array('10.10.9.0/24'), 'twin network');
$t = time();
function fr($iface, $src, $dst, $proto, $port, $descr) {
  global $config, $t; static $n = 0; $n++;
  $r = array('type' => 'pass', 'interface' => $iface, 'ipprotocol' => 'inet', 'tracker' => (string)($t + $n),
    'statetype' => 'keep state', 'descr' => 'P25 ' . $descr, 'source' => $src, 'destination' => $dst);
  if ($proto) { $r['protocol'] = $proto; }
  if ($port) { $r['destination']['port'] = $port; }
  $config['filter']['rule'][] = $r;
}
fr('opt1', array('network' => 'opt1'), array('address' => '10.10.2.0/24'), '', '', 'office to servers zone');
fr('opt1', array('network' => 'opt1'), array('address' => 'REAL_SERVERS'), 'tcp', '5432', 'real route office to hr-db');
fr('opt1', array('network' => 'opt1'), array('address' => 'DECOYS'), '', '', 'office to decoys');
fr('opt1', array('address' => 'QUARANTINE'), array('address' => '10.10.9.20'), 'tcp', '5432', 'quarantined source to twin');
fr('opt5', array('network' => 'opt5'), array('address' => '10.10.1.17'), 'tcp', '22', 'attacker foothold to pc-17');
$config['nat']['rule'][] = array('source' => array('address' => 'QUARANTINE'),
  'destination' => array('address' => '10.10.3.20', 'port' => '5432'), 'ipprotocol' => 'inet', 'protocol' => 'tcp',
  'target' => '10.10.9.20', 'local-port' => '5432', 'interface' => 'opt1', 'descr' => 'P25 quarantine redirect real server to twin');
write_config('P25: aliases, rules, quarantine redirect');
filter_configure();
echo "PHP_OK\n";
EOF
PC=$(grep -rl 'function parse_config' /etc/inc /usr/local/pfSense/include 2>/dev/null | head -1)
echo "parse_config defined in: ${PC:-NOT FOUND}"
P25_PC="$PC" php -q /tmp/p25_pf.php 2>&1 | tail -5
sleep 3
n=$(pfctl -sr 2>/dev/null | grep -c 'descr=P25 ')
r=$(pfctl -sn 2>/dev/null | grep '10.10.9.20' | grep -c '<QUARANTINE>')
d=$(pfctl -t DECOYS -T show 2>/dev/null | wc -l | tr -d ' ')
echo "p25 rules=$n  rdr-to-twin=$r  decoy table entries=$d"
pfctl -sn 2>/dev/null | grep '10.10.9.20' | head -2
echo "--- table persistence test (does a controller-added entry survive a filter reload?)"
pfctl -t QUARANTINE -T add 10.10.1.250 >/dev/null 2>&1
/etc/rc.filter_configure >/dev/null 2>&1; sleep 3
k=$(pfctl -t QUARANTINE -T show 2>/dev/null | grep -c '10.10.1.250')
[ "$k" = 1 ] && echo "INFO persistence: entry SURVIVED reload" || echo "INFO persistence: entry LOST on reload (controller must re-add each second - already planned)"
pfctl -t QUARANTINE -T delete 10.10.1.250 >/dev/null 2>&1
if [ "$n" -ge 5 ] && [ "$r" -ge 1 ] && [ "$d" = 15 ]; then echo "GATE pfsense policy: PASS"; echo "BLOCK RESULT: PASS"
else echo "GATE pfsense policy: FAIL (rules=$n rdr=$r decoys=$d, need >=5 / >=1 / 15)"; echo "BLOCK RESULT: FAIL"; fi
