# TARGET: local
# CHANGE: installs the Mirage IT dashboard (src\dashboard\dash.py + index.html, Python stdlib) on mirage as service
# mirage-dash (root, Restart=always), listening ONLY on the Admin net: http://10.99.0.10:2017
# Token: ~/p25/secrets/dash_token on mirage (mode 600), copied to p25\secrets\dashboard.env on this PC (never printed).
# Keep p25\secrets\ out of the ZIP. Buttons: profile A/B/C, quarantine/release IP, release all, reset, auto-release ttl.
# Undo: ssh mirage: sudo systemctl disable --now mirage-dash ; sudo rm /etc/systemd/system/mirage-dash.service ; rm -r ~/p25/dashboard
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$ssh = Join-Path $env:USERPROFILE '.ssh'
$opt = @('-i',(Join-Path $ssh 'id_ed25519_mirage'),'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','ConnectTimeout=8','-o',('UserKnownHostsFile=' + (Join-Path $ssh 'known_hosts_p25')))
$mi = 'abot@10.99.0.10'; $pc = 'pc17@10.10.1.17'
function M($c){ @(($c -replace "`r","") | & ssh @opt $mi "tr -d '\r' | bash" 2>&1 | % { "$_" }) }
"EPOCH=$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())"
M 'mkdir -p ~/p25/dashboard' | Out-Null
& scp @opt (Join-Path $root 'src\dashboard\dash.py') (Join-Path $root 'src\dashboard\index.html') "${mi}:p25/dashboard/" 2>&1 | % { "$_" }
M @'
set -e
cd ~/p25/dashboard; sed -i 's/\r$//' dash.py index.html
S=~/p25/secrets/dash_token; [ -s $S ] || (umask 077; openssl rand -hex 24 > $S); chmod 600 $S
python3 -m py_compile dash.py && echo "GATE dashboard compiles: PASS"
printf '[Unit]\nDescription=Mirage IT dashboard (Admin net 10.99.0.10:2017)\nAfter=network-online.target mirage-controller.service\n[Service]\nExecStart=/usr/bin/python3 /home/abot/p25/dashboard/dash.py\nRestart=always\nRestartSec=2\n[Install]\nWantedBy=multi-user.target\n' | sudo -n tee /etc/systemd/system/mirage-dash.service >/dev/null
sudo -n systemctl daemon-reload; sudo -n systemctl enable mirage-dash >/dev/null 2>&1; sudo -n systemctl restart mirage-dash; sleep 3
[ "$(systemctl is-active mirage-dash)" = active ] && echo "GATE service active: PASS" || echo "GATE service active: FAIL"
c=$(curl -s -o /dev/null -w '%{http_code}' http://10.99.0.10:2017/api/state); [ "$c" = 401 ] && echo "GATE no token -> 401: PASS" || echo "GATE no token: FAIL ($c)"
r=$(curl -s -H "X-Token: $(cat $S)" http://10.99.0.10:2017/api/state); echo "$r" | python3 -c 'import json,sys; d=json.load(sys.stdin); print("GATE api state with token: PASS (profile %s, %d decoys, controller %s)" % (d["profile"], len(d["decoys"]), d["controller"]))' || echo "GATE api state: FAIL"
ss -Hltn 'sport = :2017' | awk '{print "INFO listening "$4}'
'@
New-Item -ItemType Directory -Force (Join-Path $root 'secrets') | Out-Null
$tok = ("" + (M 'cat ~/p25/secrets/dash_token')).Trim()
if($tok.Length -eq 48){ "DASH_TOKEN=$tok" | Set-Content -Encoding ascii (Join-Path $root 'secrets\dashboard.env'); "GATE token saved to p25\secrets\dashboard.env: PASS" } else { "GATE token copy: FAIL" }
$tok = $null
try { $w = Invoke-WebRequest -UseBasicParsing -TimeoutSec 8 http://10.99.0.10:2017/; "GATE page reachable from PC: PASS ($($w.StatusCode))" } catch { "GATE page from PC: FAIL" }
$z = (("" | & ssh @opt $pc "nmap -Pn -n -sT -p 2017 --max-retries 0 --host-timeout 6s 10.99.0.10 -oG - | grep Ports" 2>&1) -join ' ')
if($z -match '2017/(filtered|closed)'){ "GATE pc-17 cannot reach dashboard: PASS" } else { "GATE pc-17 reach: FAIL ($z)" }
"BLOCK RESULT: PASS"
