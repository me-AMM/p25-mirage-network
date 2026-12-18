# TARGET: local
# CHANGE on pc-17 (via SSH): installs psql (apk, over the NAT card), adds routes 10.10.0.0/16 and 10.66.0.0/24 via 10.10.1.1,
# writes ~/.pgpass (the REAL route to hr-db), and decoy breadcrumbs (~/.ssh/config, ~/.ash_history, ~/it-notes.txt).
# The DB password is read from mirage's ~/p25/secrets/.env in memory only - never printed or logged.
# Then the O1 test: pc-17 -> hr-db through pfSense, and checks hr-db's log shows source 10.10.1.17.
# Undo: on pc-17 remove ~/.pgpass ~/it-notes.txt ~/.ash_history ~/.ssh/config ; doas ip route del 10.10.0.0/16 ; doas ip route del 10.66.0.0/24
$ssh = Join-Path $env:USERPROFILE '.ssh'
$opt = @('-i',(Join-Path $ssh 'id_ed25519_mirage'),'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','ConnectTimeout=8','-o',('UserKnownHostsFile=' + (Join-Path $ssh 'known_hosts_p25')),'-o','StrictHostKeyChecking=accept-new')
$pc = 'pc17@10.10.1.17'; $mi = 'abot@10.99.0.10'
"EPOCH=$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())"
$pw = ("" + (& ssh @opt $mi "grep '^POSTGRES_PASSWORD=' ~/p25/secrets/.env | cut -d= -f2" | Select-Object -First 1)).Trim()
if($pw.Length -lt 10){ "GATE read db secret: FAIL (run B20 first)"; "BLOCK RESULT: FAIL"; exit 1 }
$remote = @'
doas apk add --no-cache postgresql-client >/dev/null 2>&1 || doas apk add postgresql-client
F=/etc/network/interfaces
grep -q '10.10.0.0/16' $F || printf '    up ip route add 10.10.0.0/16 via 10.10.1.1\n    up ip route add 10.66.0.0/24 via 10.10.1.1\n' | doas tee -a $F >/dev/null
doas ip route replace 10.10.0.0/16 via 10.10.1.1
doas ip route replace 10.66.0.0/24 via 10.10.1.1
mkdir -p ~/.ssh; chmod 700 ~/.ssh
printf 'Host fs-archive\n  HostName 10.10.2.101\n  User admin\nHost backup-02\n  HostName 10.10.2.102\n  User backup\nHost dev-gitlab\n  HostName 10.10.2.103\n  User git\n' > ~/.ssh/config; chmod 600 ~/.ssh/config
printf 'ssh backup-02\nssh fs-archive\nscp report.xlsx admin@10.10.2.101:/srv/\nping 10.10.2.104\n' > ~/.ash_history
printf 'Servers (office IT notes)\n fs-archive  10.10.2.101  file archive\n backup-02   10.10.2.102  nightly backups\n dev-gitlab  10.10.2.103  source code\n fin-share   10.10.3.32  finance share\n hr-files    10.10.3.31  HR documents\n' > ~/it-notes.txt
command -v psql
ip route | grep -E '10\.10\.0\.0|10\.66'
'@
($remote -replace "`r","") | & ssh @opt $pc "tr -d '\r' > /tmp/p25_b22.sh; sh /tmp/p25_b22.sh" 2>&1
"10.10.3.20:5432:hr:hrapp:$pw" | & ssh @opt $pc "tr -d '\r' > ~/.pgpass; chmod 600 ~/.pgpass"
$c = ("" + (& ssh @opt $pc "psql -h 10.10.3.20 -U hrapp -d hr -w -tAc 'select count(*) from salaries'" 2>&1 | Select-Object -Last 1)).Trim()
$ok1 = ($c -eq '60')
if($ok1){ "GATE O1 real route pc-17 -> hr-db (60 rows read): PASS" } else { "GATE O1 real route: FAIL ($c)" }
$n = ("" + (& ssh @opt $mi "sudo -n docker logs hr-db 2>&1 | grep -c '10.10.1.17'")).Trim()
$ok2 = ([int]$n -ge 1)
if($ok2){ "GATE hr-db log shows source 10.10.1.17 ($n lines): PASS" } else { "GATE hr-db log source: FAIL ($n)" }
if($ok1 -and $ok2){ "BLOCK RESULT: PASS" } else { "BLOCK RESULT: FAIL" }
