# TARGET: pc17
# CHANGE: installs nmap on pc-17 (apk, over the NAT card, ~10-15 MB) for the loud intruder. Undo: doas apk del nmap
echo "EPOCH=$(date +%s)"
doas apk add --no-cache nmap 2>&1 | tail -2
free -m | sed -n 2p
command -v nmap && nmap --version | head -1
command -v psql
if command -v nmap >/dev/null && command -v psql >/dev/null; then echo "GATE attack tools on pc-17: PASS"; echo "BLOCK RESULT: PASS"
else echo "GATE attack tools on pc-17: FAIL"; echo "BLOCK RESULT: FAIL"; fi
