# TARGET: mirage
# CHANGE: 15 decoy containers. 5 Cowrie fake-SSH (gVisor runsc, falls back to runc) + 10 shallow listeners (python, tiny).
#   Zone2: 10.10.2.101-112 (names d2-101..)   Zone3: 10.10.3.31-33 (names d3-31..)
# Touch logs land in ~/p25/logs/<name>/  (cowrie.json or touch.jsonl) - the controller reads these.
# Undo: sudo docker rm -f $(sudo docker ps -aq --filter name=d2- --filter name=d3-) ; rm -r ~/p25/logs ~/p25/shallow
echo "EPOCH=$(date +%s)"
D="sudo -n docker"; B=$HOME/p25; bad=""
mkdir -p $B/shallow $B/logs
cat > $B/shallow/shallow.py <<'PY'
import socket, threading, json, time, os
ports = [int(p) for p in os.environ.get("PORTS", "22,80").split(",")]
name = os.environ.get("NAME", "decoy")
log = open("/logs/touch.jsonl", "a", buffering=1)
lock = threading.Lock()
BAN = {22: b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n",
       80: b"HTTP/1.0 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\n\r\n<html><body><h1>It works</h1></body></html>"}
def handle(c, a, p):
    with lock:
        log.write(json.dumps({"ts": time.time(), "decoy": name, "src": a[0], "dport": p, "kind": "tcp-connect"}) + "\n")
    try:
        if p in BAN:
            c.sendall(BAN[p]); c.settimeout(2); c.recv(256)
    except Exception:
        pass
    c.close()
def serve(p):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", p)); s.listen(64)
    while True:
        c, a = s.accept(); threading.Thread(target=handle, args=(c, a, p), daemon=True).start()
for p in ports:
    threading.Thread(target=serve, args=(p,), daemon=True).start()
while True:
    time.sleep(3600)
PY
chmod -R a+rX $B/shallow
cowrie(){ mkdir -p $B/logs/$1; chmod 777 $B/logs/$1; $D rm -f $1 >/dev/null 2>&1
  for rt in runsc runc; do
    $D run -d --name $1 --runtime $rt --restart unless-stopped --network $3 --ip $2 --hostname $4 \
      --cap-drop ALL --security-opt no-new-privileges --memory 256m --sysctl net.ipv4.ip_unprivileged_port_start=0 \
      -e COWRIE_SSH_LISTEN_ENDPOINTS=tcp:22:interface=0.0.0.0 -e COWRIE_HONEYPOT_HOSTNAME=$4 \
      -v $B/logs/$1:/cowrie/cowrie-git/var/log/cowrie cowrie/cowrie:latest >/dev/null 2>&1 || { $D rm -f $1 >/dev/null 2>&1; continue; }
    sleep 6
    if [ "$($D inspect -f '{{.State.Running}} {{.RestartCount}}' $1 2>/dev/null)" = "true 0" ]; then echo "started $1 $2 cowrie ($rt)"; return; fi
    $D rm -f $1 >/dev/null 2>&1
  done
  echo "WARN cowrie $1 failed on both runtimes"; bad=1; }
shallow(){ mkdir -p $B/logs/$1; chmod 777 $B/logs/$1; $D rm -f $1 >/dev/null 2>&1
  $D run -d --name $1 --restart unless-stopped --network $3 --ip $2 --cap-drop ALL --cap-add NET_BIND_SERVICE \
    --security-opt no-new-privileges --read-only --memory 48m -e PORTS=$4 -e NAME=$1 \
    -v $B/shallow:/app:ro -v $B/logs/$1:/logs python:3.13-alpine python /app/shallow.py >/dev/null \
    && echo "started $1 $2 shallow ports $4" || { echo "WARN shallow $1 failed"; bad=1; }; }
cowrie  d2-101 10.10.2.101 net-zone2 fs-archive
cowrie  d2-102 10.10.2.102 net-zone2 backup-02
cowrie  d2-103 10.10.2.103 net-zone2 dev-gitlab
shallow d2-104 10.10.2.104 net-zone2 22,80
shallow d2-105 10.10.2.105 net-zone2 80,445
shallow d2-106 10.10.2.106 net-zone2 22,3389
shallow d2-107 10.10.2.107 net-zone2 80,8080
shallow d2-108 10.10.2.108 net-zone2 445,139
shallow d2-109 10.10.2.109 net-zone2 22,5900
shallow d2-110 10.10.2.110 net-zone2 80,443
shallow d2-111 10.10.2.111 net-zone2 3306,22
shallow d2-112 10.10.2.112 net-zone2 445,3389
cowrie  d3-31  10.10.3.31  net-zone3 hr-files
cowrie  d3-32  10.10.3.32  net-zone3 fin-share
shallow d3-33  10.10.3.33  net-zone3 22,445
n=$($D ps -q --filter name=d2- --filter name=d3- | wc -l)
[ "$n" = 15 ] && echo "GATE 15 decoys running: PASS" || { echo "GATE decoys running: FAIL ($n/15)"; bad=1; }
echo "--- banner + touch-log test (client container 10.10.2.250 on Zone2)"
$D run --rm --network net-zone2 --ip 10.10.2.250 alpine:3.20 sh -c 'nc -w3 10.10.2.101 22 </dev/null | head -c 30; echo; nc -w3 10.10.2.104 22 </dev/null | head -c 30; echo' 2>&1
sleep 2
grep -q 10.10.2.250 $B/logs/d2-101/cowrie.json 2>/dev/null && echo "GATE cowrie touch logged: PASS" || { echo "GATE cowrie touch logged: FAIL"; bad=1; }
grep -q 10.10.2.250 $B/logs/d2-104/touch.jsonl 2>/dev/null && echo "GATE shallow touch logged: PASS" || { echo "GATE shallow touch logged: FAIL"; bad=1; }
[ -z "$bad" ] && echo "BLOCK RESULT: PASS" || echo "BLOCK RESULT: FAIL"
