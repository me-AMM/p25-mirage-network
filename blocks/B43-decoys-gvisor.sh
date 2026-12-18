# TARGET: mirage
# CHANGE: moves the 10 shallow Python decoys from runc to gVisor (runsc), like the 5 Cowrie decoys, so a decoy escape
# meets gVisor's user-space kernel instead of mirage's kernel. Same names, IPs, ports, logs, limits. Falls back to runc per decoy.
# Undo: re-run B21 (recreates all decoys with the old runtimes)
echo "EPOCH=$(date +%s)"
D="sudo -n docker"; B=$HOME/p25; bad=0; n=0
for c in $($D ps -a --format '{{.Names}}' | grep -E '^d[23]-' | sort); do
  img=$($D inspect -f '{{.Config.Image}}' $c); case "$img" in python*) ;; *) continue;; esac
  rt=$($D inspect -f '{{.HostConfig.Runtime}}' $c); [ "$rt" = runsc ] && { n=$((n+1)); continue; }
  read net ip <<< "$($D inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{$v.IPAMConfig.IPv4Address}}{{end}}' $c)"
  ports=$($D inspect -f '{{range .Config.Env}}{{println .}}{{end}}' $c | sed -n 's/^PORTS=//p')
  $D rm -f $c >/dev/null
  for r in runsc runc; do
    $D run -d --name $c --runtime $r --restart unless-stopped --network $net --ip $ip --cap-drop ALL --cap-add NET_BIND_SERVICE \
      --security-opt no-new-privileges --read-only --memory 48m -e PORTS=$ports -e NAME=$c \
      -v $B/shallow:/app:ro -v $B/logs/$c:/logs python:3.13-alpine python /app/shallow.py >/dev/null 2>&1
    sleep 3
    if [ "$($D inspect -f '{{.State.Running}} {{.RestartCount}}' $c 2>/dev/null)" = "true 0" ]; then
      [ $r = runsc ] && n=$((n+1)) || { echo "WARN $c fell back to runc"; bad=1; }; break
    fi
    $D rm -f $c >/dev/null 2>&1
  done
done
[ $n = 10 ] && echo "GATE 10 shallow decoys on gVisor: PASS" || echo "GATE shallow decoys on gVisor: FAIL ($n/10)"
echo "INFO runtimes $($D ps --format '{{.Names}}' | grep -E '^d[23]-' | xargs $D inspect -f '{{.HostConfig.Runtime}}' | sort | uniq -c | tr '\n' ' ')"
echo "INFO running decoys $($D ps -q --filter name=d2- --filter name=d3- | wc -l)/15"
echo "BLOCK RESULT: $([ $bad = 0 ] && [ $n = 10 ] && echo PASS || echo FAIL)"
