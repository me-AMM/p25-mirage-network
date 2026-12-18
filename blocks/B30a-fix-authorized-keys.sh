# TARGET: pfsense
# CHANGE: repairs /root/.ssh/authorized_keys on pfSense. The Claude key line and the mirage-ctl line were glued into ONE line
# (no newline between them), so the controller key was hidden inside the first key's comment. This splits them again.
# Backup: /root/.ssh/authorized_keys.bak-p25 (the runner also saved config.xml). The file is left unchanged if the check fails.
# Undo: cp /root/.ssh/authorized_keys.bak-p25 /root/.ssh/authorized_keys
echo "EPOCH=$(date +%s)"
F=/root/.ssh/authorized_keys
cp -n $F $F.bak-p25
echo "before: line lengths = $(awk '{print length($0)}' $F | tr '\n' ' ')"
sed 's/claude-p25from=/claude-p25\
from=/' $F > /tmp/ak.new
n=$(wc -l < /tmp/ak.new | tr -d ' ')
a=$(grep -c '^ssh-ed25519 .* claude-p25$' /tmp/ak.new)
b=$(grep -c '^from="10.99.0.10" ssh-ed25519 .* mirage-ctl$' /tmp/ak.new)
echo "after: lines=$n claude-line=$a ctl-line=$b"
if [ "$n" = 2 ] && [ "$a" = 1 ] && [ "$b" = 1 ]; then
  cat /tmp/ak.new > $F
  echo "GATE authorized_keys repaired: PASS"
else
  echo "GATE authorized_keys repair: FAIL (file left unchanged)"
fi
echo "--- info: newline structure of admin authorizedkeys stored in config.xml"
grep -m1 '<authorizedkeys>' /cf/conf/config.xml | sed 's/<[^>]*>//g;s/[[:space:]]//g' | b64decode -r 2>/dev/null | tr '\n' '|' | cut -c1-90; echo
ssh-keygen -l -f $F 2>&1 | cut -c1-70
[ "$n" = 2 ] && [ "$a" = 1 ] && [ "$b" = 1 ] && echo "BLOCK RESULT: PASS" || echo "BLOCK RESULT: FAIL"
