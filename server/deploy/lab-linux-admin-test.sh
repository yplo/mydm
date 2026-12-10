#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: temporary admin rights on a Linux lab VM (docs/contracts/v1.md §18): the grant as a
# sudo rule, a queued command run once as root after an approval that names it, the optional
# sudo wrapper (`sudo_wrapper`), and removal when the setting goes. The VM's own agent is stopped
# for the run (the test agent needs the local socket /run/mdm/agent.sock) and started again after;
# the test agent runs from its own directory and state, enrolled over plain HTTP to a branch server
# on this PC through an ssh reverse tunnel. A user `ann` (uid >= 1000) asks.
#
#   API=http://127.0.0.1:18580/api/v1 DEV_PORT=18581 ADMIN=<token> AGENT=<linux mdm-agent> \
#     sh server/deploy/lab-linux-admin-test.sh [vm ip]
set -u
ip=${1:-192.168.243.130}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
KEY=${KEY:-$ROOT/../mydm/.lab/vm_ed25519}
[ -f "$KEY" ] || KEY=$ROOT/.lab/vm_ed25519
API=${API:-http://127.0.0.1:18580/api/v1}
DEV_PORT=${DEV_PORT:-18581}
: "${ADMIN:?set ADMIN to the admin token of the test server}"
: "${AGENT:?set AGENT to the Linux mdm-agent binary}"
BIN=/usr/local/lib/mydm-admin-test/mdm-agent
STATE=/var/lib/mdm-admin-test
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
vm() { ssh -i "$KEY" -o BatchMode=yes -o ConnectTimeout=10 "lab@$ip" "$@"; }
api() { curl -s -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' "$@"; }
json() { python -I -c "import sys,json; d=json.load(sys.stdin); print($1)"; }
tunnel_up() {
  ssh -i "$KEY" -o BatchMode=yes -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -N \
    -R "$DEV_PORT:127.0.0.1:$DEV_PORT" "lab@$ip" &
  tunnel=$!
  sleep 3
}
tunnel_down() { kill "${tunnel:-0}" 2>/dev/null; wait "${tunnel:-0}" 2>/dev/null; }
trap 'tunnel_down' EXIT
# `mdm-agent admin …` as ann (named by the socket's peer uid).
as_ann() { vm "sudo -u ann -H $BIN admin $*" 2>&1; }
sync_now() { vm "sudo $BIN --dir $STATE sync" >/dev/null 2>&1; }
requests() { api "$API/admin-access?device_id=$dev&limit=50"; }
latest() { requests | json "d[0]['id'] if d else ''"; }
field() { requests | json "next((r for r in d if r['id'] == '$1'), {}).get('$2')"; }
ruleof() { vm "sudo cat /etc/sudoers.d/mydm-temp-$uid 2>/dev/null"; }
POLL='{"type":"mdm.agent_config@1","id":"default","value":{"poll_interval_secs":60}}'
publish() { # publish <settings json array>
  v=$(api -d "{\"settings\":$1}" "$API/policies/$pid/versions" | json "d['version']")
  api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":$v,\"priority\":10}]}" "$API/device-groups/$gid/policies" | grep -q revision ||
    { bad "assigning policy version $v"; exit 1; }
  echo "   policy version $v"
  sync_now
}
setting() { echo "[{\"type\":\"desktop.temporary_admin@1\",\"id\":\"default\",\"value\":$1},$POLL]"; }

echo "== setup"
gid=$(api "$API/device-groups" | json "next((g['id'] for g in d if g['name']=='Admin rights Linux lab'), '')")
[ -n "$gid" ] || gid=$(api -d '{"name":"Admin rights Linux lab"}' "$API/device-groups" | json "d['id']")
pid=$(api "$API/policies" | json "next((p['id'] for p in d if p['name']=='Admin rights Linux lab'), '')")
[ -n "$pid" ] || pid=$(api -d '{"name":"Admin rights Linux lab"}' "$API/policies" | json "d['id']")
api -X PUT -d '{"assignments":[]}' "$API/device-groups/$gid/policies" >/dev/null
token=$(api -d "{\"platform\":\"linux\",\"device_group_id\":\"$gid\"}" "$API/enrollment-tokens" | json "d['token']")
was_active=$(vm "systemctl is-active mdm-agent" 2>/dev/null)
vm "sudo systemctl stop mdm-agent 2>/dev/null; sudo systemctl stop mydm-admin-test 2>/dev/null; sudo systemctl reset-failed mydm-admin-test 2>/dev/null; true"
scp -q -i "$KEY" -o BatchMode=yes "$AGENT" "lab@$ip:/tmp/mdm-agent-test"
vm "sudo install -D -m 0755 /tmp/mdm-agent-test $BIN && rm /tmp/mdm-agent-test"
vm "id ann >/dev/null 2>&1 || sudo useradd -m -s /bin/bash ann"
uid=$(vm "id -u ann")
tunnel_up
vm "sudo $BIN --dir $STATE enroll --server http://127.0.0.1:$DEV_PORT --token $token --allow-http --reenroll" | tail -1
vm "sudo systemd-run --unit mydm-admin-test $BIN --dir $STATE run" >/dev/null 2>&1
sleep 3
dev=$(api "$API/devices?device_group_id=$gid" | json "[x for x in (d.get('items', d) if isinstance(d, dict) else d) if x['status']!='retired'][-1]['id']")
[ -n "$dev" ] && vm "test -S /run/mdm/agent.sock" && ok "test agent enrolled ($dev) and serving the local socket" || { bad "setup"; exit 1; }
[ "$(vm "id -Gn ann" | grep -cw -e sudo -e wheel -e admin)" = 0 ] && ok "ann (uid $uid) has no sudo rights" || { bad "ann is an admin already"; exit 1; }

echo "== 1. queued command: runs once as root after an approval that names it"
publish "$(setting '{"max_minutes":120,"require_reason":true,"request_expiry_minutes":60,"queued_commands":true}')"
as_ann end >/dev/null
out=$(as_ann status); echo "$out" | sed 's/^/   /'
echo "$out" | grep -q "you can ask" && ok "ann may ask (named by her uid)" || bad "status: $out"
vm "sudo rm -f /root/mydm-queued"
out=$(as_ann sudo --wait 0 --reason lab-queue -- touch /root/mydm-queued); echo "$out" | sed 's/^/   /'
echo "$out" | grep -q "Queued: \`/usr/bin/touch /root/mydm-queued\`" && ok "command queued, resolved on the system path" || bad "queue: $out"
sync_now; rid=$(latest)
[ "$(field "$rid" command | grep -c /usr/bin/touch)" = 1 ] && ok "the console sees the command" || bad "no command on the server: $(field "$rid" command)"
digest=$(field "$rid" command_digest)
code=$(api -o /dev/null -w '%{http_code}' -d '{}' "$API/admin-access/$rid/approve")
[ "$code" = 409 ] && ok "approving without the command's digest is refused" || bad "approve without digest: $code"
code=$(api -o /dev/null -w '%{http_code}' -d "{\"minutes\":30,\"command_digest\":\"$digest\"}" "$API/admin-access/$rid/approve")
[ "$code" = 200 ] && ok "approved with the digest" || bad "approve: $code"
sync_now
echo "$(ruleof)" | grep -q "^#$uid ALL=(ALL:ALL) ALL" && ok "sudo rule written for uid $uid" || bad "no sudo rule: $(ruleof)"
vm "sudo sudo -l -U ann" | grep -q "(ALL : ALL) ALL" && ok "sudo -l lists ann's rights" || bad "sudo -l"
t=0; while [ $t -lt 90 ] && ! vm "sudo test -e /root/mydm-queued"; do sleep 5; t=$((t + 5)); done
vm "sudo test -e /root/mydm-queued" && ok "the queued command ran as root" || bad "queued command didn't run"
[ "$(vm "sudo stat -c %U /root/mydm-queued")" = root ] && ok "its file belongs to root" || bad "owner"
vm "sudo stat -c %a /var/log/mdm/admin-run-$rid.log" | grep -q 600 && ok "full output in a root-only log" || bad "log"
sync_now
st=$(field "$rid" command | python -I -c "import sys,ast; c=ast.literal_eval(sys.stdin.read()); print(c['state'], c.get('exit_code'))")
[ "$st" = "done 0" ] && ok "server: command done, exit 0" || bad "server command state: $st"

echo "== 2. a program the user can change is never queued"
vm "sudo -u ann sh -c 'printf \"#!/bin/sh\nid\n\" > /home/ann/x.sh; chmod +x /home/ann/x.sh'"
as_ann end >/dev/null
out=$(as_ann sudo --wait 0 --reason lab-own-script -- /home/ann/x.sh); echo "$out" | sed 's/^/   /'
echo "$out" | grep -q "owned by root" && ok "refused: /home/ann/x.sh isn't root's" || bad "own script: $out"
as_ann end >/dev/null

echo "== 3. the sudo wrapper"
publish "$(setting '{"require_reason":false,"sudo_wrapper":true,"auto_approve_accounts":["ann"],"auto_approve_max_minutes":30,"default_minutes":30}')"
vm "head -2 /usr/local/bin/sudo" | grep -q "MyDM sudo wrapper" && ok "wrapper in /usr/local/bin" || bad "no wrapper"
[ "$(vm "sudo -u ann -H sh -lc 'command -v sudo'")" = /usr/local/bin/sudo ] && ok "ann's sudo is the wrapper" || bad "PATH order"
vm "sudo -u ann -H sh -lc 'sudo -V'" | grep -q "Sudo version" && ok "options go straight to the real sudo" || bad "sudo -V"
vm "sudo rm -f /etc/sudoers.d/mydm-temp-$uid"
vm "sudo -u ann -H sh -lc 'sudo true </dev/null'" >/dev/null 2>&1   # no terminal: the real sudo then can't prompt
[ -n "$(ruleof)" ] && ok "plain sudo asked and was granted at once (auto-approve)" || bad "wrapper didn't ask"
sync_now
r=$(latest)
[ "$(field "$r" approval)" = auto ] && ok "server: granted, approval auto" || bad "server: $(field "$r" status) $(field "$r" approval)"
as_ann end >/dev/null
[ -z "$(ruleof)" ] && ok "rights given back" || bad "rule left"

echo "== 4. the setting goes"
publish "[$POLL]"
vm "test -e /usr/local/bin/sudo" && bad "wrapper left" || ok "wrapper removed"
[ -z "$(vm "sudo ls /etc/sudoers.d/ | grep mydm-temp")" ] && ok "no MyDM sudo rules left" || bad "rules left"

echo "== cleanup"
vm "sudo systemctl stop mydm-admin-test; sudo rm -rf $STATE /usr/local/lib/mydm-admin-test /var/log/mdm/admin-run-*.log /root/mydm-queued; sudo userdel -r ann 2>/dev/null; true"
[ "$was_active" = active ] && vm "sudo systemctl start mdm-agent"
vm "systemctl is-active mdm-agent" | grep -q active && ok "the VM's own agent runs again" || echo "   the VM's own agent was not running before"
echo "== Linux temporary admin rights: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
