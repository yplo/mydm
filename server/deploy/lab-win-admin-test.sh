#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: temporary admin rights (desktop.temporary_admin@1, docs/contracts/v1.md §18) on a
# Windows 11 lab VM with the branch agent installed as the MyDMAgent service, enrolled over plain
# HTTP to a branch server on this PC through an ssh reverse tunnel (kept open for the whole run).
# A standard local user `ann` signs in automatically; her commands run as scheduled tasks in her
# interactive session, so the agent names her from the named pipe like the tray app.
#
#   1. ann asks (with a reason); an admin approves 5 minutes; ann joins Administrators; the rights
#      end by themselves when the time is up;
#   2. an admin revokes a grant early;
#   3. auto-approve by bare name (local account only): granted at once; ann gives it back early;
#   4. a request nobody answers expires (request_expiry_minutes) and can't be approved afterwards;
#   5. auto grant, then the server becomes unreachable: the grant still ends on time offline;
#   6. auto grant, then the setting leaves the policy: rights end.
# Every step is checked on the VM (Administrators by SID) and in the server's records and audit.
# 38/38 on Windows 11 25H2 (mdm-win-admin), 1 Dec 2026.
#
#   API=http://127.0.0.1:18580/api/v1 DEV_PORT=18581 ADMIN=<token> AGENT=<mdm-agent.exe> \
#     sh server/deploy/lab-win-admin-test.sh <vm ip>
set -u
ip=${1:?usage: lab-win-admin-test.sh <vm ip>}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
KEY=${KEY:-$ROOT/../mydm/.lab/vm_ed25519}
[ -f "$KEY" ] || KEY=$ROOT/.lab/vm_ed25519
API=${API:-http://127.0.0.1:18580/api/v1}
DEV_PORT=${DEV_PORT:-18581}
: "${ADMIN:?set ADMIN to the admin token of the test server}"
: "${AGENT:?set AGENT to the Windows mdm-agent.exe}"
LABDIR=${LABDIR:-$ROOT/.lab-admin}
mkdir -p "$LABDIR"
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
vm() { ssh -i "$KEY" -o BatchMode=yes -o ConnectTimeout=10 "lab@$ip" "$@" | tr -d '\r'; }
api() { curl -s -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' "$@"; }
json() { python -I -c "import sys,json; d=json.load(sys.stdin); print($1)"; }
. "$ROOT/server/deploy/lab-end-process.sh"
tunnel_up() {
  ssh -i "$KEY" -o BatchMode=yes -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -N \
    -R "$DEV_PORT:127.0.0.1:$DEV_PORT" "lab@$ip" &
  note_started $!
  sleep 3
}
tunnel_down() { end_started; }
trap 'tunnel_down' EXIT

# ann's SID and whether it is in Administrators (by the group's well-known SID).
ann_admin() {
  vm "\$s=(Get-LocalUser ann).SID.Value; if (@(Get-LocalGroupMember -SID S-1-5-32-544 | Where-Object { \$_.SID.Value -eq \$s }).Count) { 'yes' } else { 'no' }"
}
# Run `mdm-agent admin …` as ann in her signed-in session; print its output (arguments without spaces).
as_ann() {
  vm "Remove-Item C:\\Users\\Public\\ann-out.txt -ErrorAction SilentlyContinue;
      \$a = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c \"C:\\Program Files\\MyDM\\mdm-agent.exe\" admin $* > C:\\Users\\Public\\ann-out.txt 2>&1';
      \$p = New-ScheduledTaskPrincipal -UserId ann -LogonType Interactive -RunLevel Limited;
      Register-ScheduledTask -TaskName mydm-ann -Action \$a -Principal \$p -Force | Out-Null;
      Start-ScheduledTask -TaskName mydm-ann;
      for (\$i = 0; \$i -lt 150; \$i++) { Start-Sleep 1; if ((Get-ScheduledTask mydm-ann).State -ne 'Running') { break } };
      Unregister-ScheduledTask -TaskName mydm-ann -Confirm:\$false;
      Get-Content C:\\Users\\Public\\ann-out.txt"
}
requests() { api "$API/admin-access?device_id=$dev&limit=50"; }
status_of() { requests | json "next((r['status'] + ' ' + str(r.get('removed_reason')) for r in d if r['id'] == '$1'), 'missing')"; }
latest() { requests | json "d[0]['id'] if d else ''"; }
wait_status() { # wait_status <request id> <status> <seconds>
  t=0
  while [ "$t" -lt "$3" ]; do
    s=$(status_of "$1"); case "$s" in "$2"*) echo "$s"; return 0 ;; esac
    sleep 5; t=$((t + 5))
  done
  echo "$(status_of "$1")"; return 1
}
wait_admin() { # wait_admin yes|no <seconds>
  t=0
  while [ "$t" -lt "$2" ]; do
    [ "$(ann_admin)" = "$1" ] && return 0
    sleep 5; t=$((t + 5))
  done
  return 1
}
nudge() { api -d '{"type":"sync","ttl_secs":600}' "$API/devices/$dev/commands" >/dev/null; }
publish() { # publish <settings json array>
  v=$(api -d "{\"settings\":$1}" "$API/policies/$pid/versions" | json "d['version']")
  api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":$v,\"priority\":10}]}" "$API/device-groups/$gid/policies" | grep -q revision ||
    { bad "assigning policy version $v"; exit 1; }
  echo "   policy version $v"
  nudge
  # A round now, so the policy is on the device before the next step (no MQTT in this lab).
  vm "& 'C:\Program Files\MyDM\mydm-agent.exe' sync" >/dev/null 2>&1
}
# Without MQTT push in this lab the agent learns approvals at its next poll: poll every minute.
POLL='{"type":"mdm.agent_config@1","id":"default","value":{"poll_interval_secs":60}}'
setting() { echo "[{\"type\":\"desktop.temporary_admin@1\",\"id\":\"default\",\"value\":$1},$POLL]"; }

echo "== setup"
gid=$(api "$API/device-groups" | json "next((g['id'] for g in d if g['name']=='Admin rights lab'), '')")
[ -n "$gid" ] || gid=$(api -d '{"name":"Admin rights lab"}' "$API/device-groups" | json "d['id']")
pid=$(api "$API/policies" | json "next((p['id'] for p in d if p['name']=='Admin rights lab'), '')")
[ -n "$pid" ] || pid=$(api -d '{"name":"Admin rights lab"}' "$API/policies" | json "d['id']")
api -X PUT -d '{"assignments":[]}' "$API/device-groups/$gid/policies" >/dev/null
[ "${RESUME:-0}" = 1 ] || token=$(api -d "{\"platform\":\"windows\",\"device_group_id\":\"$gid\"}" "$API/enrollment-tokens" | json "d['token']")

if [ "${RESUME:-0}" = 1 ]; then
  dev=$(api "$API/devices?device_group_id=$gid" | json "[x for x in (d.get('items', d) if isinstance(d, dict) else d) if x['status']!='retired'][-1]['id']")
  tunnel_up
  [ -n "$dev" ] && vm "query user" | grep -qi ann && ok "resumed: device $dev, ann signed in" || { bad "can't resume"; exit 1; }
else
# Standard user ann, signed in automatically (her password only in $LABDIR, sent over ssh stdin).
[ -f "$LABDIR/ann.pass" ] || printf 'Ann-%s' "$(head -c 15 /dev/urandom | base64 | tr -d '/+=\n')" > "$LABDIR/ann.pass"
vm "\$pw = ConvertTo-SecureString ([Console]::In.ReadLine()) -AsPlainText -Force;
    if (-not (Get-LocalUser ann -ErrorAction SilentlyContinue)) { New-LocalUser ann -Password \$pw -PasswordNeverExpires | Out-Null } else { Set-LocalUser ann -Password \$pw };
    Add-LocalGroupMember -SID S-1-5-32-545 -Member ann -ErrorAction SilentlyContinue" < "$LABDIR/ann.pass" >/dev/null
[ "$(ann_admin)" = no ] && ok "ann is a standard user" || { bad "ann is an administrator already"; exit 1; }

# The branch agent as the real service.
vm "Stop-Service MyDMAgent -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force 'C:\\Program Files\\MyDM' | Out-Null" >/dev/null
scp -q -i "$KEY" -o BatchMode=yes "$AGENT" "lab@$ip:C:/Program Files/MyDM/mdm-agent.exe"
tunnel_up
vm "& 'C:\\Program Files\\MyDM\\mdm-agent.exe' enroll --server http://127.0.0.1:$DEV_PORT --token $token --allow-http --reenroll" | tail -2
vm "& 'C:\\Program Files\\MyDM\\mdm-agent.exe' install-service" | tail -1
dev=$(api "$API/devices?device_group_id=$gid" | json "[x for x in (d.get('items', d) if isinstance(d, dict) else d) if x['status']!='retired'][-1]['id']")
[ -n "$dev" ] && ok "agent enrolled as $dev and running as MyDMAgent" || { bad "enroll"; exit 1; }

# ann signs in (autologon once), so her tasks run in an interactive session.
vm "\$k='HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon';
    Set-ItemProperty \$k AutoAdminLogon 1; Set-ItemProperty \$k DefaultUserName ann; Set-ItemProperty \$k DefaultDomainName '.';
    Set-ItemProperty \$k DefaultPassword ([Console]::In.ReadLine())" < "$LABDIR/ann.pass" >/dev/null
tunnel_down
vm "Restart-Computer -Force" >/dev/null 2>&1
sleep 60
for i in $(seq 1 30); do vm "echo up" 2>/dev/null | grep -q up && break; sleep 10; done
# sshd is up before Winlogon signs ann in: turn autologon off only once she is signed in.
for i in $(seq 1 36); do vm "query user" 2>/dev/null | grep -qi ann && break; sleep 5; done
vm "\$k='HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon'; Set-ItemProperty \$k AutoAdminLogon 0; Remove-ItemProperty \$k DefaultPassword -ErrorAction SilentlyContinue" >/dev/null
tunnel_up
sleep 20
vm "query user" | grep -qi ann && ok "ann signed in interactively" || { bad "ann is not signed in: $(vm 'query user')"; exit 1; }

fi

echo "== 1. ask, approve, time runs out"
publish "$(setting '{"max_minutes":120,"require_reason":true,"request_expiry_minutes":60}')"
sleep 20
as_ann end >/dev/null 2>&1   # a request left open by an earlier, interrupted run
out=$(as_ann status); echo "$out" | sed 's/^/   /'
echo "$out" | grep -q "you can ask for up to 120 minutes, with a reason" && ok "ann may ask (named from the pipe)" || bad "status: $out"
out=$(as_ann request --wait 0 --minutes 5); echo "$out" | grep -qi "say why" && ok "a request without a reason is refused" || bad "no-reason request: $out"
out=$(as_ann request --wait 0 --minutes 5 --reason lab-install-a-driver); echo "$out" | sed 's/^/   /'
rid=""; for i in $(seq 1 12); do rid=$(latest); [ -n "$rid" ] && break; sleep 5; done
[ -n "$rid" ] && [ "$(status_of "$rid")" = "pending None" ] && ok "request reached the console queue" || bad "request not on the server: $(requests)"
[ "$(ann_admin)" = no ] && ok "nothing granted before approval" || bad "granted before approval"
api -d '{"minutes":5,"note":"ok for the driver"}' "$API/admin-access/$rid/approve" | grep -q approved && ok "approved for 5 minutes" || bad "approve"
wait_admin yes 180 && ok "ann is in Administrators" || bad "ann not added"
wait_status "$rid" granted 180 >/dev/null && ok "server shows granted" || bad "server status $(status_of "$rid")"
out=$(as_ann status); echo "$out" | grep -q "request:   granted" && ok "ann sees her grant ($(echo "$out" | grep until))" || bad "status: $out"
echo "   waiting for the 5 minutes to run out"
wait_admin no 420 && ok "rights removed when the time ran out" || bad "ann still admin after 7 minutes"
wait_status "$rid" "removed expired" 120 >/dev/null && ok "server: removed (expired)" || bad "server status $(status_of "$rid")"

echo "== 1b. waiting for an answer: approved within the minute"
( as_ann request --wait 110 --minutes 5 --reason lab-waits > "$LABDIR/wait-out.txt" ) &
waiter=$!
sleep 15; rid=$(latest)
api -d '{}' "$API/admin-access/$rid/approve" >/dev/null
wait "$waiter"
sed 's/^/   /' "$LABDIR/wait-out.txt"
grep -q "request:   granted" "$LABDIR/wait-out.txt" && ok "the request command waited and reported the grant" || bad "no grant reported while waiting"
as_ann end >/dev/null
wait_admin no 60 && ok "rights given back" || bad "still admin"

echo "== 2. admin revokes early"
as_ann request --wait 0 --minutes 60 --reason lab-revoke-test >/dev/null
sleep 10; rid=$(latest)
wait_status "$rid" pending 180 >/dev/null
api -d '{}' "$API/admin-access/$rid/approve" >/dev/null
wait_admin yes 180 && ok "granted for an hour" || bad "not granted"
wait_status "$rid" granted 180 >/dev/null
api -X POST "$API/admin-access/$rid/revoke" | grep -q revoke_command_id && ok "revoke sent" || bad "revoke"
wait_admin no 180 && ok "rights removed at once by revoke_admin" || bad "still admin after revoke"
wait_status "$rid" "removed revoked" 180 >/dev/null && ok "server: removed (revoked)" || bad "server status $(status_of "$rid")"

echo "== 3. auto-approve by bare name; ann gives it back"
publish "$(setting '{"max_minutes":120,"require_reason":false,"request_expiry_minutes":5,"auto_approve_accounts":["ann"],"auto_approve_max_minutes":30}')"
sleep 20
out=$(as_ann request --wait 0 --minutes 10); echo "$out" | sed 's/^/   /'
[ "$(ann_admin)" = yes ] && ok "granted at once by the policy (local account ann matched)" || bad "not auto-granted: $out"
out=$(as_ann end); echo "$out" | grep -q "request:   removed" && ok "ann gave the rights back" || bad "end: $out"
[ "$(ann_admin)" = no ] && ok "ann out of Administrators" || bad "still admin after end"
rid=$(latest); wait_status "$rid" "removed ended" 180 >/dev/null && ok "server: removed (ended), approval auto" || bad "server status $(status_of "$rid")"

echo "== 4. a request nobody answers expires (5 minutes)"
out=$(as_ann request --wait 0 --minutes 60 --reason lab-nobody-answers); echo "$out" | grep -q "request:   requested" && ok "60 minutes is over the automatic limit: waits" || bad "request: $out"
sleep 10; rid=$(latest)
echo "   waiting for the request to expire"
wait_status "$rid" expired 420 >/dev/null && ok "server: expired" || bad "server status $(status_of "$rid")"
code=$(api -o /dev/null -w '%{http_code}' -d '{}' "$API/admin-access/$rid/approve")
[ "$code" = 409 ] && ok "approving an expired request is refused (409)" || bad "approve after expiry: $code"
out=$(as_ann status); echo "$out" | grep -q "request:   expired" && ok "ann sees it expired and may ask again" || bad "status: $out"

echo "== 5. offline: the grant ends with the server unreachable"
out=$(as_ann request --wait 0 --minutes 5); [ "$(ann_admin)" = yes ] && ok "auto grant for 5 minutes" || bad "no auto grant: $out"
rid=$(latest)
tunnel_down
echo "   server unreachable; waiting 5 minutes"
wait_admin no 420 && ok "rights removed offline when the time ran out" || bad "still admin offline"
tunnel_up; nudge
wait_status "$rid" "removed expired" 300 >/dev/null && ok "reported once back online" || bad "server status $(status_of "$rid")"

echo "== 6. the setting leaves the policy"
as_ann request --wait 0 --minutes 30 >/dev/null
[ "$(ann_admin)" = yes ] && ok "auto grant for 30 minutes" || bad "no auto grant"
rid=$(latest)
publish "[$POLL]"
wait_admin no 180 && ok "rights removed when the setting was dropped" || bad "still admin after the setting was dropped"
wait_status "$rid" "removed policy" 180 >/dev/null && ok "server: removed (policy)" || bad "server status $(status_of "$rid")"

echo "== audit"
actions=$(api "$API/audit?limit=500" | json "' '.join(sorted(set(e['action'] for e in d['items'] if e['action'].startswith('admin_access'))))")
echo "   $actions"
for a in requested approved granted removed revoke_requested expired; do
  echo "$actions" | grep -q "admin_access.$a" && ok "audit has admin_access.$a" || bad "audit lacks admin_access.$a"
done
[ "$(api "$API/audit?limit=5" | json "d['chain_ok']")" = True ] && ok "audit chain verifies" || bad "audit chain broken"
echo "== Windows temporary admin rights: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
