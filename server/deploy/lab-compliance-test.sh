#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Compliance profiles on a Linux lab VM (docs/contracts/v1.md §20; PLAN.md "Build plan", phase 6):
#   sh server/deploy/lab-compliance-test.sh <vm ip>
# Needs a test server built from this branch: admin API on $API (default http://127.0.0.1:18780)
# and device API on 127.0.0.1:$DEV_PORT (default 18781), signing set up with lab-setup.sh, the
# admin token in $ADMIN, and a static Linux agent in $AGENT (ARCHES=x86_64 sh agent/packaging/build.sh linux).
# A second agent copy runs beside the VM's own (binary in /usr/local/lib/mdm-compliance, state in
# /var/lib/mdm-compliance) over an SSH reverse tunnel, so the shared lab server isn't touched.
# Checks: an audit result with the value found and nothing changed, "check now", enforce mode
# fixing the rule and keeping the fix, the results on the server, back to audit undoing the fix,
# and unenroll. net.ipv4.ip_forward is put back as it was at the end. VM_KEY: the lab SSH key
# (default .lab/vm_ed25519; from a branch folder, the main checkout's).
set -u
ip=${1:?usage: lab-compliance-test.sh <vm ip>}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
API=${API:-http://127.0.0.1:18780}/api/v1
DEV_PORT=${DEV_PORT:-18781}
: "${ADMIN:?set ADMIN to the admin token of the test server}"
AGENT=${AGENT:-$ROOT/agent/dist/mdm-agent-x86_64}
A=/usr/local/lib/mdm-compliance/mdm-agent
D=/var/lib/mdm-compliance
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
SSH="ssh -i ${VM_KEY:-$ROOT/.lab/vm_ed25519} -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10"
vm() { $SSH "lab@$ip" "$@"; }
api() { curl -s -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' "$@"; }
json() { python3 -c "import sys,json; d=json.load(sys.stdin); print($1)"; }
sync_vm() { vm "sudo $A --dir $D sync" >/dev/null 2>&1; }

vm true || { echo "FAIL: $ip not reachable over SSH"; exit 1; }
echo "== $(vm '. /etc/os-release; echo $PRETTY_NAME') at $ip; signed in: $(vm 'who | wc -l')"
[ -f "$AGENT" ] || { echo "FAIL: no agent binary at $AGENT"; exit 1; }
orig=$(vm 'sysctl -n net.ipv4.ip_forward' | tr -d '\r')

. "$ROOT/server/deploy/lab-end-process.sh"
# The reverse tunnel: the VM reaches this branch's device API at its own 127.0.0.1.
$SSH -N -o ExitOnForwardFailure=yes -R "$DEV_PORT:127.0.0.1:$DEV_PORT" "lab@$ip" &
note_started $!
sleep 3
cleanup() {
  vm "sudo rm -rf $D /usr/local/lib/mdm-compliance /etc/sysctl.d/90-mydm-compliance_*.conf; sudo sysctl -qw net.ipv4.ip_forward=$orig" >/dev/null 2>&1
  end_started
}
trap cleanup EXIT

vm "sudo rm -rf $D && sudo install -d -m 0755 /usr/local/lib/mdm-compliance && sudo tee $A >/dev/null && sudo chmod 0755 $A" < "$AGENT"
vm 'sudo sysctl -qw net.ipv4.ip_forward=1'

gid=$(api "$API/device-groups" | json "next((g['id'] for g in d if g['name']=='Compliance lab'), '')")
[ -n "$gid" ] || gid=$(api -d '{"name":"Compliance lab"}' "$API/device-groups" | json "d['id']")
tok=$(api -d "{\"platform\":\"linux\",\"device_group_id\":\"$gid\"}" "$API/enrollment-tokens" | json "d['token']")
if vm "sudo $A --dir $D enroll --server http://127.0.0.1:$DEV_PORT --token $tok --allow-http" >/dev/null 2>&1; then
  ok "second agent enrolled"
else
  bad "enroll"; exit 1
fi
dev=$(vm "sudo $A --dir $D status" | sed -n 's/^device: *//p' | tr -d '\r')

pid=$(api "$API/policies" | json "next((p['id'] for p in d if p['name']=='Compliance lab'), '')")
[ -n "$pid" ] || pid=$(api -d '{"name":"Compliance lab"}' "$API/policies" | json "d['id']")
publish() { # publish <mode>: profile in that mode, assigned to the group
  v=$(api -d '{"settings":[{"type":"desktop.compliance_profile@1","id":"cis","value":{"mode":"'"$1"'","check_interval_hours":24,"profile":{"id":"lab-linux","version":1,"name":"Lab Linux","rules":[
    {"id":"ip_forward","title":"IP forwarding is off","reference":"3.3.1","check":{"type":"sysctl","key":"net.ipv4.ip_forward","expect":{"op":"equals","value":0}},"remediation":{"setting_type":"linux.sysctl@1","value":{"values":{"net.ipv4.ip_forward":0}}}},
    {"id":"passwd_mode","title":"/etc/passwd is 0644 or stricter, owned by root","check":{"type":"file","path":"/etc/passwd","expect":{"exists":true,"mode_max":"0644","owner":"root"}}},
    {"id":"nis","title":"NIS client is not installed","check":{"type":"package","name":"nis","installed":false}},
    {"id":"sshd","title":"SSH server runs","check":{"type":"service","name":"ssh","expect":{"state":"running"}}}]}}}]}' "$API/policies/$pid/versions" | json "d['version']")
  api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":$v,\"priority\":10}]}" "$API/device-groups/$gid/policies" >/dev/null
}
result() { api "$API/compliance/results?device_id=$dev&setting_id=cis" | json "$1"; }

# Audit: the failing rule and the value found; nothing changed on the VM.
publish audit
sync_vm
[ "$(result "d['items'][0]['state']")" = non_compliant ] && ok "audit: not compliant" || bad "audit state: $(result "d['items']")"
[ "$(result "[r['actual'] for r in d['rules'] if r['rule_id']=='ip_forward'][0]")" = 1 ] && ok "audit: ip_forward found 1" || bad "audit rules: $(result "d['rules']")"
[ "$(result "sorted(r['rule_id'] for r in d['rules'] if r['outcome']=='pass')")" = "['nis', 'passwd_mode', 'sshd']" ] && ok "file, package and service rules pass" || bad "other rules: $(result "d['rules']")"
[ "$(vm 'sysctl -n net.ipv4.ip_forward' | tr -d '\r')" = 1 ] && ok "audit changed nothing" || bad "audit changed ip_forward"

# Fixed by hand: the next round keeps the last result until the console asks for a test.
vm 'sudo sysctl -qw net.ipv4.ip_forward=0'
sync_vm
[ "$(result "d['items'][0]['state']")" = non_compliant ] && ok "no test before it is due" || bad "tested before due"
api -d '{"type":"compliance_check","params":{"setting_id":"cis"}}' "$API/devices/$dev/commands" >/dev/null
sync_vm
[ "$(result "d['items'][0]['state']")" = compliant ] && ok "check now: compliant" || bad "check now: $(result "d['items']")"

# Enforce: the agent fixes the rule through linux.sysctl@1 and keeps the fix.
vm 'sudo sysctl -qw net.ipv4.ip_forward=1'
publish enforce
sync_vm
[ "$(vm 'sysctl -n net.ipv4.ip_forward' | tr -d '\r')" = 0 ] && ok "enforce: ip_forward set to 0" || bad "enforce did not fix ip_forward"
vm "test -f /etc/sysctl.d/90-mydm-compliance_cis.conf" && ok "enforce: sysctl drop-in written" || bad "no drop-in"
[ "$(result "d['items'][0]['state']")" = compliant ] && ok "enforce: compliant after the fix" || bad "enforce result: $(result "d['items']")"
api "$API/compliance/summary" | grep -q '"lab-linux"' && ok "fleet summary lists the profile" || bad "summary"

# Back to audit: the fix is undone.
publish audit
sync_vm
vm "test -f /etc/sysctl.d/90-mydm-compliance_cis.conf" && bad "drop-in still there after audit" || ok "audit again: fix undone"

# Unenroll, keeping the VM's own agent untouched.
api -d '{"type":"unenroll","params":{"keep_agent":true}}' "$API/devices/$dev/commands" >/dev/null
sync_vm
vm "sudo test -f $D/state.json" && bad "still enrolled" || ok "unenrolled"

echo "== $pass passed, $fail failed"
[ "$fail" = 0 ]
