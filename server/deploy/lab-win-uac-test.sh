#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: the Ask IT tile in the Windows administrator prompt (desktop.temporary_admin@1
# uac_tile, docs/contracts/v1.md §18) on the Windows 11 lab VM `mdm-win-admin`, with the branch
# agent as the MyDMAgent service, enrolled over plain HTTP to a branch server on this PC through
# an ssh reverse tunnel. A standard local user `ann` is signed in; the prompt is driven over the
# VM's VNC console (VMware's built-in VNC sees the secure desktop too: RemoteDisplay.vnc.* in the
# .vmx, set while the VM is off).
#
#   0. without a grant, an S4U start as ann is refused (no elevated token);
#   1. the policy turns the tile on: the agent registers the credential provider;
#   2. ann starts `cmd /c whoami /groups > …` as administrator: the agent reads the program from
#      the prompt (spike, as SYSTEM), the tile is in the prompt, ann types a reason and asks;
#   3. the request reaches the console with the program and `via: uac_prompt`; approving without
#      the digest is refused; with it, ann is granted and the agent starts the program as ann,
#      elevated (High Mandatory Level, Administrators enabled), and the prompt closes;
#   4. a second prompt during the grant starts at once and is recorded as a launch;
#   5. ann ends the grant; the setting goes and the tile is unregistered.
#
#   API=http://127.0.0.1:18680/api/v1 DEV_PORT=18681 ADMIN=<token> BIN=<dir with mdm-agent.exe,
#   mdm_credprov.dll, examples/uac_spike.exe> VNC=127.0.0.1:5914 sh server/deploy/lab-win-uac-test.sh <vm ip>
set -u
ip=${1:?usage: lab-win-uac-test.sh <vm ip>}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
KEY=${KEY:-$ROOT/../mydm/.lab/vm_ed25519}
[ -f "$KEY" ] || KEY=$ROOT/.lab/vm_ed25519
API=${API:-http://127.0.0.1:18680/api/v1}
DEV_PORT=${DEV_PORT:-18681}
: "${ADMIN:?set ADMIN to the admin token of the test server}"
: "${BIN:?set BIN to the directory with the Windows release build}"
VNC=${VNC:-127.0.0.1:5914}
LABDIR=${LABDIR:-$ROOT/.lab-uac}
mkdir -p "$LABDIR"
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
vm() { ssh -i "$KEY" -o BatchMode=yes -o ConnectTimeout=10 "lab@$ip" "$@" | tr -d '\r'; }
api() { curl -s -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' "$@"; }
json() { python -I -c "import sys,json; d=json.load(sys.stdin); print($1)"; }
shot() { python -I "$ROOT/server/deploy/lab-vnc-shot.py" "${VNC%:*}" "${VNC#*:}" "$LABDIR/$1.png" >/dev/null 2>&1 && echo "   screenshot $LABDIR/$1.png"; }
keys() { python -I "$ROOT/server/deploy/lab-vnc-shot.py" "${VNC%:*}" "${VNC#*:}" "$LABDIR/$1.png" --keys "$2" >/dev/null 2>&1; }
tunnel_up() {
  ssh -i "$KEY" -o BatchMode=yes -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -N \
    -R "$DEV_PORT:127.0.0.1:$DEV_PORT" "lab@$ip" &
  tunnel=$!
  sleep 3
}
tunnel_down() { kill "${tunnel:-0}" 2>/dev/null; wait "${tunnel:-0}" 2>/dev/null; }
trap 'tunnel_down' EXIT
ANN_SID=""
# A program as a scheduled task: as ann in her session (`as_ann`), or as SYSTEM (`as_system`);
# `nowait` leaves it running (a prompt waits for an answer).
task() { # task <name> <principal: ann|SYSTEM> <wait|nowait> <exe> <args>
  vm "\$a = New-ScheduledTaskAction -Execute '$4' -Argument '$5';
      if ('$2' -eq 'SYSTEM') { \$p = New-ScheduledTaskPrincipal -UserId SYSTEM -LogonType ServiceAccount -RunLevel Highest }
      else { \$p = New-ScheduledTaskPrincipal -UserId ann -LogonType Interactive -RunLevel Limited };
      Register-ScheduledTask -TaskName $1 -Action \$a -Principal \$p -Force | Out-Null;
      Start-ScheduledTask -TaskName $1;
      if ('$3' -eq 'wait') { for (\$i = 0; \$i -lt 150; \$i++) { Start-Sleep 1; if ((Get-ScheduledTask $1).State -ne 'Running') { break } }; Unregister-ScheduledTask -TaskName $1 -Confirm:\$false }"
}
ann_admin() {
  vm "if (@(Get-LocalGroupMember -SID S-1-5-32-544 | Where-Object { \$_.SID.Value -eq '$ANN_SID' }).Count) { 'yes' } else { 'no' }"
}
requests() { api "$API/admin-access?device_id=$dev&limit=50"; }
latest() { requests | json "d[0]['id'] if d else ''"; }
field() { requests | json "next((r for r in d if r['id'] == '$1'), {}).get('$2')"; }
POLL='{"type":"mdm.agent_config@1","id":"default","value":{"poll_interval_secs":60}}'
publish() {
  v=$(api -d "{\"settings\":$1}" "$API/policies/$pid/versions" | json "d['version']")
  api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":$v,\"priority\":10}]}" "$API/device-groups/$gid/policies" | grep -q revision ||
    { bad "assigning policy version $v"; exit 1; }
  echo "   policy version $v"
  vm "& 'C:\\Program Files\\MyDM\\mdm-agent.exe' sync" >/dev/null 2>&1
}
setting() { echo "[{\"type\":\"desktop.temporary_admin@1\",\"id\":\"default\",\"value\":$1},$POLL]"; }
PROVIDER='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{E2CA05E5-9BF4-453E-BD0C-F9C536F14437}'
# An administrator prompt for cmd.exe, started by ann (her task waits in the prompt).
prompt_for() { # prompt_for <task name> <output file>
  vm "Remove-Item $2 -ErrorAction SilentlyContinue"
  # PowerShell's -EncodedCommand (UTF-16LE base64) keeps the quotes out of the task's argument.
  enc=$(python -I -c "import base64,sys; print(base64.b64encode(sys.argv[1].encode('utf-16-le')).decode())"     "Start-Process cmd.exe -Verb RunAs -ArgumentList '/c whoami /user /groups > $2'")
  task "$1" ann nowait powershell.exe "-NoProfile -EncodedCommand $enc"
}

echo "== setup"
gid=$(api "$API/device-groups" | json "next((g['id'] for g in d if g['name']=='Ask IT lab'), '')")
[ -n "$gid" ] || gid=$(api -d '{"name":"Ask IT lab"}' "$API/device-groups" | json "d['id']")
pid=$(api "$API/policies" | json "next((p['id'] for p in d if p['name']=='Ask IT lab'), '')")
[ -n "$pid" ] || pid=$(api -d '{"name":"Ask IT lab"}' "$API/policies" | json "d['id']")
api -X PUT -d '{"assignments":[]}' "$API/device-groups/$gid/policies" >/dev/null
token=$(api -d "{\"platform\":\"windows\",\"device_group_id\":\"$gid\"}" "$API/enrollment-tokens" | json "d['token']")
vm "Stop-Service MyDMAgent -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force 'C:\\Program Files\\MyDM','C:\\ProgramData\\mydm-lab' | Out-Null" >/dev/null
scp -q -i "$KEY" -o BatchMode=yes "$BIN/mdm-agent.exe" "lab@$ip:C:/Program Files/MyDM/mdm-agent.exe"
scp -q -i "$KEY" -o BatchMode=yes "$BIN/mdm_credprov.dll" "lab@$ip:C:/Program Files/MyDM/mdm-credprov.dll"
scp -q -i "$KEY" -o BatchMode=yes "$BIN/examples/uac_spike.exe" "lab@$ip:C:/ProgramData/mydm-lab/uac_spike.exe"
tunnel_up
vm "& 'C:\\Program Files\\MyDM\\mdm-agent.exe' enroll --server http://127.0.0.1:$DEV_PORT --token $token --allow-http --reenroll" | tail -1
vm "& 'C:\\Program Files\\MyDM\\mdm-agent.exe' install-service; Start-Service MyDMAgent" | tail -1
dev=$(api "$API/devices?device_group_id=$gid" | json "[x for x in (d.get('items', d) if isinstance(d, dict) else d) if x['status']!='retired'][-1]['id']")
[ -n "$dev" ] && ok "agent enrolled as $dev, running as MyDMAgent" || { bad "enroll"; exit 1; }
ANN_SID=$(vm "(Get-LocalUser ann).SID.Value")
session=$(vm "(query user ann | Select-Object -Skip 1 | Out-String) -replace '\\s+',' '" | awk '{for(i=1;i<=NF;i++) if ($i ~ /^[0-9]+$/) {print $i; exit}}')
[ -n "$session" ] && ok "ann ($ANN_SID) signed in, session $session" || { bad "ann is not signed in: $(vm 'query user')"; exit 1; }
[ "$(ann_admin)" = no ] && ok "ann is a standard user" || { bad "ann is an administrator"; exit 1; }

echo "== 0. no grant, no elevated token"
task spike SYSTEM wait cmd.exe "/c C:\\ProgramData\\mydm-lab\\uac_spike.exe start $ANN_SID $session C:\\Windows\\System32\\cmd.exe /c whoami > C:\\ProgramData\\mydm-lab\\spike0.txt 2>&1"
out=$(vm "Get-Content C:\\ProgramData\\mydm-lab\\spike0.txt"); echo "   $out"
echo "$out" | grep -q "start_elevated failed" && ok "S4U start refused without admin rights" || bad "spike start: $out"

echo "== 1. the tile is registered while uac_tile is on"
publish "$(setting '{"uac_tile":true,"require_reason":true,"max_minutes":120,"default_minutes":30}')"
vm "Test-Path '$PROVIDER'" | grep -q True && ok "credential provider registered" || bad "provider not registered"

echo "== 2. ann asks from the prompt"
task spike SYSTEM nowait cmd.exe "/c C:\\ProgramData\\mydm-lab\\uac_spike.exe consent > C:\\ProgramData\\mydm-lab\\spike1.txt 2>&1"
sleep 2
prompt_for prompt1 'C:\Users\Public\uac-elev1.txt'
sleep 12
vm "Get-Content C:\\ProgramData\\mydm-lab\\spike1.txt" | sed 's/^/   /' | grep -v "^   [0-9a-f]\{4\}  " | head -30
vm "Get-Content C:\\ProgramData\\mydm-lab\\spike1.txt" | grep -q 'program: \["C:\\\\WINDOWS\\\\system32\\\\cmd.exe"\|program: \["C:\\\\Windows\\\\System32\\\\cmd.exe"' && ok "the agent reads the prompt's program" || bad "prompt program not read"
shot uac-1-prompt
# The tile is selected and its reason box has the focus: type the reason, Enter asks.
keys uac-2-typed "lab ask it reason\n"
sleep 5
shot uac-3-sent
rid=""; for i in $(seq 1 12); do rid=$(latest); [ -n "$rid" ] && break; sleep 5; done
[ -n "$rid" ] && [ "$(field "$rid" status)" = pending ] && ok "request from the prompt is pending" || bad "no request: $(requests)"
via=$(requests | json "next((r for r in d if r['id'] == '$rid'), {}).get('command', {}).get('via')")
[ "$via" = uac_prompt ] && ok "marked as asked from the administrator prompt" || bad "via: $via"

echo "== 3. approve with the program's digest"
code=$(api -o /dev/null -w '%{http_code}' -d '{}' "$API/admin-access/$rid/approve")
[ "$code" = 409 ] && ok "approving without the digest is refused" || bad "approve without digest: $code"
digest=$(field "$rid" command_digest)
api -d "{\"minutes\":15,\"command_digest\":\"$digest\"}" "$API/admin-access/$rid/approve" | grep -q approved && ok "approved" || bad "approve"
vm "& 'C:\\Program Files\\MyDM\\mdm-agent.exe' sync" >/dev/null 2>&1
t=0; while [ $t -lt 120 ] && ! vm "Test-Path C:\\Users\\Public\\uac-elev1.txt" | grep -q True; do sleep 5; t=$((t + 5)); done
out=$(vm "Get-Content C:\\Users\\Public\\uac-elev1.txt -ErrorAction SilentlyContinue")
echo "$out" | grep -q "High Mandatory Level" && ok "the program ran elevated (High Mandatory Level)" || bad "not elevated: $out"
echo "$out" | grep "S-1-5-32-544" | grep -q "Enabled group" && ok "with Administrators enabled" || bad "Administrators not enabled"
echo "$out" | grep -qi "win-admin.ann" && ok "as ann" || bad "not as ann: $(echo "$out" | head -8)"
sleep 15
shot uac-4-closed
[ -z "$(vm "Get-Process consent -ErrorAction SilentlyContinue")" ] && ok "the prompt closed by itself" || bad "prompt still open"
vm "& 'C:\\Program Files\\MyDM\\mdm-agent.exe' sync" >/dev/null 2>&1
[ "$(requests | json "next((r for r in d if r['id'] == '$rid'), {}).get('command', {}).get('state')")" = done ] && ok "server: program started" || bad "server command state"

echo "== 4. a second prompt during the grant starts at once"
prompt_for prompt2 'C:\Users\Public\uac-elev2.txt'
sleep 12
shot uac-5-granted
keys uac-6-submit "\n"
t=0; while [ $t -lt 60 ] && ! vm "Test-Path C:\\Users\\Public\\uac-elev2.txt" | grep -q True; do sleep 5; t=$((t + 5)); done
sleep 10
[ -z "$(vm "Get-Process consent -ErrorAction SilentlyContinue")" ] && ok "that prompt closed by itself too" || bad "second prompt still open"
vm "Get-Content C:\\Users\\Public\\uac-elev2.txt -ErrorAction SilentlyContinue" | grep -q "High Mandatory Level" && ok "second program started elevated without a new request" || bad "second program"
# The agent reports the start (running) and then its result (done): a round or two.
t=0; while [ $t -lt 90 ]; do
  vm "& 'C:\\Program Files\\MyDM\\mdm-agent.exe' sync" >/dev/null 2>&1
  [ "$(requests | json "next((r for r in d if r['id'] == '$rid'), {}).get('launches', [{}])[0].get('state')")" = done ] && break
  sleep 10; t=$((t + 10))
done
[ $t -lt 90 ] && ok "server: recorded as a launch" || bad "launch not recorded"

echo "== 5. ann ends the grant; the setting goes"
task annend ann wait "C:\\Program Files\\MyDM\\mdm-agent.exe" "admin end"
[ "$(ann_admin)" = no ] && ok "ann out of Administrators" || bad "still admin"
publish "[$POLL]"
vm "Test-Path '$PROVIDER'" | grep -q False && ok "tile unregistered with the setting" || bad "provider still registered"

echo "== Ask IT tile: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
