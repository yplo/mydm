#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: unenroll that keeps the hardening (docs/contracts/v1.md §21) on the Windows lab VM.
# A second agent with its own state (C:\mdm-keep) enrolls against a branch test server reached over
# `ssh -R`, so the VM's own enrollment is left alone (its service is paused during the run). The
# policy sets a registry value and the screen lock (both kept) and the update source (always
# removed); the agent is unenrolled with settings=keep and keep_agent, the values are checked, then
# `restore-settings` must put the originals back.
#   API=http://127.0.0.1:18780 DEVICE_PORT=18781 ADMIN_FILE=.lab/unenroll/admin \
#   AGENT=<mdm-agent.exe> sh server/deploy/lab-win-unenroll-keep-test.sh [vm ip]
set -u
ip=${1:-192.168.243.132}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
API=${API:-http://127.0.0.1:18780}/api/v1
DEVICE_PORT=${DEVICE_PORT:-18781}
ADMIN=$(cat "${ADMIN_FILE:-$ROOT/.lab/unenroll/admin}")
KEY=${VM_KEY:-$ROOT/.lab/vm_ed25519}
[ -f "$KEY" ] || KEY="$ROOT/../mydm/.lab/vm_ed25519"
AGENT=${AGENT:?set AGENT to the mdm-agent.exe to test}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
check() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (got '$2', want '$3')"; fi; }
vm() { ssh -i "$KEY" -o BatchMode=yes -o ConnectTimeout=10 -R "18781:127.0.0.1:$DEVICE_PORT" "lab@$ip" "$@" | tr -d '\r'; }
api() { curl -s -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' "$@"; }
field() { python -c "import json,sys;d=json.load(sys.stdin);print(eval(sys.argv[1]))" "$1"; }
A='& C:\mdm-keep\mdm-agent.exe --dir C:\mdm-keep\state'
sync() { vm "$A sync" 2>&1 | tail -n 20; }
reg() { vm "(Get-ItemProperty -Path '$1' -Name '$2' -ErrorAction SilentlyContinue).'$2'"; }

TEST='HKLM:\Software\Policies\MyDMKeepTest'
SYS='HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System'
WU='HKLM:\Software\Policies\Microsoft\Windows\WindowsUpdate'

# ---- server side ----
group=$(api -d '{"name":"Keep lab '"$(date +%s)"'"}' "$API/device-groups" | field 'd["id"]')
token=$(api -d '{"platform":"windows","device_group_id":"'"$group"'"}' "$API/enrollment-tokens" | field 'd["token"]')
policy=$(api -d '{"name":"Keep lab '"$(date +%s)"'"}' "$API/policies" | field 'd["id"]')
body='{"settings":[
 {"type":"windows.registry@1","id":"keep-test","value":{"values":[{"key":"HKLM\\SOFTWARE\\Policies\\MyDMKeepTest","name":"Hardened","type":"dword","data":1}]}},
 {"type":"desktop.screen_lock@1","value":{"idle_lock_secs":300}},
 {"type":"windows.update_source@1","value":{"server_url":"http://127.0.0.1:18781"}}]}'
s=$(api -o /dev/null -w '%{http_code}' -d "$body" "$API/policies/$policy/versions"); check "policy v1 published" "$s" 201
s=$(api -o /dev/null -w '%{http_code}' -X PUT -d '{"assignments":[{"policy_id":"'"$policy"'","version":1,"priority":10}]}' "$API/device-groups/$group/policies")
check "assigned to the lab group" "$s" 200

# ---- VM: second agent, regular agent paused ----
vm 'Stop-Service MyDMAgent -ErrorAction SilentlyContinue; Remove-Item -Recurse -Force C:\mdm-keep -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force C:\mdm-keep | Out-Null' >/dev/null 2>&1
scp -q -i "$KEY" -o BatchMode=yes "$AGENT" "lab@$ip:C:/mdm-keep/mdm-agent.exe"
# A screen lock value the policy changes (the VM's own agent may already hold 300; put back at the end).
orig_lock=$(reg "$SYS" InactivityTimeoutSecs)
vm "Set-ItemProperty '$SYS' InactivityTimeoutSecs 900 -Type DWord" >/dev/null
before_lock=$(reg "$SYS" InactivityTimeoutSecs); before_wu=$(reg "$WU" WUServer)
echo "before: inactivity='$before_lock' wuserver='$before_wu'"
vm "$A enroll --server http://127.0.0.1:18781 --token $token --allow-http" 2>&1 | tail -n 2
sync
check "registry value applied" "$(reg "$TEST" Hardened)" 1
check "screen lock applied" "$(reg "$SYS" InactivityTimeoutSecs)" 300
check "update source applied" "$(reg "$WU" WUServer)" "http://127.0.0.1:18781"
device=$(vm "$A status" | sed -n 's/^device: *//p')
caps=$(api "$API/devices/$device/inventory" | field '",".join(d["sections"]["mdm"]["data"].get("capabilities",[]))')
check "agent reports the capability" "$caps" unenroll_keep_settings

# ---- unenroll, keep ----
s=$(api -o /dev/null -w '%{http_code}' -d '{"type":"unenroll","params":{"settings":"keep","keep_agent":true}}' "$API/devices/$device/commands")
check "keep unenroll queued" "$s" 201
sync
check "agent unenrolled" "$(vm "$A status" | head -n 1)" "not enrolled"
check "registry value kept" "$(reg "$TEST" Hardened)" 1
check "screen lock kept" "$(reg "$SYS" InactivityTimeoutSecs)" 300
check "update source removed anyway" "$(reg "$WU" WUServer)" "$before_wu"
vm 'Test-Path C:\mdm-keep\state\kept-settings.json' | grep -q True && ok "undo file saved" || bad "no undo file"
vm 'Test-Path C:\mdm-keep\state\state.json' | grep -q False && ok "enrollment state deleted" || bad "state still there"
detail=$(api "$API/devices/$device/commands?limit=5" | field '[c for c in d if c["type"]=="unenroll"][0]["result_detail"]')
echo "$detail" | grep -q "settings kept: " && ok "ack lists the kept settings" || bad "ack detail: $detail"
check "device retired" "$(api "$API/devices/$device" | field 'd["status"]')" retired

# ---- later, offline: restore ----
vm "$A restore-settings --list" 2>&1 | tail -n 5
vm "$A restore-settings" 2>&1 | tail -n 3
check "registry value removed again" "$(reg "$TEST" Hardened)" ""
check "screen lock back to before" "$(reg "$SYS" InactivityTimeoutSecs)" "$before_lock"
vm 'Test-Path C:\mdm-keep\state\kept-settings.json' | grep -q False && ok "undo file gone" || bad "undo file still there"

# ---- clean up ----
[ -n "$orig_lock" ] && vm "Set-ItemProperty '$SYS' InactivityTimeoutSecs $orig_lock -Type DWord" >/dev/null
vm "Remove-Item -Recurse -Force C:\mdm-keep; Remove-Item -Recurse -Force '$TEST' -ErrorAction SilentlyContinue; Start-Service MyDMAgent -ErrorAction SilentlyContinue" >/dev/null 2>&1
echo "== $pass passed, $fail failed"
[ "$fail" -eq 0 ]
