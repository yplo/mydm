#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: Administrative Templates and Security settings on the Windows lab VM (docs/contracts/v1.md
# §16). Runs a second agent with its own state (C:\mdm-gpo) against a separate test server reached
# over `ssh -R`, so the VM's regular enrollment is left alone (its service is paused during the run
# so the two agents don't run gpupdate and secedit at the same time). Templates must be imported
# into that server first (server/deploy/admx-import.py).
#   API=http://127.0.0.1:8188 DEVICE_PORT=8189 ADMIN_FILE=.lab/gpo/admin \
#   AGENT=<release mdm-agent.exe> sh server/deploy/lab-win-gpo-test.sh [vm ip]
set -u
ip=${1:-192.168.243.132}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
API=${API:-http://127.0.0.1:8188}/api/v1
DEVICE_PORT=${DEVICE_PORT:-8189}
ADMIN=$(cat "${ADMIN_FILE:-$ROOT/.lab/gpo/admin}")
KEY=${VM_KEY:-$ROOT/.lab/vm_ed25519}
[ -f "$KEY" ] || KEY="$ROOT/../mydm/.lab/vm_ed25519"
AGENT=${AGENT:?set AGENT to the mdm-agent.exe to test}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
check() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (got '$2', want '$3')"; fi; }
vm() { ssh -i "$KEY" -o BatchMode=yes -o ConnectTimeout=10 -R "18189:127.0.0.1:$DEVICE_PORT" "lab@$ip" "$@" | tr -d '\r'; }
api() { curl -s -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' "$@"; }
field() { python -c "import json,sys;d=json.load(sys.stdin);print(eval(sys.argv[1]))" "$1"; }
A='& C:\mdm-gpo\mdm-agent.exe --dir C:\mdm-gpo\state'
sync() { vm "$A sync" 2>&1 | tail -n 30; }
reg() { vm "(Get-ItemProperty -Path '$1' -Name '$2' -ErrorAction SilentlyContinue).'$2'"; }
audit_logoff() { vm 'auditpol /backup /file:C:\mdm-gpo\ap.csv | Out-Null; (Import-Csv C:\mdm-gpo\ap.csv | Where-Object { $_."Subcategory GUID" -eq "{0CCE9216-69AE-11D9-BED3-505054503030}" })."Setting Value"; Remove-Item C:\mdm-gpo\ap.csv'; }
right_tz() { vm 'secedit /export /cfg C:\mdm-gpo\x.inf /areas USER_RIGHTS /quiet | Out-Null; (Get-Content C:\mdm-gpo\x.inf | Select-String "^SeTimeZonePrivilege").Line; Remove-Item C:\mdm-gpo\x.inf'; }
guest() { vm '(Get-LocalUser | Where-Object { $_.SID -like "S-1-5-21-*-501" }).Name'; }

CAM='HKLM:\Software\Policies\Microsoft\Windows\Personalization'
INACT='HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System'

# ---- server side: group, token, policy v1 ----
group=$(api -d '{"name":"GPO lab '"$(date +%s)"'"}' "$API/device-groups" | field 'd["id"]')
token=$(api -d '{"platform":"windows","device_group_id":"'"$group"'"}' "$API/enrollment-tokens" | field 'd["token"]')
policy=$(api -d '{"name":"GPO lab '"$(date +%s)"'"}' "$API/policies" | field 'd["id"]')
s=$(api -o /dev/null -w '%{http_code}' -d @"$ROOT/server/deploy/lab-win-gpo-policy.json" "$API/policies/$policy/versions"); check "policy v1 published" "$s" 201
s=$(api -o /dev/null -w '%{http_code}' -X PUT -d '{"assignments":[{"policy_id":"'"$policy"'","version":1,"priority":10}]}' "$API/device-groups/$group/policies")
check "assigned to the lab group" "$s" 200

# ---- VM: second agent, regular agent paused ----
vm 'Stop-Service MyDMAgent; New-Item -ItemType Directory -Force C:\mdm-gpo | Out-Null' >/dev/null 2>&1
scp -q -i "$KEY" -o BatchMode=yes "$AGENT" "lab@$ip:C:/mdm-gpo/mdm-agent.exe"
# A value the Disabled policy must remove.
vm "New-Item -Force '$CAM' | Out-Null; Set-ItemProperty '$CAM' NoChangingLockScreen 1 -Type DWord" >/dev/null
before_audit=$(audit_logoff); before_tz=$(right_tz); before_guest=$(guest); before_inact=$(reg "$INACT" InactivityTimeoutSecs)
echo "before: audit=$before_audit tz='$before_tz' guest=$before_guest inactivity='$before_inact'"
vm "$A enroll --server http://127.0.0.1:18189 --token $token --allow-http" 2>&1 | tail -n 2
sync

echo "== applied"
check "lock screen camera policy (HKLM)" "$(reg "$CAM" NoLockScreenCamera)" 1
check "Disabled policy removed its value" "$(reg "$CAM" NoChangingLockScreen)" ""
vm 'gpupdate /target:user /force' >/dev/null 2>&1
check "user policy: screen saver timeout (HKCU)" "$(reg 'HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop' ScreenSaveTimeOut)" 600
vm 'gpresult /scope computer /v' 2>/dev/null | grep -qi 'NoLockScreenCamera' && ok "gpresult lists the computer policy" || bad "gpresult doesn't list NoLockScreenCamera"
check "audit Logoff: success and failure" "$(audit_logoff)" 3
check "user right: change the time zone" "$(right_tz)" 'SeTimeZonePrivilege = *S-1-5-19,*S-1-5-32-544'
check "security option: machine inactivity limit" "$(reg "$INACT" InactivityTimeoutSecs)" 900
check "Guest account renamed" "$(guest)" LabGuest
out=$(sync); echo "$out" | grep -qiE 'admin_templates.*(compliant)' && ok "second round: templates compliant" || { bad "templates not compliant"; echo "$out"; }
echo "$out" | grep -qiE 'security_policy.*(compliant)' && ok "second round: security compliant" || bad "security not compliant"

echo "== drift"
vm "Set-ItemProperty '$CAM' NoLockScreenCamera 0" >/dev/null
vm 'auditpol /set /subcategory:"{0CCE9216-69AE-11D9-BED3-505054503030}" /failure:disable' >/dev/null
sync >/dev/null
check "registry change put back" "$(reg "$CAM" NoLockScreenCamera)" 1
check "audit change put back" "$(audit_logoff)" 3

echo "== dropped"
s=$(api -o /dev/null -w '%{http_code}' -d '{"settings":[]}' "$API/policies/$policy/versions"); check "policy v2 (without them) published" "$s" 201
api -o /dev/null -X PUT -d '{"assignments":[{"policy_id":"'"$policy"'","version":2,"priority":10}]}' "$API/device-groups/$group/policies"
sync >/dev/null
check "camera policy gone" "$(reg "$CAM" NoLockScreenCamera)" ""
check "audit back" "$(audit_logoff)" "$before_audit"
check "user right back" "$(right_tz)" "$before_tz"
check "security option back" "$(reg "$INACT" InactivityTimeoutSecs)" "$before_inact"
check "Guest name back" "$(guest)" "$before_guest"
vm 'gpupdate /target:user /force' >/dev/null 2>&1
echo "   user value after removal: '$(reg 'HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop' ScreenSaveTimeOut)'"

# ---- clean up: test agent away, regular agent back ----
vm 'Remove-Item -Recurse -Force C:\mdm-gpo; Start-Service MyDMAgent; (Get-Service MyDMAgent).Status' 2>&1 | tail -n 1
echo "== Windows group policy: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
