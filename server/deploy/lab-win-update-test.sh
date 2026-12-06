#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: agent self-update and rollback on the Windows lab VM (contract §14), like
# lab-update-test.sh for Linux. Needs the agent exe and a signed MSI in agent/dist for BASE, GOOD
# and BAD (BAD built with MDM_AGENT_LAB_FAIL_SYNC=1), e.g.
#   MDM_AGENT_VERSION=0.2.11 cargo build --release -p mdm-agent   (copy to agent/dist/mdm-agent-0.2.11-x86_64.exe)
#   MDM_AGENT_VERSION=0.2.11 SIGN_P12=… sh agent/packaging/build.sh msi agent/dist/mdm-agent-0.2.11-x86_64.exe
# Release versions are unique per tenant: use Windows-only versions when Linux releases took others.
# The VM must be enrolled (any older agent) in the Windows lab group. Leaves it enrolled on GOOD.
#   BASE=0.2.10 GOOD=0.2.11 BAD=0.2.12 sh server/deploy/lab-win-update-test.sh [vm ip]
set -u
ip=${1:-192.168.243.132}
BASE=${BASE:-0.2.10} GOOD=${GOOD:-0.2.11} BAD=${BAD:-0.2.12}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
API=${API:-http://127.0.0.1:8080/api/v1}
ADMIN=$(cat "$ROOT/.lab/admin.txt")
KEYTOOL=${KEYTOOL:-$ROOT/server/target/debug/mdm-keytool}
TENANT=${TENANT:-00000000-0000-0000-0000-000000000001}
DIST="$ROOT/agent/dist"
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
vm() { ssh -i "$ROOT/.lab/vm_ed25519" -o BatchMode=yes -o ConnectTimeout=10 "lab@$ip" "$@"; }
api() { curl -s -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' "$@"; }
upload() { curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/octet-stream' \
  --data-binary @"$DIST/mdm-agent-$1-x86_64.msi" "$API/agent-releases/desktop?package=msi&arch=x86_64&version=$1-lab$(date +%s)"; }
release() {
  "$KEYTOOL" release-sign --key "$ROOT/.lab/release-1.json" --tenant "$TENANT" --version "$1" --days 7 \
    --package "msi-x86_64=$DIST/mdm-agent-$1-x86_64.msi" --os msi-x86_64=windows:19045 --out "$ROOT/.lab/release-win-$1.json" 2>/dev/null
  printf '{"envelope":%s}' "$(cat "$ROOT/.lab/release-win-$1.json")" | api -o /dev/null -w '%{http_code}' -d @- "$API/agent-releases/signed"
}
A='& "C:\Program Files\MyDM\mydm-agent.exe"'
version() { vm "$A --version" 2>/dev/null | awk '{print $2}' | tr -d '\r'; }
wait_version() { for i in $(seq 1 $(($2 / 10))); do [ "$(version)" = "$1" ] && return 0; sleep 10; done; return 1; }

# Start from BASE: its exe is put in place by hand (the agent on the VM may predate self-update).
scp -q -i "$ROOT/.lab/vm_ed25519" -o BatchMode=yes "$DIST/mdm-agent-$BASE-x86_64.exe" "lab@$ip:C:/Users/lab/mdm-agent-base.exe"
vm 'Stop-Service MyDMAgent; Get-Process mydm-agent, mdm-agent -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 2; Copy-Item C:\Users\lab\mdm-agent-base.exe "C:\Program Files\MyDM\mydm-agent.exe" -Force; Remove-Item C:\ProgramData\MDM\update -Recurse -Force -ErrorAction SilentlyContinue; Start-Service MyDMAgent' >/dev/null 2>&1
[ "$(version)" = "$BASE" ] && ok "running $BASE" || bad "base agent not in place ($(version))"

upload "$GOOD" >/dev/null
s=$(release "$GOOD"); echo "release $GOOD: $s"
vm "$A update" >/dev/null 2>&1
wait_version "$GOOD" 300 && ok "updated to $GOOD through the MSI" || bad "not updated to $GOOD (still $(version))"
for i in $(seq 1 12); do vm 'Get-Content C:\ProgramData\MDM\update\result -ErrorAction SilentlyContinue' | grep -q "ok $GOOD" && break; sleep 10; done
vm 'Get-Content C:\ProgramData\MDM\update\result -ErrorAction SilentlyContinue' | grep -q "ok $GOOD" && ok "update script confirmed $GOOD synced" || bad "no health confirmation"

upload "$BAD" >/dev/null
s=$(release "$BAD"); echo "release $BAD: $s"
vm "$A update" >/dev/null 2>&1
wait_version "$BAD" 300 && ok "$BAD installed" || bad "$BAD not installed"
echo "   waiting for the 10-minute health window to expire..."
wait_version "$GOOD" 900 && ok "rolled back to $GOOD" || bad "no rollback (still $(version))"
vm "$A sync" >/dev/null 2>&1
vm 'Get-Content C:\ProgramData\MDM\update\update.log -Tail 4' 2>/dev/null
echo "== Windows: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
