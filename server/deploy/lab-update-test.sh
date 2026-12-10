#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: agent self-update and rollback on one Linux lab VM (README phase 5; contract §14).
#   sh server/deploy/lab-update-test.sh <vm name> <vm ip>
# Needs, in agent/dist: packages for BASE (installed first), GOOD (a good update) and BAD
# built with MDM_AGENT_LAB_FAIL_SYNC=1 (an agent that never syncs):
#   ARCHES=x86_64 MDM_AGENT_VERSION=<BASE> sh agent/packaging/build.sh linux       (and the same for GOOD, LIMITED)
#   ARCHES=x86_64 MDM_AGENT_VERSION=<BAD> MDM_AGENT_LAB_FAIL_SYNC=1 sh agent/packaging/build.sh linux
# e.g. BASE=0.2.0 GOOD=0.2.1 BAD=0.2.2 LIMITED=0.2.3 sh server/deploy/lab-update-test.sh mdm-rocky 192.168.243.131
# and the offline release key in .lab/release-1.json, registered and active (see server/README.md).
# The rollback step waits the agent's full 10-minute health window. Shuts the VM down at the end.
set -u
# Versions (lab builds, see above): installed first, a good update, a broken one, an OS-limited one.
BASE=${BASE:-0.1.0} GOOD=${GOOD:-0.1.1} BAD=${BAD:-0.1.2} LIMITED=${LIMITED:-}
name=${1:?usage: lab-update-test.sh <vm name> <vm ip>}
ip=${2:?usage: lab-update-test.sh <vm name> <vm ip>}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
API=${API:-http://127.0.0.1:8080/api/v1}
ADMIN=$(cat "$ROOT/.lab/admin.txt")
VMRUN=${VMRUN:-"/c/Program Files (x86)/VMware/VMware Workstation/vmrun.exe"}
VMX="E:\\VirtualMachines\\mydm-lab\\$name\\$name.vmx"
KEYTOOL=${KEYTOOL:-$ROOT/server/target/debug/mdm-keytool}
DIST="$ROOT/agent/dist"
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
vm() { ssh -i "$ROOT/.lab/vm_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "lab@$ip" "$@"; }
api() { curl -s -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' "$@"; }
json() { python3 -c "import sys,json; d=json.load(sys.stdin); print($1)"; }
upload() { # flavour version file
  curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/octet-stream' \
    --data-binary @"$3" "$API/agent-releases/desktop?package=$1&arch=x86_64&version=$2"
}
release() { # version [extra keytool args]: sign deb, rpm and static of that version and publish
  v=$1; shift
  "$KEYTOOL" release-sign --key "$ROOT/.lab/release-1.json" --tenant "$TENANT" --version "$v" --days 7 \
    --package "deb-x86_64=$DIST/mdm-agent_${v}_amd64.deb" --package "rpm-x86_64=$DIST/mdm-agent-$v-1.x86_64.rpm" \
    --package "static-x86_64=$DIST/mdm-agent-$v-x86_64" --headless-only "$@" --out "$ROOT/.lab/release-$v.json" 2>/dev/null
  printf '{"envelope":%s}' "$(cat "$ROOT/.lab/release-$v.json")" | api -o /dev/null -w '%{http_code}' -d @- "$API/agent-releases/signed"
}
version() { vm 'mdm-agent --version 2>/dev/null' | awk '{print $2}' | tr -d '\r'; }
wait_version() { # want seconds
  for i in $(seq 1 $(($2 / 10))); do [ "$(version)" = "$1" ] && return 0; sleep 10; done; return 1
}

TENANT=${TENANT:-00000000-0000-0000-0000-000000000001}
"$VMRUN" -T ws start "$VMX" nogui >/dev/null 2>&1
for i in $(seq 1 60); do vm true 2>/dev/null && break; sleep 5; done
echo "== $name ($ip): $(vm '. /etc/os-release; echo $PRETTY_NAME')"
vm 'sudo mdm-agent uninstall-service >/dev/null 2>&1; (command -v apt-get >/dev/null && sudo apt-get -y -qq purge mdm-agent) >/dev/null 2>&1; (command -v dnf >/dev/null && sudo dnf -y -q remove mdm-agent) >/dev/null 2>&1; sudo rm -rf /var/lib/mdm /usr/local/bin/mdm-agent; true'

# $BASE is the current release in the install scripts; enroll with it.
for f in deb rpm static; do
  case $f in deb) p="$DIST/mdm-agent_${BASE}_amd64.deb";; rpm) p="$DIST/mdm-agent-$BASE-1.x86_64.rpm";; static) p="$DIST/mdm-agent-$BASE-x86_64";; esac
  upload $f "$BASE-lab$(date +%s)" "$p" >/dev/null
done
gid=$(api "$API/device-groups" | json "next((g['id'] for g in d if g['name']=='Linux lab'), '')")
cmd=$(api -d "{\"platform\":\"linux\",\"device_group_id\":\"$gid\"}" "$API/enrollment/one-liners" | json "d['commands']['linux_bash']")
printf '%s\n' "$cmd" | vm 'bash -s' > /tmp/mdm-update-enroll.log 2>&1
[ "$(version)" = $BASE ] && ok "enrolled with agent $BASE" || { bad "enroll"; tail -5 /tmp/mdm-update-enroll.log; }
dev=$(vm 'sudo mdm-agent status' | sed -n 's/^device: *//p' | tr -d '\r')

# A good release: $GOOD is installed and kept.
for f in deb rpm static; do
  case $f in deb) p="$DIST/mdm-agent_${GOOD}_amd64.deb";; rpm) p="$DIST/mdm-agent-$GOOD-1.x86_64.rpm";; static) p="$DIST/mdm-agent-$GOOD-x86_64";; esac
  upload $f "$GOOD-lab$(date +%s)" "$p" >/dev/null
done
s=$(release $GOOD); [ "$s" = 201 ] || [ "$s" = 409 ] || bad "publishing release $GOOD ($s)"
vm 'sudo mdm-agent update' >/dev/null 2>&1
wait_version $GOOD 240 && ok "updated to $GOOD (signed release, package hash checked)" || bad "not updated to $GOOD (still $(version))"
for i in $(seq 1 12); do vm 'sudo cat /var/lib/mdm/update/result 2>/dev/null' | grep -q "ok $GOOD" && break; sleep 10; done
vm 'sudo cat /var/lib/mdm/update/result 2>/dev/null' | grep -q "ok $GOOD" && ok "update script confirmed the new agent synced" || bad "no health confirmation"

# A bad release: $BAD never syncs; after the health window the old binary is back.
for f in deb rpm static; do
  case $f in deb) p="$DIST/mdm-agent_${BAD}_amd64.deb";; rpm) p="$DIST/mdm-agent-$BAD-1.x86_64.rpm";; static) p="$DIST/mdm-agent-$BAD-x86_64";; esac
  upload $f "$BAD-lab$(date +%s)" "$p" >/dev/null
done
s=$(release $BAD); [ "$s" = 201 ] || [ "$s" = 409 ] || bad "publishing release $BAD ($s)"
vm 'sudo mdm-agent update' >/dev/null 2>&1
wait_version $BAD 120 && ok "$BAD installed" || bad "$BAD not installed"
echo "   waiting for the 10-minute health window to expire..."
wait_version $GOOD 900 && ok "rolled back to $GOOD after the broken $BAD never synced" || bad "no rollback (still $(version))"
vm 'sudo mdm-agent sync' >/dev/null 2>&1
api "$API/devices/$dev/reports?limit=5" | grep -q "agent_update_failed\|rolled back" && ok "rollback reported to the server" || bad "rollback not reported"
vm 'sudo mdm-agent update' >/dev/null 2>&1; sleep 20
[ "$(version)" = $GOOD ] && ok "$BAD not tried again" || bad "$BAD retried"

# An OS-limited release (LIMITED, if built): it lists only an OS version this VM doesn't have,
# so the VM stays on $GOOD (its maximum agent version for this OS).
if [ -n "$LIMITED" ]; then
  for f in deb rpm static; do
    case $f in deb) p="$DIST/mdm-agent_${LIMITED}_amd64.deb";; rpm) p="$DIST/mdm-agent-$LIMITED-1.x86_64.rpm";; static) p="$DIST/mdm-agent-$LIMITED-x86_64";; esac
    upload $f "$LIMITED-lab$(date +%s)" "$p" >/dev/null
  done
  s=$(release "$LIMITED" --os deb-x86_64=ubuntu:99.04 --os rpm-x86_64=rocky:99 --os static-x86_64=nowhere:1)
  [ "$s" = 201 ] || [ "$s" = 409 ] || bad "publishing release $LIMITED ($s)"
  vm 'sudo mdm-agent update' >/dev/null 2>&1; sleep 30
  [ "$(version)" = "$GOOD" ] && ok "release $LIMITED skipped: it doesn't support this OS version" || bad "OS-limited release installed ($(version))"
fi

# Clean up: unenroll (removes the agent).
api -d '{"type":"unenroll"}' "$API/devices/$dev/commands" >/dev/null
vm 'sudo mdm-agent sync' >/dev/null 2>&1
"$VMRUN" -T ws stop "$VMX" soft >/dev/null 2>&1
echo "== $name: $pass passed, $fail failed (VM stopped)"
[ "$fail" -eq 0 ]
