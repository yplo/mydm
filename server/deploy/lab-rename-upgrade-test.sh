#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: upgrade from an agent with the old names (mdm-agent, v26.12.2) to one with the new
# names (mydm-agent) by the old agent's own self-update, against the branch server of
# server/deploy/lab-rename-run.sh (AGENTS.md "Names on devices", docs/WINDOWS-LINUX.md
# "Upgrading from v26.12.2 or older").
#
#   sh server/deploy/lab-rename-upgrade-test.sh linux <vm name> <ip> deb|rpm good|rollback
#   sh server/deploy/lab-rename-upgrade-test.sh windows <vm name> <ip> good|rollback
#
# good:     BASE (old names, agent + desktop add-on on Linux) updates itself to GOOD (new names);
#           checks packages, files, units/services, one running agent, kept enrollment, removal.
# rollback: BASE updates to BAD (new names, built with MDM_AGENT_LAB_FAIL_SYNC=1, never syncs);
#           after the 10-minute health window the old agent's rollback must leave BASE running.
# Packages: BASE from the v26.12.2 tag in $OLD (default agent/dist/base), GOOD and BAD from this
# branch in agent/dist (BASE copied to agent/dist/base); Windows MSIs signed with .lab/codesign.p12 (the VM trusts it):
#   (tag worktree)  ARCHES=x86_64 MDM_AGENT_VERSION=26.12.2 sh agent/packaging/build.sh linux|windows
#   (this branch)   ARCHES=x86_64 MDM_AGENT_VERSION=26.12.3 sh agent/packaging/build.sh linux|windows
#                   ARCHES=x86_64 MDM_AGENT_VERSION=26.12.4 MDM_AGENT_LAB_FAIL_SYNC=1 sh agent/packaging/build.sh linux|windows
# Wipes the VM's own agent and enrolls it with the branch server; leaves the VM powered on.
set -u
os=${1:?usage: see the header}
name=${2:?usage: see the header}
ip=${3:?usage: see the header}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
LAB=$ROOT/.lab-rename
API=http://127.0.0.1:19180/api/v1
ADMIN=$(cat "$LAB/admin.txt")
KEYTOOL=${KEYTOOL:-$LAB/bin/mdm-keytool}
BASE=${BASE:-26.12.2} GOOD=${GOOD:-26.12.3} BAD=${BAD:-26.12.4}
DIST=$ROOT/agent/dist
OLD=${OLD:-$ROOT/agent/dist/base}
TENANT=00000000-0000-0000-0000-000000000001
VMRUN=${VMRUN:-"/c/Program Files (x86)/VMware/VMware Workstation/vmrun.exe"}
KEY=${KEY:-$ROOT/.lab/vm_ed25519}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
check() { # check <description> <command on the vm>
  if vm "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1"; fi
}
vm() { ssh -i "$KEY" -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "lab@$ip" "$@"; }
put() { scp -q -i "$KEY" -o BatchMode=yes "$1" "lab@$ip:$2"; }
api() { curl -s -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' "$@"; }
json() { python -c "import sys,json; d=json.load(sys.stdin); print($1)"; }
upload() { # package file version: says so only when the server refuses it
  curl -s -o "$LAB/upload.out" -w '%{http_code}' -X POST -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/octet-stream' \
    --data-binary @"$2" "$API/agent-releases/desktop?package=$1&arch=x86_64&version=$3" | grep -q '^20' ||
    echo "upload $2: $(cat "$LAB/upload.out")"
}
release() { # version package=file...: sign and publish (a version already published is kept)
  v=$1; shift
  args=""
  for p in "$@"; do args="$args --package $p"; done
  # shellcheck disable=SC2086
  "$KEYTOOL" release-sign --key "$LAB/release-1.json" --tenant "$TENANT" --version "$v" --days 7 $args \
    --out "$LAB/release-$v-$os.json" >/dev/null 2>&1 || { echo "release-sign $v failed"; return 1; }
  printf '{"envelope":%s}' "$(cat "$LAB/release-$v-$os.json")" | api -o /dev/null -w '%{http_code}\n' -d @- "$API/agent-releases/signed"
}
token() {
  api -d "{\"platform\":\"$1\"}" "$API/enrollment-tokens" | json "d['token']"
}
wait_for() { # seconds <command on the vm>
  for _ in $(seq 1 $(($1 / 10))); do vm "$2" >/dev/null 2>&1 && return 0; sleep 10; done
  return 1
}

"$VMRUN" -T ws start "C:\\VirtualMachines\\mydm-lab\\$name\\$name.vmx" nogui >/dev/null 2>&1
for _ in $(seq 1 60); do vm true 2>/dev/null && break; sleep 5; done
# The VM reaches the branch server's device API on its own 127.0.0.1:19181.
ssh -i "$KEY" -o BatchMode=yes -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -N -R 19181:127.0.0.1:19181 "lab@$ip" &
tunnel=$!
trap 'kill $tunnel 2>/dev/null' EXIT
sleep 3
kill -0 $tunnel 2>/dev/null || { echo "no tunnel"; exit 1; }

linux() {
  kind=$1 mode=$2
  echo "== $name ($ip, $kind, $mode): $(vm '. /etc/os-release; echo $PRETTY_NAME')"
  case $kind in
    deb) b="$OLD/mdm-agent_${BASE}_amd64.deb"; bd="$OLD/mdm-agent-desktop_${BASE}_amd64.deb"
         g="$DIST/mydm-agent_${GOOD}_amd64.deb"; gd="$DIST/mydm-agent-desktop_${GOOD}_amd64.deb"
         x="$DIST/mydm-agent_${BAD}_amd64.deb"; xd="$DIST/mydm-agent-desktop_${BAD}_amd64.deb"
         installed() { echo "dpkg-query -W -f='\${Status}' $1 2>/dev/null | grep -q ' installed'"; } ;;
    rpm) b="$OLD/mdm-agent-$BASE-1.x86_64.rpm"; bd="$OLD/mdm-agent-desktop-$BASE-1.x86_64.rpm"
         g="$DIST/mydm-agent-$GOOD-1.x86_64.rpm"; gd="$DIST/mydm-agent-desktop-$GOOD-1.x86_64.rpm"
         x="$DIST/mydm-agent-$BAD-1.x86_64.rpm"; xd="$DIST/mydm-agent-desktop-$BAD-1.x86_64.rpm"
         installed() { echo "rpm -q $1"; } ;;
  esac
  # Wipe whatever agent the VM had (old or new names), then BASE with the desktop add-on.
  vm 'for a in mydm-agent mdm-agent; do sudo $a uninstall-service; done; for p in mydm-agent-desktop mdm-agent-desktop mydm-agent mdm-agent; do (command -v apt-get && sudo apt-get -y -qq purge $p); (command -v dnf && sudo dnf -y -q remove $p); done; sudo rm -rf /var/lib/mdm /var/lib/mydm /var/log/mdm /var/log/mydm /usr/local/bin/mdm-agent /usr/local/bin/mydm-agent /etc/systemd/system/mdm-agent.service /etc/systemd/system/mydm-agent.service; sudo systemctl daemon-reload; true' >/dev/null 2>&1
  put "$b" /tmp/base.$kind && put "$bd" /tmp/base-desktop.$kind
  # Right after boot the package database may be busy (unattended upgrades): retry.
  if [ "$kind" = deb ]; then inst='sudo apt-get install -y -qq /tmp/base.deb /tmp/base-desktop.deb'
  else inst='sudo dnf install -y -q /tmp/base.rpm /tmp/base-desktop.rpm'; fi
  for _ in $(seq 1 30); do vm "$inst" >/dev/null 2>&1 && break; sleep 10; done
  wait_for 60 "systemctl is-active -q mdm-agent.service"
  check "BASE $BASE installed as mdm-agent and mdm-agent-desktop" "$(installed mdm-agent) && $(installed mdm-agent-desktop) && systemctl is-active -q mdm-agent.service"
  # Publish what the agent will update to before it enrolls: it checks for releases at once.
  if [ "$mode" = rollback ]; then
      upload "$kind" "$x" "$BAD"; upload "$kind-desktop" "$xd" "$BAD"
      echo "release $BAD: $(release "$BAD" "$kind-x86_64=$x" "$kind-desktop-x86_64=$xd")"
  fi
  vm "sudo mdm-agent enroll --server http://127.0.0.1:19181 --token $(token linux) --allow-http" >/dev/null 2>&1
  vm 'sudo mdm-agent sync' >/dev/null 2>&1
  dev=$(vm 'sudo mdm-agent status' 2>/dev/null | sed -n 's/^device: *//p' | tr -d '\r')
  [ -n "$dev" ] && ok "enrolled ($dev)" || bad "enroll"

  if [ "$mode" = good ]; then
    for p in "$kind=$g" "$kind-desktop=$gd"; do upload "${p%%=*}" "${p#*=}" "$GOOD"; done
    echo "release $GOOD: $(release "$GOOD" "$kind-x86_64=$g" "$kind-desktop-x86_64=$gd")"
    vm 'sudo mdm-agent update' >/dev/null 2>&1
    wait_for 600 "grep -q 'ok $GOOD' /var/lib/mdm/update/result 2>/dev/null || sudo grep -q 'ok $GOOD' /var/lib/mdm/update/result" &&
      ok "the old agent's update script confirmed $GOOD synced" || { bad "no confirmation of $GOOD"; vm 'sudo tail -5 /var/lib/mdm/update/update.log'; }
    check "packages are mydm-agent and mydm-agent-desktop" "$(installed mydm-agent) && $(installed mydm-agent-desktop)"
    check "mdm-agent and mdm-agent-desktop are gone" "! { $(installed mdm-agent); } && ! { $(installed mdm-agent-desktop); }"
    check "/usr/bin/mydm-agent is $GOOD" "/usr/bin/mydm-agent --version | grep -q ' $GOOD'"
    check "/usr/bin/mdm-agent is a link to mydm-agent" "test \"\$(readlink /usr/bin/mdm-agent)\" = mydm-agent"
    check "tray is /usr/bin/mydm-tray, autostart mydm-tray.desktop" "test -x /usr/bin/mydm-tray && test ! -e /usr/bin/mdm-tray && test -f /etc/xdg/autostart/mydm-tray.desktop && test ! -e /etc/xdg/autostart/mdm-tray.desktop"
    check "mydm-agent.service active and enabled" "systemctl is-active -q mydm-agent.service && systemctl is-enabled -q mydm-agent.service"
    check "mdm-agent.service removed" "test ! -e /etc/systemd/system/mdm-agent.service && ! systemctl is-active -q mdm-agent.service"
    check "state moved to /var/lib/mydm, /var/lib/mdm links to it" "sudo test -f /var/lib/mydm/state.json && test -L /var/lib/mdm && test \"\$(readlink /var/lib/mdm)\" = /var/lib/mydm"
    check "logs moved to /var/log/mydm, /var/log/mdm links to it" "test -d /var/log/mydm && test ! -L /var/log/mydm && test -L /var/log/mdm"
    check "exactly one agent running, the new binary" "test \$(ps -C mydm-agent,mdm-agent -o pid= | wc -l) = 1 && sudo readlink /proc/\$(systemctl show -p MainPID --value mydm-agent.service)/exe | grep -q /usr/bin/mydm-agent"
    check "same enrollment ($dev) and a sync works" "sudo mydm-agent status | grep -q '$dev' && sudo mydm-agent sync"
    # Removal under the new names leaves nothing behind.
    if [ "$kind" = deb ]; then vm 'sudo apt-get -y -qq purge mydm-agent-desktop mydm-agent' >/dev/null 2>&1
    else vm 'sudo dnf -y -q remove mydm-agent-desktop mydm-agent' >/dev/null 2>&1; fi
    check "removal takes the service, the binaries and the link" "test ! -e /usr/bin/mydm-agent && test ! -e /usr/bin/mdm-agent && test ! -e /etc/systemd/system/mydm-agent.service && test -z \"\$(ps -C mydm-agent,mdm-agent -o pid=)\""
  else
    vm 'sudo mdm-agent update' >/dev/null 2>&1
    wait_for 300 "/usr/bin/mydm-agent --version | grep -q ' $BAD'" && ok "$BAD installed (new names)" || bad "$BAD not installed"
    echo "   waiting for the old agent's 10-minute health window..."
    wait_for 960 "sudo grep -q 'rolled-back $BAD' /var/lib/mdm/update/result" && ok "the old script rolled $BAD back" || bad "no rollback result"
    # The new binary hands the service over to the restored old one (names::hand_over_after_rollback).
    wait_for 120 "sudo readlink /proc/\$(systemctl show -p MainPID --value mydm-agent.service)/exe | grep -q /usr/bin/mdm-agent" &&
      ok "the service runs the restored old agent" || bad "service still runs $(vm 'sudo readlink /proc/$(systemctl show -p MainPID --value mydm-agent.service)/exe')"
    check "/usr/bin/mdm-agent is $BASE again" "/usr/bin/mdm-agent --version | grep -q ' $BASE'"
    check "exactly one agent running" "test \$(ps -C mydm-agent,mdm-agent -o pid= | wc -l) = 1"
    check "the old agent syncs with the same enrollment" "sudo /usr/bin/mdm-agent sync && sudo /usr/bin/mdm-agent status | grep -q '$dev'"
    check "after the rollback, state still in /var/lib/mydm, /var/lib/mdm links to it" "sudo test -f /var/lib/mydm/state.json && test -L /var/lib/mdm && test \"\$(readlink /var/lib/mdm)\" = /var/lib/mydm"
    check "after the rollback, logs still in to /var/log/mydm, /var/log/mdm links to it" "test -d /var/log/mydm && test ! -L /var/log/mydm && test -L /var/log/mdm"
  fi
}

windows() {
  mode=$1
  A='& "C:\Program Files\MyDM\mydm-agent.exe"'
  O='& "C:\Program Files\MyDM\mdm-agent.exe"'
  echo "== $name ($ip, msi, $mode)"
  # Remove every MyDM Agent MSI and the state, then install BASE.
  vm '$c = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*" -ErrorAction SilentlyContinue | Where-Object DisplayName -eq "MyDM Agent" | ForEach-Object { $_.PSChildName }; foreach ($x in $c) { Start-Process msiexec.exe -ArgumentList "/x",$x,"/qn","/norestart" -Wait }; foreach ($d in "C:\ProgramData\MDM","C:\ProgramData\MyDM") { $i = Get-Item $d -Force -ErrorAction SilentlyContinue; if ($i.LinkType) { $i.Delete() } elseif ($i) { Remove-Item $d -Recurse -Force } }' >/dev/null 2>&1
  put "$OLD/mdm-agent-$BASE-x86_64.msi" "C:/Users/lab/base.msi"
  vm 'Start-Process msiexec.exe -ArgumentList "/i","C:\Users\lab\base.msi","/qn","/norestart" -Wait' >/dev/null 2>&1
  check "BASE $BASE installed (mdm-agent.exe, MyDMAgent running)" "if ((Test-Path 'C:\Program Files\MyDM\mdm-agent.exe') -and (Get-Service MyDMAgent).Status -eq 'Running') { exit 0 } else { exit 1 }"
  if [ "$mode" = good ]; then v=$GOOD; f="$DIST/mydm-agent-$GOOD-x86_64.msi"; else v=$BAD; f="$DIST/mydm-agent-$BAD-x86_64.msi"; fi
  upload msi "$f" "$v"
  echo "release $v: $(release "$v" "msi-x86_64=$f")"
  vm "$O enroll --server http://127.0.0.1:19181 --token $(token windows) --allow-http" >/dev/null 2>&1
  vm "$O sync" >/dev/null 2>&1
  dev=$(vm "$O status" 2>/dev/null | sed -n 's/^device: *//p' | tr -d '\r')
  [ -n "$dev" ] && ok "enrolled ($dev)" || bad "enroll"
  vm "$O update" >/dev/null 2>&1
  if [ "$mode" = good ]; then
    wait_for 600 "if ((Get-Content C:\ProgramData\MDM\update\result -ErrorAction SilentlyContinue) -match 'ok $GOOD') { exit 0 } else { exit 1 }" &&
      ok "the old agent's update script confirmed $GOOD synced" || { bad "no confirmation of $GOOD"; vm 'Get-Content C:\ProgramData\MDM\update\update.log -Tail 5'; }
    check "mydm-agent.exe is $GOOD, mdm-agent.exe gone" "if ((($A --version) -match ' $GOOD') -and -not (Test-Path 'C:\Program Files\MyDM\mdm-agent.exe')) { exit 0 } else { exit 1 }"
    check "tray and tile renamed" "if ((Test-Path 'C:\Program Files\MyDM\mydm-tray.exe') -and -not (Test-Path 'C:\Program Files\MyDM\mdm-tray.exe') -and -not (Test-Path 'C:\Program Files\MyDM\mdm-credprov.dll')) { exit 0 } else { exit 1 }"
    check "tray starts at sign-in from mydm-tray.exe" "if ((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run').'MyDM Tray' -match 'mydm-tray.exe') { exit 0 } else { exit 1 }"
    check "service MyDMAgent runs mydm-agent.exe" "if ((Get-CimInstance Win32_Service -Filter \"Name='MyDMAgent'\").PathName -match 'mydm-agent.exe' -and (Get-Service MyDMAgent).Status -eq 'Running') { exit 0 } else { exit 1 }"
    check "one MSI registration, version $GOOD" "\$r = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' | Where-Object DisplayName -eq 'MyDM Agent'); if (\$r.Count -eq 1 -and \$r[0].DisplayVersion -eq '$GOOD') { exit 0 } else { exit 1 }"
    check "same enrollment ($dev) and a sync works" "$A sync | Out-Null; if (($A status) -match '$dev') { exit 0 } else { exit 1 }"
    # The folder moves at a service start; the start during the update may find a file open (the
    # older agent's update script is still running), and the move then waits for the next start.
    if vm "if ((Test-Path 'C:\\ProgramData\\MyDM\\state.json') -and ((Get-Item 'C:\\ProgramData\\MDM' -Force).LinkType -eq 'Junction')) { exit 0 } else { exit 1 }" >/dev/null 2>&1; then echo "   state folder moved during the update"
    else
      echo "   state folder not moved during the update: $(vm 'Select-String -Path C:\\ProgramData\\MDM\\agent.log -Pattern \"move\" | Select-Object -Last 2 | ForEach-Object Line')"
      vm 'Restart-Service MyDMAgent' >/dev/null 2>&1
    fi
    check "state in C:\\ProgramData\\MyDM (at the latest after a service restart), MDM is a junction to it" "if ((Test-Path 'C:\\ProgramData\\MyDM\\state.json') -and ((Get-Item 'C:\\ProgramData\\MDM' -Force).LinkType -eq 'Junction')) { exit 0 } else { exit 1 }"
    check "the agent syncs from the moved folder" "$A sync | Out-Null; if (($A status) -match '$dev') { exit 0 } else { exit 1 }"
  else
    wait_for 300 "if (($A --version) -match ' $BAD') { exit 0 } else { exit 1 }" && ok "$BAD installed (new names)" || bad "$BAD not installed"
    echo "   waiting for the old agent's 10-minute health window..."
    wait_for 960 "if ((Get-Content C:\ProgramData\MDM\update\result -ErrorAction SilentlyContinue) -match 'rolled-back $BAD') { exit 0 } else { exit 1 }" &&
      ok "the old script rolled $BAD back" || bad "no rollback result"
    wait_for 180 "if ((Get-CimInstance Win32_Service -Filter \"Name='MyDMAgent'\").PathName -match '\\\\mdm-agent.exe' -and (Get-Service MyDMAgent).Status -eq 'Running') { exit 0 } else { exit 1 }" &&
      ok "the service runs the restored old agent" || bad "service: $(vm "(Get-CimInstance Win32_Service -Filter \"Name='MyDMAgent'\").PathName")"
    check "mdm-agent.exe is $BASE" "if (($O --version) -match ' $BASE') { exit 0 } else { exit 1 }"
    check "the old agent syncs with the same enrollment" "$O sync | Out-Null; if (($O status) -match '$dev') { exit 0 } else { exit 1 }"
    check "after the rollback, state still in C:\\ProgramData\\MyDM, MDM is a junction to it" "if ((Test-Path 'C:\\ProgramData\\MyDM\\state.json') -and ((Get-Item 'C:\\ProgramData\\MDM' -Force).LinkType -eq 'Junction')) { exit 0 } else { exit 1 }"
  fi
}

case $os in
  linux) linux "${4:?deb|rpm}" "${5:?good|rollback}" ;;
  windows) windows "${4:?good|rollback}" ;;
  *) echo "usage: see the header" >&2; exit 2 ;;
esac
echo "== $os $name: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
