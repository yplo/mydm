#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: official third-party installers through desktop.applications@1 on the Windows lab VM.
# Uploads Notepad++ (NSIS EXE and MSI) and WinMerge (Inno Setup EXE) through
# POST /api/v1/apps/desktop, puts the suggested settings in a policy and checks on the VM that
#   1. both EXEs install silently, for all users, are detected by name prefix and version, and the
#      desktop shortcuts they add are removed; a second round runs no installer;
#   2. the Notepad++ MSI installs per machine (ALLUSERS=1) and is found by its product code;
#   3. action "remove" uninstalls the MSI.
# Runs a second agent beside the VM's own (its own --dir, enrolled over plain HTTP to a server on
# this PC through an ssh reverse tunnel), so the VM's MyDMAgent service and its state are untouched.
# Installers must be downloaded and verified first (official sites, Authenticode, GPG for Notepad++).
#
#   DL=<dir with the installers> API=http://127.0.0.1:18180/api/v1 DEV_PORT=18081 LAB=.lab \
#     AGENT=<mdm-agent.exe> sh server/deploy/lab-win-apps-test.sh [vm ip]
set -u
ip=${1:-192.168.243.132}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
LAB=${LAB:-$ROOT/.lab}
KEY=${KEY:-$ROOT/../mydm/.lab/vm_ed25519}
[ -f "$KEY" ] || KEY=$ROOT/.lab/vm_ed25519
API=${API:-http://127.0.0.1:18180/api/v1}
DEV_PORT=${DEV_PORT:-18081}
ADMIN=$(cat "$LAB/admin.txt")
: "${DL:?set DL to the directory with the installers}"
: "${AGENT:?set AGENT to the Windows mdm-agent.exe}"
NPP_EXE=${NPP_EXE:-npp.8.9.9.1.Installer.x64.exe}
NPP_MSI=${NPP_MSI:-npp.8.9.9.1.Installer.x64.msi}
WM_EXE=${WM_EXE:-WinMerge-2.16.60.2-x64-Setup.exe}
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
vm() { ssh -i "$KEY" -o BatchMode=yes -o ConnectTimeout=10 "lab@$ip" "$@"; }
# Agent commands run with the reverse tunnel open, so the VM reaches this PC's mdm-device.
agent() { ssh -i "$KEY" -o BatchMode=yes -o ConnectTimeout=10 -o ExitOnForwardFailure=yes \
  -R "$DEV_PORT:127.0.0.1:$DEV_PORT" "lab@$ip" "& C:\\mdm-apps\\mdm-agent.exe --dir C:\\mdm-apps\\state $*"; }
api() { curl -s -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' "$@"; }
json() { python -I -c "import sys,json; d=json.load(sys.stdin); print($1)"; }
upload() {
  curl -s -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/octet-stream' -H "X-Filename: $1" \
    --data-binary @"$DL/$1" "$API/apps/desktop?scope=machine&remove_desktop_shortcuts=true" | json "json.dumps(d['setting'])"
}
UNINST='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
installed() { # installed <name prefix> -> "DisplayName|DisplayVersion|key" lines
  vm "Get-ItemProperty $UNINST -ErrorAction SilentlyContinue | Where-Object { \$_.DisplayName -like '$1*' } | ForEach-Object { \$_.DisplayName + '|' + \$_.DisplayVersion + '|' + \$_.PSChildName }" | tr -d '\r'
}
desktop() { vm "Get-ChildItem C:\\Users\\Public\\Desktop -Filter *.lnk -Name" | tr -d '\r' | sort; }
publish() { # publish <settings json array>
  v=$(api -d "{\"settings\":$1}" "$API/policies/$pid/versions" | json "d['version']")
  api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":$v,\"priority\":10}]}" "$API/device-groups/$gid/policies" | grep -q revision ||
    { bad "assigning policy version $v"; exit 1; }
  echo "   policy version $v"
}

npp_exe=$(upload "$NPP_EXE") && npp_msi=$(upload "$NPP_MSI") && wm_exe=$(upload "$WM_EXE") ||
  { echo "upload failed"; exit 1; }
echo "$npp_exe" | grep -q '"install_args": \["/S"\]' && echo "$npp_exe" | grep -q '"version": "8.9.9.1"' &&
  ok "Notepad++ EXE read as NSIS 8.9.9.1 (/S)" || bad "Notepad++ EXE suggestion: $npp_exe"
echo "$wm_exe" | grep -q '/VERYSILENT' && echo "$wm_exe" | grep -q '/ALLUSERS' &&
  ok "WinMerge EXE read as Inno Setup (/VERYSILENT … /ALLUSERS)" || bad "WinMerge suggestion: $wm_exe"
# Neither installer adds a desktop shortcut by default: ask WinMerge for one, so removing it is tested.
wm_exe=$(echo "$wm_exe" | python -I -c "import sys,json; d=json.load(sys.stdin); d['install_args'].append('/MERGETASKS=desktopicon'); print(json.dumps(d))")
echo "$npp_msi" | grep -q '"product_code": "{' && echo "$npp_msi" | grep -q '"install_scope": "machine"' &&
  ok "Notepad++ MSI read with product code, all users" || bad "Notepad++ MSI suggestion: $npp_msi"

gid=$(api "$API/device-groups" | json "next((g['id'] for g in d if g['name']=='Windows apps lab'), '')")
[ -n "$gid" ] || gid=$(api -d '{"name":"Windows apps lab"}' "$API/device-groups" | json "d['id']")
pid=$(api "$API/policies" | json "next((p['id'] for p in d if p['name']=='Windows apps lab'), '')")
[ -n "$pid" ] || pid=$(api -d '{"name":"Windows apps lab"}' "$API/policies" | json "d['id']")
# Enrollment runs a first sync: start from an empty group, not the last run's policy.
api -X PUT -d '{"assignments":[]}' "$API/device-groups/$gid/policies" >/dev/null
token=$(api -d "{\"platform\":\"windows\",\"device_group_id\":\"$gid\"}" "$API/enrollment-tokens" | json "d['token']")

# Nothing of the test may be on the VM already.
[ -z "$(installed Notepad++)$(installed WinMerge)" ] && ok "VM has neither app installed" ||
  { bad "VM already has: $(installed Notepad++) $(installed WinMerge)"; exit 1; }
before=$(desktop)
vm "New-Item -ItemType Directory -Force C:\\mdm-apps | Out-Null" >/dev/null
scp -q -i "$KEY" -o BatchMode=yes "$AGENT" "lab@$ip:C:/mdm-apps/mdm-agent.exe"
agent enroll --server "http://127.0.0.1:$DEV_PORT" --token "$token" --allow-http --reenroll >/dev/null 2>&1 &&
  ok "second agent enrolled (own state dir)" || { bad "enroll"; exit 1; }

echo "== 1. Notepad++ and WinMerge EXEs"
publish "[{\"type\":\"desktop.applications@1\",\"id\":\"notepadpp\",\"value\":$npp_exe},{\"type\":\"desktop.applications@1\",\"id\":\"winmerge\",\"value\":$wm_exe}]"
out=$(agent sync 2>&1 | tr -d '\r'); echo "$out" | grep -i "applications" | sed 's/^/   /'
echo "$out" | grep -q 'winmerge\]: Applied (removed desktop shortcut WinMerge.lnk)' &&
  ok "the WinMerge desktop shortcut the installer added was removed" || bad "no shortcut removal reported"
n=$(installed Notepad++); w=$(installed WinMerge)
echo "   installed: $n / $w"
echo "$n" | grep -q '|8.9.9.1|' && ok "Notepad++ 8.9.9.1 installed" || bad "Notepad++ not installed ($n)"
echo "$w" | grep -q '|2.16.60.2|' && ok "WinMerge 2.16.60.2 installed" || bad "WinMerge not installed ($w)"
vm "Test-Path 'C:\\Program Files\\Notepad++\\notepad++.exe'" | grep -q True && ok "Notepad++ in Program Files (all users)" || bad "Notepad++ not in Program Files"
vm "Test-Path 'C:\\Program Files\\WinMerge\\WinMergeU.exe'" | grep -q True && ok "WinMerge in Program Files (all users)" || bad "WinMerge not in Program Files"
after=$(desktop)
[ "$after" = "$before" ] && ok "no new Public desktop shortcuts (before: ${before:-none})" || bad "desktop shortcuts left: $after"
out=$(agent sync 2>&1 | tr -d '\r')
echo "$out" | grep -i "notepadpp" | grep -qi compliant && echo "$out" | grep -i winmerge | grep -qi compliant &&
  ok "second round: both compliant" || { bad "second round not compliant"; echo "$out" | grep -i applications; }

echo "== 2. Notepad++ MSI, all users"
vm "Start-Process 'C:\\Program Files\\Notepad++\\uninstall.exe' -ArgumentList '/S' -Wait; Start-Sleep 5" >/dev/null 2>&1
[ -z "$(installed Notepad++)" ] && ok "Notepad++ EXE removed by its uninstaller" || bad "Notepad++ EXE still there"
publish "[{\"type\":\"desktop.applications@1\",\"id\":\"notepadpp-msi\",\"value\":$npp_msi},{\"type\":\"desktop.applications@1\",\"id\":\"winmerge\",\"value\":$wm_exe}]"
out=$(agent sync 2>&1 | tr -d '\r'); echo "$out" | grep -i "applications" | sed 's/^/   /'
code=$(echo "$npp_msi" | python -I -c "import sys,json; print(json.load(sys.stdin)['product_code'])")
m=$(installed Notepad++); echo "   installed: $m"
echo "$m" | grep -q "|$code" && ok "Notepad++ MSI registered under its product code" || bad "MSI not registered ($m)"
vm "(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData\\S-1-5-18\\Products\\*\\InstallProperties' -ErrorAction SilentlyContinue | Where-Object DisplayName -like 'Notepad++*').DisplayName" |
  grep -q Notepad && ok "MSI installed per machine (UserData\\S-1-5-18)" || bad "MSI not per machine"
[ "$(desktop)" = "$before" ] && ok "no new Public desktop shortcuts after the MSI" || bad "desktop shortcuts left: $(desktop)"

echo "== 3. remove the MSI"
rm_msi=$(echo "$npp_msi" | python -I -c "import sys,json; d=json.load(sys.stdin); d['action']='remove'; print(json.dumps(d))")
publish "[{\"type\":\"desktop.applications@1\",\"id\":\"notepadpp-msi\",\"value\":$rm_msi},{\"type\":\"desktop.applications@1\",\"id\":\"winmerge\",\"value\":$wm_exe}]"
agent sync >/dev/null 2>&1
[ -z "$(installed Notepad++)" ] && ok "action remove uninstalled the MSI" || bad "MSI still installed: $(installed Notepad++)"

echo "== cleanup"
vm "Start-Process 'C:\\Program Files\\WinMerge\\unins000.exe' -ArgumentList '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait; Start-Sleep 5" >/dev/null 2>&1
[ -z "$(installed WinMerge)" ] && ok "WinMerge removed by its uninstaller" || bad "WinMerge still installed"
vm "Remove-Item C:\\mdm-apps -Recurse -Force" >/dev/null 2>&1
vm "Test-Path C:\\mdm-apps" | grep -q False && ok "test agent and its state removed" || bad "C:\\mdm-apps left on the VM"
echo "== Windows apps: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
