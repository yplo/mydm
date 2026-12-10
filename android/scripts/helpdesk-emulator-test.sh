#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: mdm.helpdesk@1 on the emulator (the status screen's Help card).
# Wipes and boots the AVD headless, makes the agent device owner, publishes helpdesk details and an
# mdm.agent_ui@1 support contact, enrolls, and checks that the setting is reported compliant, that the
# Help card shows the name, phone, email, website and hours (not the support contact), and that tapping
# the phone number opens the dialler; then publishes a version without mdm.helpdesk@1 and checks the
# card falls back to the support contact.
#
#   API=http://127.0.0.1:8080 DEVICE_URL=http://10.0.2.2:8081 ADMIN=<token> [SHOTS=<dir>] \
#     APK=<offline debug APK> sh android/scripts/helpdesk-emulator-test.sh
#
# Always targets $SERIAL: a real phone may be attached too.
set -u
AVD=${AVD:-mdm35}
SDK=${ANDROID_SDK:-$HOME/AppData/Local/Android/Sdk}
ADB=${ADB:-$SDK/platform-tools/adb.exe}
EMU=${EMU:-$SDK/emulator/emulator.exe}
SERIAL=${SERIAL:-emulator-5554}
API=${API:-http://127.0.0.1:8080}/api/v1
DEVICE_URL=${DEVICE_URL:-http://10.0.2.2:8081}
APK=${APK:-android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk}
: "${ADMIN:?set ADMIN to the admin token of the test server}"
SHOTS=${SHOTS:-}
PKG=net.yplo.mydm.agent
. "$(dirname "$0")/ui.sh"
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
adb_() { MSYS_NO_PATHCONV=1 "$ADB" -s "$SERIAL" "$@"; }
api() { curl -fsS -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' "$@"; }
py() { python -c "import sys,json; d=json.load(sys.stdin); $1"; }
sync_now() { adb_ shell am broadcast -n "$PKG/.sync.SyncNowReceiver" >/dev/null 2>&1; }
shot() { [ -n "$SHOTS" ] && mkdir -p "$SHOTS" && adb_ exec-out screencap -p > "$SHOTS/$1" && echo "screenshot $1"; }
status() { adb_ shell am start -S -n "$PKG/.ui.StatusActivity" >/dev/null 2>&1; sleep 4; }
# Scrolls the status screen until $1 is on screen (the Help card is near the bottom).
find_text() {
  for i in 1 2 3 4 5 6; do
    ui_has "$1" && return 0
    adb_ shell input swipe 540 1700 540 500 300
    sleep 1
  done
  return 1
}
focus() { adb_ shell dumpsys activity activities 2>/dev/null | tr -d '\r' | grep -m1 -E 'mResumedActivity|topResumedActivity'; }

echo "== fresh emulator ($AVD)"
adb_ emu kill >/dev/null 2>&1 || true
sleep 3
"$EMU" -avd "$AVD" -no-window -no-audio -no-snapshot -no-boot-anim -gpu swiftshader_indirect -wipe-data >/dev/null 2>&1 &
sleep 10
adb_ wait-for-device
for i in $(seq 1 150); do
  [ "$(adb_ shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ] && break
  sleep 3
done
adb_ install -r "$APK" >/dev/null && adb_ shell dpm set-device-owner "$PKG/.AdminReceiver" >/dev/null && ok "agent installed as device owner" || bad "device owner"

echo "== policy"
run=$(date +%s)
HD='{"name":"Lab Service Desk","phone":"+65 6123 4567 ext 89","email":"help@example.com","website":"https://help.example.com","hours":"Mon-Fri 8:00-18:00"}'
UI='{"support_contact":"Fallback contact 4357"}'
gid=$(api -d "{\"name\":\"helpdesk-android-$run\"}" "$API/device-groups" | py "print(d['id'])")
pid=$(api -d "{\"name\":\"Helpdesk $run\"}" "$API/policies" | py "print(d['id'])")
v=$(api -d "{\"settings\":[{\"type\":\"mdm.helpdesk@1\",\"id\":\"default\",\"value\":$HD},{\"type\":\"mdm.agent_ui@1\",\"id\":\"default\",\"value\":$UI}]}" "$API/policies/$pid/versions" | py "print(d['version'])")
[ "$v" = 1 ] && ok "published v1" || bad "publish"
api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":1,\"priority\":10}]}" "$API/device-groups/$gid/policies" >/dev/null
tok=$(api -d "{\"platform\":\"android\",\"device_group_id\":\"$gid\"}" "$API/enrollment-tokens" | py "print(d['token'])")
adb_ shell am start -n "$PKG/.provisioning.AdbEnrollActivity" --es server_url "$DEVICE_URL" --es enroll_token "$tok" >/dev/null

dev=""
state() { api "$API/devices/$dev/reports" | py "r=d[0] if isinstance(d,list) else d['items'][0]; print(' '.join(s['type']+'='+s['state'] for s in r['settings']))"; }
for i in $(seq 1 60); do
  dev=$(api "$API/devices?device_group_id=$gid" | py "i=d['items'] if isinstance(d,dict) else d; print(i[0]['id'] if i else '')" 2>/dev/null)
  [ -n "$dev" ] && state 2>/dev/null | grep -q 'mdm.helpdesk@1=' && break
  sleep 3
  sync_now
done
[ -n "$dev" ] && ok "enrolled" || { bad "did not enroll"; exit 1; }
echo "   state: $(state)"
state | grep -q 'mdm.helpdesk@1=compliant' && ok "mdm.helpdesk@1 reported compliant" || bad "not compliant: $(state)"

echo "== Help card"
status
for t in "Lab Service Desk" "+65 6123 4567 ext 89" "help@example.com" "https://help.example.com" "Mon-Fri 8:00-18:00"; do
  find_text "$t" && ok "shows $t" || bad "missing $t"
done
ui_has "Fallback contact 4357" && bad "support contact shown as well" || ok "support contact not shown"
shot android-helpdesk.png
ui_tap "+65 6123 4567 ext 89" && sleep 3
focus | grep -qi 'dialer' && ok "phone number opens the dialler" || bad "dialler not opened: $(focus)"
adb_ shell input keyevent KEYCODE_BACK

echo "== dropped"
api -d "{\"settings\":[{\"type\":\"mdm.agent_ui@1\",\"id\":\"default\",\"value\":$UI}]}" "$API/policies/$pid/versions" >/dev/null
api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":2,\"priority\":10}]}" "$API/device-groups/$gid/policies" >/dev/null
for i in $(seq 1 20); do
  sync_now
  sleep 4
  state | grep -q 'mdm.helpdesk@1=' || break
done
status
find_text "Fallback contact 4357" && ok "falls back to the support contact" || bad "support contact missing"
ui_has "Lab Service Desk" && bad "helpdesk still shown" || ok "helpdesk details gone"

echo "== clean up"
api -X PUT -d '{"assignments":[]}' "$API/device-groups/$gid/policies" >/dev/null 2>&1
adb_ emu kill >/dev/null 2>&1 || true
echo "== mdm.helpdesk@1 on the emulator: $pass passed, $fail failed"
[ "$fail" = 0 ]
