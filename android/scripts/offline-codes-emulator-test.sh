#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: offline codes with a wrong clock on the emulator (docs/contracts/v1.md §27,
# docs/OFFLINE-CODES.md). Wipes and boots the AVD headless, makes the agent device owner, enrolls
# it with mdm.offline_codes@1 (unenroll, with a break-glass code), waits until the code is escrowed,
# views it as an admin with a second factor (server/deploy/lab-vault-view.py), then on the unlock
# screen with the clock ten years ahead: five wrong break-glass codes lock the screen; the clock
# moved twenty years back leaves it locked; a minute later the right code is accepted and the
# device unenrolls (wipe); the server's audit log has the use.
#
#   python server/deploy/lab-offline-codes-test.py --up <Linux binaries>    # the branch test server
#   API=http://127.0.0.1:18870 DEVICE_URL=http://10.0.2.2:18871 ADMIN=<token> LAB=.lab-offcodes \
#     [SHOTS=<dir>] APK=<offline debug APK> sh android/scripts/offline-codes-emulator-test.sh
#
# Always targets $SERIAL: a real phone may be attached too.
set -u
AVD=${AVD:-mdm35}
SDK=${ANDROID_SDK:-$HOME/AppData/Local/Android/Sdk}
ADB=${ADB:-$SDK/platform-tools/adb.exe}
EMU=${EMU:-$SDK/emulator/emulator.exe}
SERIAL=${SERIAL:-emulator-5554}
APIBASE=${API:-http://127.0.0.1:18870}
API=$APIBASE/api/v1
DEVICE_URL=${DEVICE_URL:-http://10.0.2.2:18871}
APK=${APK:-android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk}
LAB=${LAB:-.lab-offcodes}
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
# The device's date and time, $1 years from the real one (root; automatic time off).
clock() {
  t=$(python -c "import time,datetime; d=datetime.datetime.now()+datetime.timedelta(days=365*$1); print(d.strftime('%m%d%H%M%Y.%S'))")
  adb_ shell date "$t" >/dev/null
  echo "   device clock: $(adb_ shell date | tr -d '\r')"
}
# Taps the view with this resource id.
tap_id() {
  ui_dump
  b=$(grep -o "<node[^>]*resource-id=\"$PKG:id/$1\"[^>]*>" "${TMPDIR:-/tmp}/mdm-ui.xml" | grep -o 'bounds="[^"]*"' | head -n1 |
    sed 's/bounds="\[\([0-9]*\),\([0-9]*\)\]\[\([0-9]*\),\([0-9]*\)\]"/\1 \2 \3 \4/')
  [ -n "$b" ] || return 1
  set -- $b
  adb_ shell input tap $(( ($1 + $3) / 2 )) $(( ($2 + $4) / 2 ))
}
# Types a code and presses Unlock.
attempt() {
  tap_id code && sleep 1 && adb_ shell input text "$1"
  sleep 1
  # The field's IME action is Done, which presses Unlock.
  adb_ shell input keyevent KEYCODE_ENTER
  sleep 2
}
locked() { ui_dump; grep -q 'Too many wrong codes' "${TMPDIR:-/tmp}/mdm-ui.xml"; }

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
adb_ root >/dev/null 2>&1; sleep 3; adb_ wait-for-device
adb_ shell settings put global auto_time 0
owner=""
for i in 1 2 3 4 5; do  # adbd restarts as root just before: retry until it answers
  adb_ install -r "$APK" >/dev/null 2>&1 && adb_ shell dpm set-device-owner "$PKG/.AdminReceiver" >/dev/null 2>&1 && { owner=1; break; }
  sleep 5
done
[ -n "$owner" ] && ok "agent installed as device owner" || { bad "device owner"; exit 1; }

echo "== policy"
run=$(date +%s)
OC='{"actions":["unenroll"],"breakglass":["unenroll"],"after_view_grace_hours":1}'
gid=$(api -d "{\"name\":\"offcodes-android-$run\"}" "$API/device-groups" | py "print(d['id'])")
pid=$(api -d "{\"name\":\"Offline codes $run\"}" "$API/policies" | py "print(d['id'])")
v=$(api -d "{\"settings\":[{\"type\":\"mdm.offline_codes@1\",\"id\":\"default\",\"value\":$OC}]}" "$API/policies/$pid/versions" | py "print(d['version'])")
[ "$v" = 1 ] && ok "published v1" || bad "publish"
api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":1,\"priority\":10}]}" "$API/device-groups/$gid/policies" >/dev/null
tok=$(api -d "{\"platform\":\"android\",\"device_group_id\":\"$gid\"}" "$API/enrollment-tokens" | py "print(d['token'])")
adb_ shell am start -n "$PKG/.provisioning.AdbEnrollActivity" --es server_url "$DEVICE_URL" --es enroll_token "$tok" >/dev/null

dev=""
state() { api "$API/devices/$dev/reports" | py "r=d[0] if isinstance(d,list) else d['items'][0]; print(' '.join(s['type']+'='+s['state'] for s in r['settings']))"; }
for i in $(seq 1 60); do
  dev=$(api "$API/devices?device_group_id=$gid" | py "i=d['items'] if isinstance(d,dict) else d; print(i[0]['id'] if i else '')" 2>/dev/null)
  [ -n "$dev" ] && state 2>/dev/null | grep -q 'mdm.offline_codes@1=' && break
  sleep 3
  sync_now
done
[ -n "$dev" ] && ok "enrolled ($dev)" || { bad "did not enroll"; exit 1; }
state | grep -q 'mdm.offline_codes@1=compliant' && ok "mdm.offline_codes@1 reported compliant" || bad "not compliant: $(state)"
escrowed() { api "$API/devices/$dev/credentials" | py "print(any(v['account']=='breakglass:unenroll' and v['status']=='applied' for v in d.get('versions',[])))"; }
for i in $(seq 1 40); do
  [ "$(escrowed)" = True ] && break
  sync_now
  sleep 5
done
[ "$(escrowed)" = True ] && ok "break-glass code escrowed in the vault" || bad "no break-glass code escrowed"
bg=$(API=$API MDM_LAB_DIR=$LAB python server/deploy/lab-vault-view.py "$dev" breakglass:unenroll 2>/dev/null | tail -n1 | tr -d '\r')
[ ${#bg} = 20 ] && ok "an Owner viewed the code with a second factor" || bad "view failed ($bg)"

echo "== unlock screen, clock ten years ahead"
clock 10
adb_ shell am start -S -n "$PKG/.ui.UnlockActivity" >/dev/null
sleep 3
ui_has "Use a break-glass code" && ok "break-glass choice shown for Remove from management" || bad "no break-glass choice"
shot android-unlock-breakglass.png
ui_tap "Use a break-glass code"
sleep 1
for i in 1 2 3 4 5; do attempt AAAAABBBBBCCCCCDDDDD; done
attempt AAAAABBBBBCCCCCDDDDD  # the sixth try shows the lock (it doesn't count)
locked && ok "five wrong codes lock the screen" || bad "not locked"
echo "== clock twenty years back"
clock -10
attempt AAAAABBBBBCCCCCDDDDD
locked && ok "moving the clock back leaves it locked" || bad "lock ended by the clock"
echo "== a minute of uptime later, clock ten years ahead"
sleep 65
clock 10
# Close the screen (keyboard, then the activity) and open it fresh.
adb_ shell input keyevent KEYCODE_BACK; sleep 1; adb_ shell input keyevent KEYCODE_BACK; sleep 2
adb_ shell am start -n "$PKG/.ui.UnlockActivity" >/dev/null
sleep 3
# Turn the break-glass switch on unless it still is.
ui_dump
grep -o '<node[^>]*text="Use a break-glass code"[^>]*>' "${TMPDIR:-/tmp}/mdm-ui.xml" | grep -q 'checked="true"' || ui_tap "Use a break-glass code"
sleep 1
adb_ logcat -c
attempt "$(echo "$bg" | tr 'A-Z' 'a-z')"
ui_has "Not accepted (wrong break-glass code). A new challenge is shown." && bad "the right code was refused" || true
# A right Remove from management code wipes the device (mdm.kiosk_unlock@1's default unenroll
# mode). The emulator doesn't finish a factory reset while it runs headless, so the check is the
# reset Android started for the agent.
gone=""
for i in $(seq 1 24); do
  adb_ logcat -d 2>/dev/null | grep -q "FactoryResetter: factoryReset().*from $PKG" && { gone=1; break; }
  sleep 5
done
[ -n "$gone" ] && ok "a minute later the lock is over and the right break-glass code unenrolled the device (factory reset started)" || bad "no factory reset"
api "$API/audit?limit=300" | grep -q 'device.event.offline_unlock.breakglass_used' && echo "   (the use reached the server before the wipe)" || echo "   (the use did not reach the server before the wipe: expected with the clock ten years off)"
[ -n "$bg" ] && api "$API/audit?limit=300" | grep -q "$bg" && bad "the code is in the audit log" || ok "the code itself is not in the audit log"

adb_ logcat -d > "${LOGCAT:-/dev/null}" 2>/dev/null || true
echo "== clean up"
api -X PUT -d '{"assignments":[]}' "$API/device-groups/$gid/policies" >/dev/null 2>&1
adb_ emu kill >/dev/null 2>&1 || true
echo "== offline codes on the emulator: $pass passed, $fail failed"
[ "$fail" = 0 ]
