#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: business hours and activity holds (mdm.update_schedule@1,
# docs/design/business-hours-and-activity-aware-updates.md) on the emulator.
# Wipes and boots the AVD headless, makes the agent device owner and enrolls it into a policy with
# the test app (versionCode 1) and an update schedule that holds updates while the device is in use.
# Then: the first install goes ahead; with the screen on and unlocked the update to versionCode 2
# is held and reported pending; with the screen off it installs; during a call (gsm call) the
# update to versionCode 3 is held, after the call it installs; a `reboot` with `when: allowed` is
# acknowledged as waiting while the screen is on and the phone restarts once it is off.
#
#   python server/deploy/lab-business-hours-test.py --up <Linux binaries>   # branch test server
#   ADMIN=$(cat .lab-quiet/admin.txt) TESTAPPS=<dir with testapp-1.apk, -2, -3> \
#     sh android/scripts/business-hours-emulator-test.sh
#   python server/deploy/lab-business-hours-test.py --down
#
# Build the test apps with ./gradlew :testapp:assembleDebug -PtestappVersionCode=N (same debug key).
# Always targets $SERIAL: a real phone may be attached too.
set -u
AVD=${AVD:-mdm35}
SDK=${ANDROID_SDK:-$HOME/AppData/Local/Android/Sdk}
ADB=${ADB:-$SDK/platform-tools/adb.exe}
EMU=${EMU:-$SDK/emulator/emulator.exe}
SERIAL=${SERIAL:-emulator-5554}
API=${API:-http://127.0.0.1:18894}/api/v1
DEVICE_URL=${DEVICE_URL:-http://10.0.2.2:18895}
APK=${APK:-android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk}
: "${ADMIN:?set ADMIN to the admin token of the test server}"
: "${TESTAPPS:?set TESTAPPS to the folder with testapp-1.apk, testapp-2.apk and testapp-3.apk}"
PKG=net.yplo.mydm.agent
APP=net.yplo.mydm.testapp
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
adb_() { "$ADB" -s "$SERIAL" "$@"; }
api() { curl -fsS -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' "$@"; }
py() { python -c "import sys,json; d=json.load(sys.stdin); $1"; }
sync_now() { adb_ shell am broadcast -n "$PKG/.sync.SyncNowReceiver" >/dev/null 2>&1; }
vc() { adb_ shell dumpsys package "$APP" 2>/dev/null | tr -d '\r' | sed -n 's/.*versionCode=\([0-9]*\).*/\1/p' | head -1; }
awake() { adb_ shell input keyevent KEYCODE_WAKEUP; adb_ shell wm dismiss-keyguard; adb_ shell svc power stayon true; }
asleep() { adb_ shell svc power stayon false; adb_ shell input keyevent KEYCODE_SLEEP; }
boot_id() { adb_ shell cat /proc/sys/kernel/random/boot_id 2>/dev/null | tr -d '\r'; }
# The app setting's state and detail in the device's latest report.
app_report() { api "$API/devices/$dev/reports" | py "r=d[0] if isinstance(d,list) else d['items'][0]; print(' | '.join(s['state']+': '+(s.get('detail') or '') for s in r['settings'] if s['type'].startswith('android.applications')))"; }
gid="" pid="" ver=0
app_setting() {
  up=$(curl -fsS -H "Authorization: Bearer $ADMIN" -H "Content-Type: application/vnd.android.package-archive" --data-binary "@$TESTAPPS/testapp-$1.apk" "$API/apps/android")
  printf '%s' "$up" | tr -d '\n' | sed -n 's/.*"setting":\({.*}\)}$/\1/p'
}
publish() { # $1 = test app versionCode
  s=$(app_setting "$1")
  [ -n "$s" ] || { bad "upload of versionCode $1"; return; }
  ver=$(api -d "{\"settings\":[{\"type\":\"android.applications@1\",\"id\":\"$APP\",\"value\":$s},{\"type\":\"mdm.update_schedule@1\",\"value\":{\"max_deferral_hours\":1,\"hold_while\":{\"user_active_minutes\":10,\"call\":true,\"on_battery\":false}}}]}" "$API/policies/$pid/versions" | py "print(d['version'])")
  api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":$ver,\"priority\":10}]}" "$API/device-groups/$gid/policies" >/dev/null
}
until_() { # $1 = seconds, rest = condition
  t=$1; shift
  for i in $(seq 1 $((t / 5))); do
    eval "$@" && return 0
    [ $((i % 3)) -eq 1 ] && sync_now
    sleep 5
  done
  eval "$@"
}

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

echo "== first install, screen on"
awake
run=$(date +%s)
gid=$(api -d "{\"name\":\"hours-android-$run\"}" "$API/device-groups" | py "print(d['id'])")
pid=$(api -d "{\"name\":\"Business hours $run\"}" "$API/policies" | py "print(d['id'])")
publish 1
tok=$(api -d "{\"platform\":\"android\",\"device_group_id\":\"$gid\"}" "$API/enrollment-tokens" | py "print(d['token'])")
adb_ shell am start -n "$PKG/.provisioning.AdbEnrollActivity" --es server_url "$DEVICE_URL" --es enroll_token "$tok" >/dev/null
dev=""
for i in $(seq 1 60); do
  dev=$(api "$API/devices?device_group_id=$gid" | py "i=d['items'] if isinstance(d,dict) else d; print(i[0]['id'] if i else '')" 2>/dev/null)
  [ -n "$dev" ] && break
  sleep 3
done
[ -n "$dev" ] && ok "enrolled ($dev)" || { bad "did not enroll"; exit 1; }
awake
until_ 180 '[ "$(vc)" = 1 ]' && ok "first install goes ahead while the device is in use" || bad "test app not installed (vc=$(vc))"

echo "== update held while in use"
publish 2
awake
until_ 120 'app_report | grep -q "in use"' && ok "update to versionCode 2 held: $(app_report)" || bad "no hold reported: $(app_report)"
[ "$(vc)" = 1 ] && ok "versionCode 1 still installed" || bad "updated while in use (vc=$(vc))"

echo "== screen off: installs"
asleep
until_ 180 '[ "$(vc)" = 2 ]' && ok "screen off: versionCode 2 installed" || bad "not installed with the screen off (vc=$(vc)): $(app_report)"

echo "== held during a call"
publish 3
adb_ emu gsm call 5551234 >/dev/null
sleep 2
adb_ emu gsm accept 5551234 >/dev/null
until_ 120 'app_report | grep -q "call"' && ok "update to versionCode 3 held during a call: $(app_report)" || bad "no call hold: $(app_report) (audio mode: $(adb_ shell dumpsys audio | tr -d '\r' | grep -m1 -i 'mode'))"
[ "$(vc)" = 2 ] && ok "versionCode 2 still installed during the call" || bad "updated during the call (vc=$(vc))"
adb_ emu gsm cancel 5551234 >/dev/null
asleep
until_ 180 '[ "$(vc)" = 3 ]' && ok "after the call: versionCode 3 installed" || bad "not installed after the call (vc=$(vc))"

echo "== restart when allowed"
awake
b0=$(boot_id)
cid=$(api -d '{"type":"reboot","params":{"when":"allowed"}}' "$API/devices/$dev/commands" | py "print(d['id'])")
until_ 120 'api "$API/devices/$dev/commands" | py "c=[x for x in d if x[\"id\"]==\"$cid\"]; sys.exit(0 if c and c[0][\"status\"] not in (\"pending\",\"sent\") else 1)"' \
  && ok "reboot when allowed acknowledged: $(api "$API/devices/$dev/commands" | py "print([x.get('result_detail') for x in d if x['id']=='$cid'][0])")" || bad "no ack"
sync_now; sleep 20
[ "$(boot_id)" = "$b0" ] && ok "no restart while the device is in use" || bad "restarted while in use"
asleep
for i in $(seq 1 36); do
  sync_now >/dev/null 2>&1
  sleep 5
  b=$(boot_id)
  [ -n "$b" ] && [ "$b" != "$b0" ] && break
done
adb_ wait-for-device
b=$(boot_id)
[ -n "$b" ] && [ "$b" != "$b0" ] && ok "restarted once the screen was off" || bad "no restart"

adb_ emu kill >/dev/null 2>&1 || true
echo "== mdm.update_schedule@1 on the emulator: $pass passed, $fail failed"
[ "$fail" = 0 ]
