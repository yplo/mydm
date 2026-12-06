#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: the Android sign-in screen (android.user_signin@1; PLAN.md "User sign-in on enrolled
# devices and kiosk hardening") on a wiped emulator against a branch test server.
#
#   LAB=.lab-signin API=http://127.0.0.1:18180 DEVICE_URL=https://10.0.2.2:18643 \
#     sh android/scripts/signin-emulator-test.sh
#
# Enrolls the debug APK as device owner into a group whose policy has android.user_signin@1, makes
# a device user with a one-time password, then on the device: the sign-in screen in lock task, the
# one-time password, a new password twice, the device set up and left. Screenshots go to
# $LAB/shots. Wipes the emulator first (-wipe-data), so nothing is left on it afterwards.
set -eu
AVD=${AVD:-mdm35}
LAB=${LAB:-.lab-signin}
API=${API:-http://127.0.0.1:18180}
DEVICE_URL=${DEVICE_URL:-https://10.0.2.2:18643}
SDK=${ANDROID_SDK:-$HOME/AppData/Local/Android/Sdk}
ADB=${ADB:-$SDK/platform-tools/adb.exe}
EMU=${EMU:-$SDK/emulator/emulator.exe}
SERIAL=${SERIAL:-emulator-5554}
APK=${APK:-android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk}
PKG=net.yplo.mydm.agent
ADMIN=$(cat "$LAB/admin.txt")
CA=$(cat "$LAB/ca_sha256.txt")
H="Authorization: Bearer $ADMIN"
J="Content-Type: application/json"
mkdir -p "$LAB/shots"
adb_() { "$ADB" -s "$SERIAL" "$@"; }
api() { curl -fsS -H "$H" -H "$J" "$@"; }
jget() { printf '%s' "$1" | tr -d '\n' | sed -n "s/.*\"$2\": *\"\([^\"]*\)\".*/\1/p" | head -n1; }
shot() { adb_ exec-out screencap -p > "$LAB/shots/$1"; }
dump() { MSYS_NO_PATHCONV=1 adb_ shell uiautomator dump /sdcard/u.xml >/dev/null 2>&1; MSYS_NO_PATHCONV=1 adb_ shell cat /sdcard/u.xml | tr -d '\r'; }
# Centre of the first node whose text, hint or description contains $1.
where() {
  dump | tr '>' '\n' | grep -m1 -F "$1" | sed -n 's/.*bounds="\[\([0-9]*\),\([0-9]*\)\]\[\([0-9]*\),\([0-9]*\)\]".*/\1 \2 \3 \4/p' \
    | awk '{print int(($1+$3)/2), int(($2+$4)/2)}'
}
tap_text() { xy=$(where "$1"); [ -n "$xy" ] && adb_ shell input tap $xy; }
hide_kb() { adb_ shell dumpsys input_method | grep -q "mInputShown=true" && adb_ shell input keyevent 4 || true; }
pass=0; fail=0
ok() { if eval "$1"; then pass=$((pass+1)); echo "PASS: $2"; else fail=$((fail+1)); echo "FAIL: $2"; fi; }

adb_ emu kill >/dev/null 2>&1 || true
sleep 3
"$EMU" -avd "$AVD" -no-window -no-audio -no-snapshot -no-boot-anim -gpu swiftshader_indirect -wipe-data >"$LAB/emulator.log" 2>&1 &
sleep 10
adb_ wait-for-device
for i in $(seq 1 150); do
  [ "$(adb_ shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ] && break
  sleep 3
done
adb_ install -r "$APK" >/dev/null
adb_ shell dpm set-device-owner "$PKG/.AdminReceiver" >/dev/null

run=$(date +%s)
gid=$(jget "$(api -d "{\"name\":\"Sign-in android $run\"}" "$API/api/v1/device-groups")" id)
pid=$(jget "$(api -d "{\"name\":\"Sign in with a MyDM account (android $run)\"}" "$API/api/v1/policies")" id)
api -d '{"settings":[{"type":"android.user_signin@1","value":{"who":"assigned_only"}}]}' "$API/api/v1/policies/$pid/versions" >/dev/null
api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":1}]}" "$API/api/v1/device-groups/$gid/policies" >/dev/null
tok=$(jget "$(api -d "{\"platform\":\"android\",\"device_group_id\":\"$gid\"}" "$API/api/v1/enrollment-tokens")" token)
uid=$(jget "$(api -d "{\"username\":\"ana.lim$run\",\"display_name\":\"Ana Lim\"}" "$API/api/v1/end-users")" id)
onetime="lab$(head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n')"
newpw="new$(head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n')"
api -d "{\"password\":\"$onetime\",\"must_change\":true}" "$API/api/v1/end-users/$uid/password" >/dev/null

adb_ shell am start -n "$PKG/.provisioning.AdbEnrollActivity" --es server_url "$DEVICE_URL" --es enroll_token "$tok" --es ca_sha256 "$CA" >/dev/null
dev=""
for i in $(seq 1 60); do
  dev=$(jget "$(api "$API/api/v1/devices?device_group_id=$gid")" id)
  [ -n "$dev" ] && break
  sleep 2
done
ok '[ -n "$dev" ]' "enrolled"
sleep 20
top() { adb_ shell dumpsys activity activities | tr -d '\r' | grep -m1 "topResumedActivity\|mResumedActivity"; }
ok 'top | grep -q SigninActivity' "the sign-in screen is in front"
ok 'adb_ shell dumpsys activity activities | grep -q "mLockTaskModeState=LOCKED"' "in lock task"
shot android-signin-01.png
# Fields found by their labels (uiautomator), so the layout may change.
tap_text "Username"; adb_ shell input text "ana.lim$run"
tap_text "Password"; adb_ shell input text "$onetime"
shot android-signin-02-typed.png
hide_kb; tap_text 'text="Sign in"'
sleep 6
shot android-signin-03-new.png
ok 'dump | grep -q "Choose a new password"' "asks for a new password"
tap_text "New password"; adb_ shell input text "$newpw"
tap_text "Repeat the new password"; adb_ shell input text "$newpw"
shot android-signin-03b-new-typed.png
hide_kb; tap_text 'text="Sign in"'
sleep 10
shot android-signin-04-setting-up.png
for i in $(seq 1 30); do top | grep -q SigninActivity || break; sleep 5; done
shot android-signin-05-done.png
ok '! top | grep -q SigninActivity' "the sign-in screen is gone"
ok '! adb_ shell dumpsys activity activities | grep -q "mLockTaskModeState=LOCKED"' "lock task ended"
d=$(api "$API/api/v1/devices/$dev")
ok 'printf %s "$d" | grep -q "Ana Lim"' "the device is assigned to Ana"
# For scripts that go on from here (password-emulator-test.sh); lab values only.
echo "LAB-USER: ana.lim$run"
echo "LAB-PW: $newpw"
echo "== Android user sign-in: $pass passed, $fail failed"
[ "$fail" = 0 ]
