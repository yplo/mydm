#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: removal requests on the emulator (docs/contracts/v1.md §51). Wipes and boots the AVD
# headless, installs the agent as device owner, enrolls it with a lab server, then goes through the
# status screen as a person would: the row appears only with the setting, a request needs a reason,
# it is taken back, approved and taken back while the notice runs, and
# approved until the phone is released. `SHOTS=<folder>` saves the screens.
#
#   LAB=.lab-removal API=http://127.0.0.1:20340 DEVICE_URL=https://10.0.2.2:20343 \
#     [APK=<offline debug APK>] [LOGCAT=<file>] sh android/scripts/removal-emulator-test.sh
#
# Always targets $SERIAL: a real phone may be attached too. Shuts the emulator down at the end.
set -u
export MSYS_NO_PATHCONV=1
AVD=${AVD:-mdm35}
LAB=${LAB:-.lab}
SDK=${ANDROID_SDK:-$HOME/AppData/Local/Android/Sdk}
ADB=${ADB:-$SDK/platform-tools/adb.exe}
EMU=${EMU:-$SDK/emulator/emulator.exe}
SERIAL=${SERIAL:-emulator-5554}
API=${API:-http://127.0.0.1:8080}
DEVICE_URL=${DEVICE_URL:-https://10.0.2.2:8443}
APK=${APK:-android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk}
LOGCAT=${LOGCAT:-}
SHOTS=${SHOTS:-}
PKG=net.yplo.mydm.agent
ADMIN=$(cat "$LAB/admin.txt")
CA=$(cat "$LAB/ca_sha256.txt")
H="Authorization: Bearer $ADMIN"
J="Content-Type: application/json"
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
adb_() { "$ADB" -s "$SERIAL" "$@"; }
api() { curl -fsS -H "$H" -H "$J" "$@"; }
jget() { printf '%s' "$1" | tr -d '\n' | sed -n "s/.*\"$2\": *\"\([^\"]*\)\".*/\1/p" | head -n1; }
resumed() { adb_ shell dumpsys activity activities 2>/dev/null | tr -d '\r' | grep -E "topResumedActivity|mResumedActivity" | head -1; }
ui() { adb_ shell uiautomator dump /data/local/tmp/ui.xml >/dev/null 2>&1; adb_ shell cat /data/local/tmp/ui.xml 2>/dev/null | tr -d '\r'; }
# "left top right bottom" of the first node matching $1 in the dump $2.
bounds() { printf '%s' "$2" | tr '>' '\n' | grep -F "$1" | head -1 | sed -n 's/.*bounds="\[\([0-9]*\),\([0-9]*\)\]\[\([0-9]*\),\([0-9]*\)\]".*/\1 \2 \3 \4/p'; }
centre() { set -- $(bounds "$1" "$2"); [ $# -eq 4 ] && echo "$(( ($1 + $3) / 2 )) $(( ($2 + $4) / 2 ))"; }
sync_now() { adb_ shell am broadcast -n "$PKG/.sync.SyncNowReceiver" >/dev/null 2>&1; }
# Wait (up to $1 tries of 2 s) for a shell condition, starting a sync round each time.
until_() { n=$1; shift; for _ in $(seq 1 "$n"); do eval "$*" && return 0; sync_now; sleep 2; done; return 1; }
publish() { # version, settings JSON
  api -d "{\"settings\":$2}" "$API/api/v1/policies/$pid/versions" >/dev/null &&
  api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":$1,\"priority\":10}]}" "$API/api/v1/device-groups/$gid/policies" >/dev/null
}
ASK="Ask your IT department to take this device out of management"
set_() { printf '[{"type":"android.restrictions@1","value":{"cameraDisabled":true}}%s]' "$1"; }
RULES=',{"type":"mdm.removal_request@1","value":{"instructions":"Bring it to the front desk.","notice_minutes":%s}}'
notices() { adb_ shell dumpsys notification --noredact 2>/dev/null | tr -d '\r'; }
shot() { [ -z "$SHOTS" ] || { mkdir -p "$SHOTS"; adb_ exec-out screencap -p > "$SHOTS/$1.png"; }; }
newest() { api "$API/api/v1/removal-requests?device_id=$dev&limit=1"; }
is() { newest | grep -q "\"state\": *\"$1\""; }
# A fresh screen without a force-stop, which would also drop the jobs of the agent.
status() { adb_ shell input keyevent KEYCODE_HOME; adb_ shell am start --activity-clear-task -n "$PKG/.ui.StatusActivity" >/dev/null 2>&1; sleep 3; }
# Open the status screen and scroll until the text $1 shows (its dump is in $d).
find_() {
  status
  for _ in 1 2 3 4 5 6 7 8; do
    d=$(ui)
    [ -n "$(bounds "$1" "$d")" ] && return 0
    adb_ shell input swipe 500 1500 500 900 300
    sleep 1
  done
  return 1
}
tap() { c=$(centre "$1" "$d"); [ -n "$c" ] && adb_ shell input tap $c; }
request() { # the reason
  find_ "text=\"$ASK\"" || return 1
  tap "text=\"$ASK\""; sleep 2; d=$(ui)
  tap 'class="android.widget.EditText"'; sleep 1
  adb_ shell input text "$1"; sleep 1; d=$(ui)
  tap 'text="Send request"'; sleep 4
}
boot() {
  adb_ wait-for-device
  for _ in $(seq 1 150); do
    [ "$(adb_ shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ] && return 0
    sleep 3
  done
  return 1
}

echo "== fresh emulator ($AVD)"
adb_ emu kill >/dev/null 2>&1 || true
sleep 3
"$EMU" -avd "$AVD" -no-window -no-audio -no-snapshot -no-boot-anim -gpu swiftshader_indirect -wipe-data >/dev/null 2>&1 &
sleep 10
boot
[ -z "$LOGCAT" ] || { adb_ logcat -c; adb_ logcat -v time > "$LOGCAT" 2>&1 & }
adb_ shell svc power stayon true # the display goes off at the lock screen, and then nothing is in front
adb_ install -r "$APK" >/dev/null && ok "agent installed" || bad "install"
owner=""
for _ in $(seq 1 10); do
  adb_ shell dpm set-device-owner "$PKG/.AdminReceiver" >/dev/null 2>&1 && { owner=1; break; }
  sleep 6
done
[ -n "$owner" ] && ok "device owner" || bad "dpm set-device-owner"

echo "== enroll"
run=$(date +%s)
gid=$(jget "$(api -d "{\"name\":\"removal-$run\"}" "$API/api/v1/device-groups")" id)
pid=$(jget "$(api -d "{\"name\":\"removal-$run\"}" "$API/api/v1/policies")" id)
publish 1 "$(set_ "")" || bad "publish v1"
tok=$(jget "$(api -d "{\"platform\":\"android\",\"device_group_id\":\"$gid\"}" "$API/api/v1/enrollment-tokens")" token)
adb_ shell am start -n "$PKG/.provisioning.AdbEnrollActivity" --es server_url "$DEVICE_URL" --es enroll_token "$tok" --es ca_sha256 "$CA" >/dev/null
managed() { adb_ shell dpm list-owners 2>/dev/null | grep -q "$PKG"; }
dev=""
until_ 60 'dev=$(jget "$(api "$API/api/v1/devices?device_group_id=$gid")" id); [ -n "$dev" ]' && ok "enrolled as $dev" || bad "device did not enroll"
until_ 30 'api "$API/api/v1/devices/$dev" | grep -q "\"compliant\""' && ok "the policy is applied" || bad "no report"

echo "== ask and take back"
find_ "text=\"$ASK\"" && bad "the row shows without the setting" || ok "without the setting there is no row"
publish 2 "$(set_ "$(printf "$RULES" 1)")" || bad "publish v2"
for _ in 1 2 3 4 5; do sync_now; sleep 4; done
find_ "text=\"$ASK\"" && ok "with it the status screen offers the request" || bad "no row"
shot android-removal-ask
tap "text=\"$ASK\""; sleep 2; d=$(ui)
[ -n "$(bounds 'text="Bring it to the front desk."' "$d")" ] && ok "the admin's instructions show" || bad "no instructions"
shot android-removal-dialog
tap 'text="Send request"'; sleep 1
is pending && bad "sent without a reason" || ok "a reason is needed"
request "Leaving"
is pending && newest | grep -q '"Leaving"' && ok "the request reached the server" || bad "not sent: $(newest)"
find_ 'text="Requested, waiting for your IT department"' && ok "the screen says it waits" || bad "no waiting row"
# The dialog's title has the same words as its button: tap the button.
tap 'text="Requested, waiting for your IT department"'; sleep 2; d=$(ui); tap 'text="Withdraw request" resource-id="android:id/button1"'; sleep 4
is withdrawn && ok "the person takes it back" || bad "not withdrawn: $(newest)"

echo "== approved, then taken back during the notice"
request "Leaving" ; rid=$(jget "$(newest)" id)
api -d '{}' "$API/api/v1/removal-requests/$rid/approve" >/dev/null || bad "approve refused"
until_ 30 'notices | grep -q "This device is leaving management"' && ok "a notification says when it leaves" || bad "no notification"
managed && is approved && ok "still managed, the command not acknowledged" || bad "left at once"
find_ 'text="This device leaves management in' && ok "the screen counts down" || bad "no countdown"
shot android-removal-leaving
api -d '{}' "$API/api/v1/removal-requests/$rid/cancel" >/dev/null || bad "cancel refused"
until_ 30 'notices | grep -q "Removal cancelled"' && ok "the person is told it was cancelled" || bad "no cancel notification"
sleep 75; sync_now; sleep 10
managed && ok "the phone stays managed" || bad "released in spite of the cancel"

echo "== approved: the phone leaves by itself"
request "Leaving"; rid=$(jget "$(newest)" id)
api -d '{}' "$API/api/v1/removal-requests/$rid/approve" >/dev/null || bad "approve refused"
for _ in $(seq 1 15); do find_ 'text="This device leaves management in' && break; sync_now; sleep 3; done
# No sync from here: the agent's own schedule must end it.
left=""
for _ in $(seq 1 80); do managed || { left=1; break; }; sleep 3; done
[ -n "$left" ] && ok "released when the notice ended, without a nudge" || bad "still managed"
for _ in $(seq 1 10); do is completed && break; sleep 2; done
is completed && ok "the request is completed" || bad "state: $(newest)"
api "$API/api/v1/devices/$dev" | grep -q '"retired"' && ok "the server retired the device" || bad "not retired"

n=$(adb_ logcat -d -b crash 2>/dev/null | tr -d '\r' | grep -c "Process: $PKG")
[ "$n" = 0 ] && ok "the agent never crashed" || bad "$n crashes"
adb_ emu kill >/dev/null 2>&1 || true
echo "== $pass passed, $fail failed"
[ "$fail" = 0 ]
