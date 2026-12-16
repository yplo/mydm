#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: location reports and lost mode on the emulator (docs/contracts/v1.md §42.6). Wipes and
# boots the AVD headless, installs the agent as device owner, enrolls it with a lab server into a
# group with a multi-app kiosk and mdm.location@1, then checks:
#   - positions set with `adb emu geo fix` reach the server: on a locate command, after movement,
#     at a shutdown, after the boot and every 2 minutes in lost mode;
#   - lost mode covers the kiosk: its screen in lock task, the agent's only home app, no power
#     menu; it survives a reboot and a new kiosk policy;
#   - an exit_lost_mode code and stop_lost_mode bring the kiosk back, and without a kiosk the
#     system launcher, never Android's question which home app to use.
#
#   LAB=.lab-kiosk3 API=http://127.0.0.1:20240 DEVICE_URL=https://10.0.2.2:20243 \
#     [APK=<offline debug APK>] [LOGCAT=<file>] sh android/scripts/location-emulator-test.sh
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
PKG=net.yplo.mydm.agent
FORK=com.android.launcher3.Launcher
LOST=LostModeActivity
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
locked() { adb_ shell dumpsys activity activities 2>/dev/null | tr -d '\r' | grep -q "mLockTaskModeState=LOCKED"; }
homes() { adb_ shell cmd package query-activities --brief -a android.intent.action.MAIN -c android.intent.category.HOME 2>/dev/null | tr -d '\r' | grep "$PKG/"; }
ui() { adb_ shell uiautomator dump /data/local/tmp/ui.xml >/dev/null 2>&1; adb_ shell cat /data/local/tmp/ui.xml 2>/dev/null | tr -d '\r'; }
# "left top right bottom" of the first node matching $1 in the dump $2.
bounds() { printf '%s' "$2" | tr '>' '\n' | grep -F "$1" | head -1 | sed -n 's/.*bounds="\[\([0-9]*\),\([0-9]*\)\]\[\([0-9]*\),\([0-9]*\)\]".*/\1 \2 \3 \4/p'; }
centre() { set -- $(bounds "$1" "$2"); [ $# -eq 4 ] && echo "$(( ($1 + $3) / 2 )) $(( ($2 + $4) / 2 ))"; }
sync_now() { adb_ shell am broadcast -n "$PKG/.sync.SyncNowReceiver" >/dev/null 2>&1; }
# Wait (up to $1 tries of 2 s) for a shell condition, starting a sync round each time.
until_() { n=$1; shift; for _ in $(seq 1 "$n"); do eval "$*" && return 0; sync_now; sleep 2; done; return 1; }
# The device's reports as "trigger lat lon at" lines, newest first.
reports() { api "$API/api/v1/devices/$dev/locations?limit=200" | python -c "
import sys, json
for r in json.load(sys.stdin)['items']:
    print(r['trigger'], r.get('lat'), r.get('lon'), r['at'])" | tr -d '\r'; }
# A report with this trigger whose latitude starts with $2 (any when empty).
reported() { reports | grep -q "^$1 $2"; }
geo() { adb_ emu geo fix "$2" "$1" >/dev/null; } # lat lon (the console takes lon first)
publish() { # version, settings JSON
  api -d "{\"settings\":$2}" "$API/api/v1/policies/$pid/versions" >/dev/null &&
  api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":$1,\"priority\":10}]}" "$API/api/v1/device-groups/$gid/policies" >/dev/null
}
WHERE='{"type":"mdm.location@1","value":{"enabled":true,"interval_minutes":5,"min_distance_m":100}}'
kiosk() { printf '[%s,{"type":"android.kiosk@1","value":{"mode":"multi_app","apps":["com.android.settings"],"mdm":{"title":"%s"}}}]' "$WHERE" "$1"; }
lose() { api -d '{"message":"Please call the front desk","phone":"+65 6000 0000"}' "$API/api/v1/devices/$dev/lost-mode" >/dev/null; }
lost_up() { resumed | grep -q "$LOST" && locked; }
kiosk_up() { resumed | grep -q "$FORK" && locked; }
only_home() { [ "$(homes | wc -l)" -eq 1 ] && homes | grep -q "$1"; }
power_menu() {
  adb_ shell input keyevent --longpress KEYCODE_POWER
  sleep 3
  adb_ shell dumpsys window windows 2>/dev/null | tr -d '\r' | grep -q -i "GlobalActions\|ActionsDialog"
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
# The same key press must open the menu here, or the check in lost mode means nothing.
adb_ shell settings put global power_button_long_press 1 # the menu, not the Assistant
sleep 1
power_menu && menu=1 || menu=""
[ -n "$menu" ] && echo "   (power menu opens before lost mode)" || echo "   (this emulator opens no power menu: not checked)"
adb_ shell input keyevent KEYCODE_BACK

echo "== location reports"
run=$(date +%s)
dev=""
gid=$(jget "$(api -d "{\"name\":\"lost-$run\"}" "$API/api/v1/device-groups")" id)
pid=$(jget "$(api -d "{\"name\":\"lost-$run\"}" "$API/api/v1/policies")" id)
publish 1 "$(kiosk "Front desk")" && ok "kiosk and location published" || bad "publish v1"
tok=$(jget "$(api -d "{\"platform\":\"android\",\"device_group_id\":\"$gid\"}" "$API/api/v1/enrollment-tokens")" token)
geo 1.3521 103.8198
adb_ shell am start -n "$PKG/.provisioning.AdbEnrollActivity" --es server_url "$DEVICE_URL" --es enroll_token "$tok" --es ca_sha256 "$CA" >/dev/null
until_ 90 kiosk_up && ok "the kiosk is home, in lock task" || bad "no kiosk: $(resumed)"
dev=$(jget "$(api "$API/api/v1/devices?device_group_id=$gid")" id)
[ -n "$dev" ] && ok "enrolled as $dev" || bad "device did not enroll"
geo 1.3521 103.8198
api -d '{}' "$API/api/v1/devices/$dev/locate" >/dev/null
until_ 45 'reported command 1.35' && ok "locate: the position reached the server" || bad "no command report: $(reports | head -3)"
moved=""
for i in $(seq 1 40); do # fixes come at most once a minute
  geo "1.40$((i % 10))" 103.9
  reported movement 1.40 && { moved=1; break; }
  sleep 5
done
[ -n "$moved" ] && ok "movement: a report with the new position" || bad "no movement report: $(reports | head -3)"

echo "== lost mode over the kiosk"
lose && ok "start_lost_mode sent" || bad "start_lost_mode refused"
until_ 45 lost_up && ok "the lost-mode screen is in front, in lock task" || bad "no lost-mode screen: $(resumed)"
only_home "$LOST" && ok "it is the agent's only home app" || bad "home apps: $(homes | tr '\n' ' ')"
d=$(ui)
[ -n "$(bounds 'text="Please call the front desk"' "$d")" ] && [ -n "$(bounds 'text="+65 6000 0000"' "$d")" ] \
  && ok "message and phone number shown" || bad "text missing: $(printf '%s' "$d" | grep -o 'text="[^"]*"' | sort -u | tr '\n' ' ')"
adb_ shell input keyevent KEYCODE_HOME; adb_ shell input keyevent KEYCODE_BACK
sleep 2
lost_up && ok "Home and Back change nothing" || bad "left by a key: $(resumed)"
if [ -n "$menu" ]; then power_menu && bad "the power menu opens" || ok "no power menu"; fi
publish 2 "$(kiosk "Reception")" || bad "publish v2"
for _ in 1 2 3 4 5 6; do sync_now; sleep 4; done
lost_up && only_home "$LOST" && ok "a new kiosk policy doesn't displace it" || bad "after a policy: $(resumed)"
echo "   waiting for the 2-minute reports"
calls=$(reports | grep -c '^network_change ')
two=""
for _ in $(seq 1 60); do
  [ "$(reports | grep -c '^lost_mode ')" -ge 2 ] && { two=1; break; }
  sleep 6
done
gap=$(reports | grep '^lost_mode ' | head -2 | python -c "
import sys, datetime as d
t=[d.datetime.fromisoformat(l.split()[3].replace('Z','+00:00')) for l in sys.stdin]
print(int((t[0]-t[1]).total_seconds()) if len(t) > 1 else -1)" | tr -d '\r')
[ -n "$two" ] && ok "lost-mode reports arrive ($gap s apart)" || bad "fewer than two lost-mode reports"

now=$(reports | grep -c '^network_change ')
[ "$now" = "$calls" ] && ok "no network reports while the network stays" || bad "$((now - calls)) network reports without a change"

echo "== a reboot in lost mode"
before=$(reports | grep -c '^shutdown ')
adb_ shell svc power reboot # through the power manager, so apps are told (adb reboot isn't)
sleep 15
boot
[ -z "$LOGCAT" ] || { adb_ logcat -v time >> "$LOGCAT" 2>&1 & }
until_ 60 lost_up && ok "the lost-mode screen is back, in lock task" || bad "after reboot: $(resumed)"
until_ 30 '[ "$(reports | grep -c "^shutdown ")" -gt "$before" ]' && ok "shutdown report received" || bad "no shutdown report"
until_ 30 'reported boot ""' && ok "boot report received" || bad "no boot report"

echo "== out with an offline code"
set -- $(bounds 'text="This phone is lost"' "$(ui)")
[ $# -eq 4 ] && adb_ shell "for i in 1 2 3 4 5 6 7; do input tap $(( ($1 + $3) / 2 )) $(( ($2 + $4) / 2 )); done"
sleep 3
d=$(ui)
challenge=$(printf '%s' "$d" | tr '>' '\n' | grep 'id/challenge"' | sed -n 's/.* text="\([0-9]* [0-9]*\)".*/\1/p' | tr -d ' ')
[ ${#challenge} = 8 ] && ok "seven taps open the unlock screen" || bad "no challenge: $(resumed)"
[ -n "$(bounds 'text="Leave lost mode"' "$d")" ] && ok "it offers Leave lost mode" || bad "Leave lost mode not offered"
code=$(jget "$(api -d "{\"action\":\"exit_lost_mode\",\"challenge\":\"$challenge\"}" "$API/api/v1/devices/$dev/unlock-codes")" code)
adb_ shell input tap $(centre 'id/code"' "$d")
sleep 1
adb_ shell input text "$code"
adb_ shell input keyevent KEYCODE_ENTER
sleep 3
until_ 45 'kiosk_up && only_home "$FORK"' && ok "the code ended lost mode: the kiosk is back" || bad "kiosk not back: $(resumed)"
until_ 30 '[ -n "$(bounds "text=\"Reception\"" "$(ui)")" ]' && ok "with the policy that came meanwhile" || bad "old kiosk title"

echo "== stop_lost_mode"
lose
until_ 45 lost_up && ok "lost again" || bad "no lost-mode screen: $(resumed)"
api -X DELETE "$API/api/v1/devices/$dev/lost-mode" >/dev/null || bad "stop_lost_mode refused"
until_ 45 'kiosk_up && only_home "$FORK"' && ok "stop_lost_mode: the kiosk is back" || bad "kiosk not back: $(resumed)"

echo "== lost mode without a kiosk"
publish 3 "[$WHERE]" || bad "publish v3"
until_ 45 '! locked && [ -z "$(homes)" ]' && ok "kiosk dropped" || bad "still in the kiosk: $(resumed)"
lose
until_ 45 lost_up && ok "lost mode from the normal home screen" || bad "no lost-mode screen: $(resumed)"
api -X DELETE "$API/api/v1/devices/$dev/lost-mode" >/dev/null
until_ 45 '! locked && [ -z "$(homes)" ]' && ok "out of lock task, the agent's home apps switched off" || bad "still lost: $(resumed) $(homes)"
adb_ shell input keyevent KEYCODE_HOME
sleep 3
h=$(resumed)
case "$h" in
  *"$PKG"*) bad "home: $h" ;;
  *ResolverActivity*) bad "Android asks which home app to use" ;;
  "") bad "nothing in front" ;;
  *) ok "system launcher home: $(printf '%s' "$h" | sed 's/.* \([^ ]*\/[^ ]*\).*/\1/')" ;;
esac

n=$(adb_ logcat -d -b crash 2>/dev/null | tr -d '\r' | grep -c "Process: $PKG")
[ "$n" = 0 ] && ok "the agent never crashed" || bad "$n crashes"
api -X DELETE "$API/api/v1/devices/$dev" >/dev/null 2>&1 || true
adb_ emu kill >/dev/null 2>&1 || true
echo "== $pass passed, $fail failed"
[ "$fail" = 0 ]
