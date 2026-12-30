#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: the Launcher3 fork as a multi-app kiosk's home screen (docs/design/android-kiosk-launcher3.md,
# "Tests"). Wipes and boots the AVD headless, installs the agent as device owner, enrolls it with a
# lab server and publishes a multi-app kiosk, then checks:
#   - the fork is home, in lock task, and shows exactly the allowed apps in the policy's order under
#     the kiosk's title; a long press changes nothing;
#   - a changed list and title reach the home screen; a rotation and a reboot keep it locked;
#   - seven taps on the title bar open the unlock screen; pause_kiosk leaves the kiosk and brings it back;
#   - three crashes of the home screen fall back to the basic grid, which a new policy version ends;
#   - android.kiosk_home@1 gives it a picture, a grid and larger icons, and dropping it takes them away;
#   - with TESTAPPS (testapp-1.apk and testapp-2.apk, built as android/scripts/business-hours-emulator-test.sh
#     says; a path like E:/dir, which curl for Windows reads): the bar at the bottom shows an install and an
#     update of a kiosk app, and the app keeps its place;
#   - dropping the kiosk leaves the system launcher home and the fork switched off.
#
#   LAB=.lab-kiosk3 API=http://127.0.0.1:20240 DEVICE_URL=https://10.0.2.2:20243 \
#     [APK=<offline debug APK>] [TESTAPPS=<dir>] [SHOTS=<dir>] [LOGCAT=<file>] sh android/scripts/kiosk-launcher3-emulator-test.sh
#   (the server: sh server/deploy/lab.sh build|up kiosk3)
#
# The crash check needs a debug APK (lab/KioskCrashReceiver). Always targets $SERIAL: a real phone
# may be attached too. Shuts the emulator down at the end.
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
SHOTS=${SHOTS:-}
LOGCAT=${LOGCAT:-}  # a file: the device log of the whole run, for failures
PKG=net.yplo.mydm.agent
FORK=com.android.launcher3.Launcher
ADMIN=$(cat "$LAB/admin.txt")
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
homes() { adb_ shell cmd package query-activities --brief -a android.intent.action.MAIN -c android.intent.category.HOME 2>/dev/null | tr -d '\r'; }
ui() { adb_ shell uiautomator dump /sdcard/ui.xml >/dev/null 2>&1; adb_ shell cat /sdcard/ui.xml 2>/dev/null | tr -d '\r'; }
# "left top right bottom" of the first node with this exact text in a dump.
box() { printf '%s' "$2" | tr '>' '\n' | grep "text=\"$1\"" | head -1 | sed -n 's/.*bounds="\[\([0-9]*\),\([0-9]*\)\]\[\([0-9]*\),\([0-9]*\)\]".*/\1 \2 \3 \4/p'; }
# Row-major place of a label on the screen (top, then left), for the order checks.
rank() { set -- $(box "$1" "$2"); [ $# -eq 4 ] && echo $(( $2 * 10000 + $1 )); }
sync_now() { adb_ shell am broadcast -n "$PKG/.sync.SyncNowReceiver" >/dev/null 2>&1; }
shot() { [ -z "$SHOTS" ] || adb_ exec-out screencap -p > "$SHOTS/$1.png"; }
# Wait (up to $1 tries of 2 s) for a shell condition, starting a sync round each time.
until_() { n=$1; shift; for _ in $(seq 1 "$n"); do eval "$*" && return 0; sync_now; sleep 2; done; return 1; }
publish() { # the version this should be, settings JSON; assigns the version the server made, so
  # one that failed doesn't take every later step with it
  v=$(api -d "{\"settings\":$2}" "$API/api/v1/policies/$pid/versions" | tr -d '\n' | sed -n 's/.*"version": *\([0-9]*\).*/\1/p')
  [ -n "$v" ] || return 1
  [ "$v" = "$1" ] || echo "(policy version $v, not $1)"
  api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":$v,\"priority\":10}]}" "$API/api/v1/device-groups/$gid/policies" >/dev/null
}
kiosk() { # title, apps JSON
  printf '[{"type":"android.kiosk@1","value":{"mode":"multi_app","apps":%s,"mdm":{"title":"%s"}}}]' "$2" "$1"
}

echo "== fresh emulator ($AVD)"
adb_ emu kill >/dev/null 2>&1 || true
sleep 3
"$EMU" -avd "$AVD" -no-window -no-audio -no-snapshot -no-boot-anim -gpu swiftshader_indirect -wipe-data >/dev/null 2>&1 &
sleep 10
boot() {
  adb_ wait-for-device
  for _ in $(seq 1 150); do
    [ "$(adb_ shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ] && return 0
    sleep 3
  done
  return 1
}
boot
[ -z "$LOGCAT" ] || { adb_ logcat -c; adb_ logcat -v time > "$LOGCAT" 2>&1 & }
# The lock screen turns the display off after 10 s, and then nothing is in front (pause_kiosk shows it).
adb_ shell svc power stayon true
adb_ install -r "$APK" >/dev/null && ok "agent installed" || bad "install"
owner=""
for _ in $(seq 1 10); do
  adb_ shell dpm set-device-owner "$PKG/.AdminReceiver" >/dev/null 2>&1 && { owner=1; break; }
  sleep 6
done
[ -n "$owner" ] && ok "device owner" || bad "dpm set-device-owner"
homes | grep -q "$PKG/" && bad "home apps of the agent before any kiosk: $(homes | grep "$PKG/" | tr '\n' ' ')" || ok "the agent's home apps ship switched off"

echo "== a multi-app kiosk"
run=$(date +%s)
gid=$(jget "$(api -d "{\"name\":\"kiosk3-$run\"}" "$API/api/v1/device-groups")" id)
pid=$(jget "$(api -d "{\"name\":\"kiosk3-$run\"}" "$API/api/v1/policies")" id)
publish 1 "$(kiosk "Front desk" '["com.android.chrome","com.example.not.installed","com.android.settings"]')" \
  && ok "kiosk policy v1 published" || bad "publish v1"
tok=$(jget "$(api -d "{\"platform\":\"android\",\"device_group_id\":\"$gid\"}" "$API/api/v1/enrollment-tokens")" token)
CA=$(cat "$LAB/ca_sha256.txt")
adb_ shell am start -n "$PKG/.provisioning.AdbEnrollActivity" --es server_url "$DEVICE_URL" --es enroll_token "$tok" --es ca_sha256 "$CA" >/dev/null
until_ 90 'resumed | grep -q "$FORK"' && ok "the fork is the home screen" || bad "fork not resumed: $(resumed)"
dev=$(jget "$(api "$API/api/v1/devices?device_group_id=$gid")" id)
[ -n "$dev" ] && ok "enrolled as $dev" || bad "device did not enroll"
until_ 15 locked && ok "in lock task" || bad "not in lock task"
homes | grep -q "$PKG/$FORK" && ok "the fork is switched on" || bad "fork not a home candidate"
sleep 3
d=$(ui)
shot android-kiosk-home
[ -n "$(box "Front desk" "$d")" ] && ok "title bar shows the kiosk's title" || bad "no title in: $(printf '%s' "$d" | grep -o 'text="[^"]*"' | sort -u | tr '\n' ' ')"
c=$(rank Chrome "$d") s=$(rank Settings "$d")
[ -n "$c" ] && [ -n "$s" ] && [ "$c" -lt "$s" ] && ok "Chrome then Settings, in the policy's order" || bad "order: Chrome=$c Settings=$s"
others=$(printf '%s' "$d" | grep -o 'text="[^"]*"' | grep -v -E 'text="(|Front desk|Chrome|Settings)"' | sort -u | tr '\n' ' ')
[ -z "$others" ] && ok "no other app on the home screen" || bad "also shown: $others"
printf '%s' "$d" | grep -q 'content-desc="App store"' && ok "App store button shown" || bad "no App store button"
set -- $(box Chrome "$d")
if [ $# -eq 4 ]; then
  x=$(( ($1 + $3) / 2 )) y=$(( ($2 + $4) / 2 ))
  adb_ shell input swipe $x $y $x $y 1500
  sleep 1
  d2=$(ui)
  resumed | grep -q "$FORK" && ok "a long press doesn't open the app" || bad "a long press opened $(resumed)"
  printf '%s' "$d2" | grep -q -E 'text="(App info|Remove|Uninstall)"' && bad "a long press opened a menu" || ok "long press on an app does nothing"
  adb_ shell input swipe $x $((y + 400)) $x $((y + 400)) 1500
  sleep 1
  printf '%s' "$(ui)" | grep -q -E 'text="(Wallpaper|Wallpaper & style|Widgets|Home settings)"' && bad "the home screen's options opened" || ok "long press on the home screen does nothing"
fi
adb_ shell input swipe 540 1800 540 400 300
sleep 2
d=$(ui)
shot android-kiosk-all-apps
apps=$(printf '%s' "$d" | grep -o 'text="[^"]*"' | grep -v -E 'text=" *(|Front desk|Search apps|Search)"' | sort -u | tr '\n' ' ')
[ "$apps" = 'text="Chrome" text="Settings" ' ] && ok "All apps lists only Chrome and Settings" || bad "All apps: $apps"
adb_ shell input keyevent KEYCODE_BACK

echo "== the list and title change"
publish 2 "$(kiosk "Reception" '["com.android.settings","com.android.chrome"]')" && ok "kiosk policy v2 published" || bad "publish v2"
until_ 45 '[ -n "$(box Reception "$(ui)")" ]' && ok "new title shown" || bad "title not updated"
d=$(ui)
c=$(rank Chrome "$d") s=$(rank Settings "$d")
[ -n "$c" ] && [ -n "$s" ] && [ "$s" -lt "$c" ] && ok "Settings now before Chrome" || bad "order after the change: Chrome=$c Settings=$s"

echo "== rotation and reboot"
adb_ shell settings put system accelerometer_rotation 0
adb_ shell settings put system user_rotation 1
sleep 3
resumed | grep -q "$FORK" && locked && [ -n "$(box Chrome "$(ui)")" ] && ok "landscape: still the kiosk, locked" || bad "after rotation: $(resumed)"
adb_ shell settings put system user_rotation 0
adb_ reboot
sleep 10
boot
[ -z "$LOGCAT" ] || { adb_ logcat -v time >> "$LOGCAT" 2>&1 & }
until_ 60 'resumed | grep -q "$FORK" && locked' && ok "after a reboot: the kiosk again, locked" || bad "after reboot: $(resumed)"

echo "== admin gesture and pause"
sleep 3
set -- $(box Reception "$(ui)")
if [ $# -eq 4 ]; then
  adb_ shell "for i in 1 2 3 4 5 6 7; do input tap $(( $1 + 10 )) $(( ($2 + $4) / 2 )); done"
  sleep 2
  resumed | grep -q UnlockActivity && ok "seven taps open the unlock screen" || bad "after seven taps: $(resumed)"
  adb_ shell input keyevent KEYCODE_BACK
  sleep 1
else
  bad "no title bar to tap"
fi
api -d '{"type":"pause_kiosk","params":{"minutes":30}}' "$API/api/v1/devices/$dev/commands" >/dev/null
until_ 45 '! locked && ! homes | grep -q "$PKG/$FORK"' && ok "pause_kiosk: out of lock task, fork switched off" || bad "still in the kiosk after pause_kiosk"
api -d '{"type":"pause_kiosk","params":{"minutes":0}}' "$API/api/v1/devices/$dev/commands" >/dev/null
until_ 45 'resumed | grep -q "$FORK" && locked' && ok "the pause ended: the kiosk is back" || bad "kiosk not back: $(resumed)"

echo "== three crashes of the home screen"
for n in 1 2 3; do
  until_ 30 'resumed | grep -q "$FORK"' >/dev/null
  adb_ shell am broadcast -n "$PKG/.lab.KioskCrashReceiver" >/dev/null 2>&1
  sleep 6
done
until_ 30 'resumed | grep -q KioskActivity' && ok "the basic grid took over" || bad "after three crashes: $(resumed)"
homes | grep -q "$PKG/$FORK" && bad "fork still switched on" || ok "the fork is switched off"
until_ 30 'api "$API/api/v1/devices/$dev/reports" | grep -q "basic kiosk screen in use"' \
  && ok "the report says the basic screen is in use" || bad "no fallback detail in the reports"
publish 3 "$(kiosk "Reception desk" '["com.android.settings","com.android.chrome"]')" && ok "kiosk policy v3 published" || bad "publish v3"
until_ 45 'resumed | grep -q "$FORK" && [ -n "$(box "Reception desk" "$(ui)")" ]' && ok "a new policy version tries the fork again" || bad "fork not back: $(resumed)"

echo "== the home screen's options (android.kiosk_home@1)"
T=$LAB/mdm-kiosk-home  # a path curl for Windows reads too (MSYS_NO_PATHCONV is set)
# A plain orange picture; and the colour of one dot of the screen, as "r g b".
python -c "import sys,zlib,struct
c=lambda t,d: struct.pack('>I',len(d))+t+d+struct.pack('>I',zlib.crc32(t+d))
w,h=90,195
sys.stdout.buffer.write(b'\x89PNG\r\n\x1a\n'+c(b'IHDR',struct.pack('>IIBBBBB',w,h,8,2,0,0,0))+c(b'IDAT',zlib.compress((b'\0'+bytes((230,120,20))*w)*h))+c(b'IEND',b''))" > "$T.png"
dot() { adb_ exec-out screencap | python -c "import sys,struct
b=sys.stdin.buffer.read(); w,h=struct.unpack('<II',b[:8]); o=len(b)-w*h*4+(int(sys.argv[2])*w+int(sys.argv[1]))*4
print(*b[o:o+3])" "$1" "$2"; }
img=$(curl -fsS -H "$H" -H 'Content-Type: application/octet-stream' -H 'X-Filename: orange.png' --data-binary @"$T.png" "$API/api/v1/content/images")
sha=$(jget "$img" sha256)
[ -n "$sha" ] && ok "wallpaper uploaded" || bad "no wallpaper: $img"
look() { # apps JSON, look JSON
  printf '%s,{"type":"android.kiosk_home@1","value":%s}]' "$(kiosk "Reception desk" "$1" | sed 's/]$//')" "$2"
}
two='["com.android.settings","com.android.chrome"]'
set -- $(box Chrome "$(ui)"); before=${1:-0}
publish 4 "$(look "$two" "{\"wallpaper\":{\"image\":{\"sha256\":\"$sha\"}},\"columns\":3,\"rows\":4,\"icon_size\":\"large\"}")" \
  && ok "kiosk policy v4 with a look published" || bad "publish v4"
until_ 45 '[ "$(dot 540 1500)" = "230 120 20" ]' && ok "the picture is behind the apps" || bad "colour behind the apps: $(dot 540 1500)"
resumed | grep -q "$FORK" && locked && ok "still the fork, locked" || bad "after the look: $(resumed)"
sleep 3
set -- $(box Chrome "$(ui)")
[ $# -eq 4 ] && [ "$1" -gt "$before" ] && ok "wider cells: Chrome moved from $before to $1" || bad "Chrome at ${1:-nowhere}, before $before"
shot android-kiosk-home-look
adb_ shell settings put system user_rotation 1
sleep 4
[ -n "$(box Chrome "$(ui)")" ] && [ "$(dot 1500 500)" = "230 120 20" ] && ok "landscape: apps and picture" || bad "landscape: $(dot 1500 500)"
adb_ shell settings put system user_rotation 0
sleep 3
until_ 30 'api "$API/api/v1/devices/$dev/reports" | tr -d " \n" | grep -q "android.kiosk_home"' && ok "the setting is reported" || bad "no report of android.kiosk_home"
if [ -n "${TESTAPPS:-}" ]; then
  echo "== the install bar: an install and an update of a kiosk app"
  TA=net.yplo.mydm.testapp TL="MyDM test app"
  three='["com.android.settings","com.android.chrome","net.yplo.mydm.testapp"]'
  lookv='{"columns":3,"rows":4,"icon_size":"large","show_installs":true}'
  vc() { adb_ shell dumpsys package "$TA" 2>/dev/null | tr -d '\r' | sed -n 's/.*versionCode=\([0-9]*\).*/\1/p' | head -1; }
  app() { # versionCode: the test app's android.applications@1 setting, as the server makes it on upload
    curl -fsS -H "$H" -H "Content-Type: application/vnd.android.package-archive" --data-binary "@$TESTAPPS/testapp-$1.apk" "$API/api/v1/apps/android" |
      tr -d '\n' | sed -n 's/.*"setting":\({.*}\)}$/\1/p'
  }
  # The bar says "Installing <name>" (or "<name> is installed" for its last 10 seconds); the app's own
  # icon is the label alone.
  bar() { printf '%s' "$1" | grep -q -E "text=\"(Installing $TL|$TL is installed)\""; }
  a1=$(app 1)
  [ -n "$a1" ] && ok "test app 1 uploaded" || bad "upload of testapp-1.apk"
  publish 5 "$(look "$three" "$lookv" | sed 's/]$//'),{\"type\":\"android.applications@1\",\"id\":\"$TA\",\"value\":$a1}]" \
    && ok "kiosk policy v5 with the test app published" || bad "publish v5"
  seen=""
  for _ in $(seq 1 60); do d=$(ui); bar "$d" && { seen=1; break; }; sync_now; sleep 1; done
  [ -n "$seen" ] && ok "the bar shows the install: $(printf '%s' "$d" | grep -o -E "text=\"[^\"]*$TL[^\"]*\"" | sort -u | tr '\n' ' ')" || bad "no install bar seen (vc=$(vc))"
  shot android-kiosk-install-bar
  until_ 30 '[ "$(vc)" = 1 ]' && ok "test app 1 installed" || bad "test app not installed: vc=$(vc)"
  until_ 15 '! bar "$(ui)"' && ok "the bar goes away after the install" || bad "the bar is still shown"
  until_ 15 '[ -n "$(box "$TL" "$(ui)")" ]' && ok "the new app is on the home screen" || bad "no test app icon"
  set -- $(box "$TL" "$(ui)"); place="$*"
  a2=$(app 2)
  publish 6 "$(look "$three" "$lookv" | sed 's/]$//'),{\"type\":\"android.applications@1\",\"id\":\"$TA\",\"value\":$a2}]" \
    && ok "kiosk policy v6 with the update published" || bad "publish v6"
  seen="" kept=1
  for _ in $(seq 1 60); do
    d=$(ui)
    if bar "$d"; then seen=1; [ "$(box "$TL" "$d")" = "$place" ] || kept=""; break; fi
    sync_now; sleep 1
  done
  [ -n "$seen" ] && ok "the bar shows the update" || bad "no bar for the update (vc=$(vc))"
  [ -n "$seen" ] && [ -n "$kept" ] && ok "the app stays in its place while it updates ($place)" || bad "app moved or gone during the update: $(box "$TL" "$d") (before $place)"
  until_ 30 '[ "$(vc)" = 2 ]' && ok "test app 2 installed" || bad "update not installed: vc=$(vc)"
  until_ 15 '! bar "$(ui)"' && ok "the bar goes away after the update" || bad "the bar is still shown after the update"
  resumed | grep -q "$FORK" && locked && ok "still the fork, locked, after the update" || bad "after the update: $(resumed)"
fi
publish 7 "$(kiosk "Reception desk" "$two")" && ok "kiosk policy v7 without the look published" || bad "publish v7"
until_ 45 '[ "$(dot 540 1500)" != "230 120 20" ]' && ok "the phone's own wallpaper is back" || bad "still the kiosk's picture"

echo "== the kiosk dropped"
publish 8 '[]' && ok "policy without the kiosk published" || bad "publish v8"
until_ 45 '! locked && ! homes | grep -q "$PKG/"' && ok "out of lock task, all the agent's home apps switched off" || bad "still in the kiosk"
adb_ shell input keyevent KEYCODE_HOME
sleep 3
h=$(resumed)
case "$h" in
  *"$PKG"*) bad "home: $h" ;;
  *ResolverActivity*) bad "Android asks which home app to use" ;;
  *) ok "system launcher home: $(printf '%s' "$h" | sed 's/.* \([^ ]*\/[^ ]*\).*/\1/')" ;;
esac

n=$(adb_ logcat -d -b crash 2>/dev/null | tr -d '\r' | grep -c "Process: $PKG")
[ "$n" = 3 ] && ok "no crash of the agent besides the three made" || bad "$n crashes (3 made)"
api -X DELETE "$API/api/v1/devices/$dev" >/dev/null 2>&1 || true
adb_ emu kill >/dev/null 2>&1 || true
echo "== $pass passed, $fail failed"
[ "$fail" = 0 ]
