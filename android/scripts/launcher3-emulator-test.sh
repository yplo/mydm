#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: the Launcher3 fork (android/launcher3/README.md) runs as the home app on the emulator.
# Wipes and boots the AVD headless, installs the agent, enables the fork's home activity (shipped
# disabled), starts it and checks that it loads its workspace, shows the installed apps in All
# apps, survives a rotation and a restart of its process, without a crash in the log; then disables
# it again and checks the system launcher is home. Needs no server.
#
# It does not make the fork the home app: Android's home role takes only an exported activity, and
# the fork's stays unexported. A kiosk makes it home as device owner with
# addPersistentPreferredActivity, as backend/KioskManager does for KioskActivity.
#
#   APK=<offline debug APK> [SHOTS=<dir>] sh android/scripts/launcher3-emulator-test.sh
#
# Always targets $SERIAL: a real phone may be attached too. Shuts the emulator down at the end.
set -u
# Git Bash would turn /sdcard/... arguments into Windows paths.
export MSYS_NO_PATHCONV=1
AVD=${AVD:-mdm35}
SDK=${ANDROID_SDK:-$HOME/AppData/Local/Android/Sdk}
ADB=${ADB:-$SDK/platform-tools/adb.exe}
EMU=${EMU:-$SDK/emulator/emulator.exe}
SERIAL=${SERIAL:-emulator-5554}
APK=${APK:-android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk}
SHOTS=${SHOTS:-}
PKG=net.yplo.mydm.agent
HOME_ACT=$PKG/com.android.launcher3.Launcher
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
adb_() { "$ADB" -s "$SERIAL" "$@"; }
shot() { [ -n "$SHOTS" ] && adb_ exec-out screencap -p > "$SHOTS/$1" && echo "screenshot $1"; }
resumed() { adb_ shell dumpsys activity activities 2>/dev/null | tr -d '\r' | grep -E "topResumedActivity|mResumedActivity" | head -1; }
in_fork() {
  for i in $(seq 1 20); do
    resumed | grep -q "com.android.launcher3.Launcher" && return 0
    sleep 1
  done
  return 1
}
start_fork() { adb_ shell am start -W -n "$HOME_ACT" >/dev/null 2>&1; }
homes() { adb_ shell cmd package query-activities --brief -a android.intent.action.MAIN -c android.intent.category.HOME 2>/dev/null | tr -d '\r'; }
crashes() { adb_ logcat -d -b crash 2>/dev/null | tr -d '\r' | grep -c "Process: $PKG"; }
ui_text() { adb_ shell uiautomator dump /sdcard/ui.xml >/dev/null 2>&1; adb_ shell cat /sdcard/ui.xml 2>/dev/null | tr -d '\r'; }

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
# Android refuses `pm enable` of a single component from the shell unless the
# app is test-only; as root it is allowed (google_apis images; in a real kiosk
# the agent enables the activity itself).
adb_ root >/dev/null 2>&1
sleep 3
adb_ wait-for-device
adb_ logcat -c -b all >/dev/null 2>&1

echo "== install"
adb_ install -r "$APK" >/dev/null && ok "agent installed" || bad "install"
homes | grep -q "com.android.launcher3.Launcher" && bad "disabled launcher offered as home" || ok "home activity ships disabled, not offered as home"

echo "== the fork started"
adb_ shell pm enable "$HOME_ACT" >/dev/null && ok "home activity enabled" || bad "pm enable"
homes | grep -q "com.android.launcher3.Launcher" && ok "enabled launcher is a home candidate" || bad "enabled launcher not a home candidate"
start_fork
in_fork && ok "Launcher3 fork is on screen" || bad "fork not on screen: $(resumed)"
sleep 5
shot android-kiosk-launcher3-home.png
ui=$(ui_text)
echo "$ui" | grep -q "$PKG:id/workspace\|resource-id=\"$PKG:id/hotseat\"" && ok "workspace and hotseat drawn" || bad "no workspace in the window"

echo "== all apps"
adb_ shell input swipe 540 1800 540 400 300
sleep 3
ui=$(ui_text)
echo "$ui" | grep -q "$PKG:id/apps_view" && ok "All apps opened" || bad "All apps did not open"
for app in Settings Chrome; do
  echo "$ui" | grep -q "text=\"$app\"" && ok "All apps lists $app" || bad "All apps without $app"
done
shot android-kiosk-launcher3-all-apps.png
adb_ shell input keyevent KEYCODE_BACK

echo "== rotation and a restarted process"
adb_ shell settings put system accelerometer_rotation 0
adb_ shell settings put system user_rotation 1
sleep 4
in_fork && ok "still on screen after rotating" || bad "lost on rotation: $(resumed)"
adb_ shell settings put system user_rotation 0
sleep 2
adb_ shell am force-stop "$PKG"
start_fork
in_fork && ok "starts again after its process was stopped" || bad "did not come back: $(resumed)"

n=$(crashes)
[ "$n" = 0 ] && ok "no crash of the agent's process" || { bad "$n crashes"; adb_ logcat -d -b crash | tr -d '\r' | head -40; }

echo "== undo"
adb_ shell pm disable "$HOME_ACT" >/dev/null && ok "home activity disabled again" || bad "pm disable"
adb_ shell input keyevent KEYCODE_HOME
sleep 3
resumed | grep -q "com.android.launcher3.Launcher" && bad "fork still on screen after disabling" || ok "system launcher is home"
homes | grep -q "com.android.launcher3.Launcher" && bad "disabled launcher still a home candidate" || ok "disabled launcher no longer a home candidate"

adb_ emu kill >/dev/null 2>&1 || true
echo "== $pass passed, $fail failed"
[ "$fail" = 0 ]
