#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: android.branding@1 (PLAN.md, "Branding images") on the emulator.
# Wipes and boots the AVD headless, makes the agent device owner, publishes a home screen and a lock
# screen wallpaper with "users can't change them", enrolls, and checks that the setting is applied,
# that Android shows new wallpapers and blocks the picker (DISALLOW_SET_WALLPAPER); photographs the
# home and lock screen; then publishes an empty version: restriction gone, wallpaper back to the
# system's.
#
#   API=http://127.0.0.1:18780 DEVICE_URL=http://10.0.2.2:18781 ADMIN=<token> \
#     HOME_IMG=<jpg/png> LOCK_IMG=<jpg/png> [SHOTS=<dir>] APK=<offline debug APK> \
#     sh android/scripts/branding-emulator-test.sh
#
# Always targets $SERIAL: a real phone may be attached too.
set -u
AVD=${AVD:-mdm35}
SDK=${ANDROID_SDK:-$HOME/AppData/Local/Android/Sdk}
ADB=${ADB:-$SDK/platform-tools/adb.exe}
EMU=${EMU:-$SDK/emulator/emulator.exe}
SERIAL=${SERIAL:-emulator-5554}
API=${API:-http://127.0.0.1:18780}/api/v1
DEVICE_URL=${DEVICE_URL:-http://10.0.2.2:18781}
APK=${APK:-android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk}
: "${ADMIN:?set ADMIN to the admin token of the test server}"
: "${HOME_IMG:?set HOME_IMG to a picture}"
: "${LOCK_IMG:?set LOCK_IMG to a picture}"
SHOTS=${SHOTS:-}
PKG=net.yplo.mydm.agent
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
adb_() { "$ADB" -s "$SERIAL" "$@"; }
api() { curl -fsS -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' "$@"; }
py() { python -c "import sys,json; d=json.load(sys.stdin); $1"; }
sync_now() { adb_ shell am broadcast -n "$PKG/.sync.SyncNowReceiver" >/dev/null 2>&1; }
upload() { curl -fsS -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/octet-stream' -H "X-Filename: $(basename "$1")" --data-binary @"$1" "$API/content/images" | py "print(json.dumps({'sha256': d['sha256'], 'size': d['size'], 'name': d['filename']}))"; }
DP="${TMPDIR:-/tmp}/mdm-brand-dp.txt"
restriction_on() {
  adb_ shell dumpsys device_policy 2>/dev/null | tr -d '\r' > "$DP"
  if grep -q "UserRestrictionPolicyKey" "$DP"; then
    grep -A8 "userRestriction_$1$" "$DP" | grep -A1 "Resolved Policy" | grep -q "mValue= true"
  else
    grep -q "$1" "$DP"
  fi
}
# Wallpaper ids for the home (system) and lock screen, as dumpsys prints them.
wall_ids() { adb_ shell dumpsys wallpaper 2>/dev/null | tr -d '\r' | awk '/^System wallpaper state/{w="home"} /^Lock wallpaper state/{w="lock"} /^Fallback/{w=""} w && /User 0: id=/{sub(/.*id=/,""); sub(/:.*/,""); printf "%s=%s ", w, $0} w=="lock" && /null entry/{printf "lock=none "}'; }
shot() { [ -n "$SHOTS" ] && adb_ exec-out screencap -p > "$SHOTS/$1" && echo "screenshot $1"; }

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
# The agent is a home app too (kiosk): keep the Pixel Launcher as home for the screenshots.
adb_ shell cmd package set-home-activity com.google.android.apps.nexuslauncher/.NexusLauncherActivity >/dev/null 2>&1
before=$(wall_ids)
echo "   wallpaper ids before: $before"

echo "== policy"
home=$(upload "$HOME_IMG") && lock=$(upload "$LOCK_IMG") && ok "images uploaded" || bad "upload"
run=$(date +%s)
gid=$(api -d "{\"name\":\"branding-android-$run\"}" "$API/device-groups" | py "print(d['id'])")
pid=$(api -d "{\"name\":\"Wallpaper $run\"}" "$API/policies" | py "print(d['id'])")
v=$(api -d "{\"settings\":[{\"type\":\"android.branding@1\",\"id\":\"default\",\"value\":{\"home_screen\":$home,\"lock_screen\":$lock,\"prevent_changes\":true}}]}" "$API/policies/$pid/versions" | py "print(d['version'])")
[ "$v" = 1 ] && ok "published v1" || bad "publish"
api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":1,\"priority\":10}]}" "$API/device-groups/$gid/policies" >/dev/null
tok=$(api -d "{\"platform\":\"android\",\"device_group_id\":\"$gid\"}" "$API/enrollment-tokens" | py "print(d['token'])")
adb_ shell am start -n "$PKG/.provisioning.AdbEnrollActivity" --es server_url "$DEVICE_URL" --es enroll_token "$tok" >/dev/null

dev=""
state() { api "$API/devices/$dev/reports" | py "r=d[0] if isinstance(d,list) else d['items'][0]; print(' '.join(s['type']+'='+s['state'] for s in r['settings']))"; }
for i in $(seq 1 60); do
  dev=$(api "$API/devices?device_group_id=$gid" | py "i=d['items'] if isinstance(d,dict) else d; print(i[0]['id'] if i else '')" 2>/dev/null)
  [ -n "$dev" ] && state 2>/dev/null | grep -qE 'android.branding@1=(applied|compliant)' && break
  sleep 3
  sync_now
done
[ -n "$dev" ] && ok "enrolled" || { bad "did not enroll"; exit 1; }
echo "   state: $(state)"
state | grep -qE 'android.branding@1=(applied|compliant)' && ok "wallpaper setting applied" || bad "not applied: $(state)"
after=$(wall_ids)
echo "   wallpaper ids after: $after"
[ "$after" != "$before" ] && ok "Android has new wallpapers" || bad "wallpaper ids unchanged"
restriction_on no_set_wallpaper && ok "wallpaper picker blocked" || bad "DISALLOW_SET_WALLPAPER not set"
sync_now
sleep 8
[ "$(wall_ids)" = "$after" ] && ok "next sync leaves them (compliant)" || bad "set again on every sync"
if [ -n "$SHOTS" ]; then
  mkdir -p "$SHOTS"
  adb_ shell input keyevent KEYCODE_HOME
  sleep 3
  shot android-branding-home.png
  adb_ shell input keyevent KEYCODE_POWER
  sleep 2
  adb_ shell input keyevent KEYCODE_POWER
  sleep 3
  shot android-branding-lock.png
  adb_ shell input keyevent KEYCODE_MENU
fi

echo "== dropped"
api -d '{"settings":[]}' "$API/policies/$pid/versions" >/dev/null
api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":2,\"priority\":10}]}" "$API/device-groups/$gid/policies" >/dev/null
for i in $(seq 1 20); do
  sync_now
  sleep 4
  restriction_on no_set_wallpaper || break
done
restriction_on no_set_wallpaper && bad "picker still blocked" || ok "picker allowed again"
[ "$(wall_ids)" != "$after" ] && ok "wallpaper cleared back to the system's" || bad "wallpaper still ours"

adb_ emu kill >/dev/null 2>&1 || true
echo "== android.branding@1 on the emulator: $pass passed, $fail failed"
[ "$fail" = 0 ]
