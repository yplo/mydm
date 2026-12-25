#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: Android work profiles on the emulator (contract §31, docs/design/android-management-modes.md
# "Build spec: work profiles").
#
# Part 1, personal phone (BYOD): wipes and boots the AVD headless, installs the agent on the personal
# side (not as an owner), opens a BYOD link's mydm://enroll address, checks the setup screen shows the
# server and the privacy notes, taps "Set up work profile" and walks Android's own setup (falling back
# to a scripted work profile through pm/dpm when the system screens differ), then checks: the device
# enrolls as byod_work_profile with no serial, IMEI or network in its inventory; a policy's settings land
# where their scope says (password in the work profile, screen lock on the parent, kiosk not allowed,
# android.work_profile@1 blocks copy and paste into the personal side); `wipe` removes only the work
# profile and the personal side keeps the app.
# With NOTICES=1 (docs/design/android-work-profile-follow-ups.md, parts 1, 3 and 4) part 1 instead
# checks: the personal side's notice key reaches the server at enrollment, Wi-Fi networks reach the
# work profile only with allowOnPersonalDevices, work apps turned off are told by the personal side
# and a sync of the work side turns them back on, and a work profile the person removes retires
# the device. Quiet mode is switched with scripts/wp/QuietMode.java through app_process as the shell user (it holds MODIFY_QUIET_MODE; as root the package check fails).
# Part 2, company-owned work profile (COPE, scripted: a profile owner marked organisation-owned by
# dpm): enrolls as cope_work_profile, restrictions with scope personal reach the personal side, and
# `remove_work_profile` removes the profile.
#
#   API=http://127.0.0.1:8080 DEVICE_URL=http://10.0.2.2:8081 ADMIN=<token> [AVD=mdm35] [SHOTS=<dir>] \
#     APK=<offline debug APK> sh android/scripts/work-profile-emulator-test.sh
#
# Always targets $SERIAL: a real phone may be attached too. The run wipes the AVD.
set -u
AVD=${AVD:-mdm35}
SDK=${ANDROID_SDK:-$HOME/AppData/Local/Android/Sdk}
ADB=${ADB:-$SDK/platform-tools/adb.exe}
EMU=${EMU:-$SDK/emulator/emulator.exe}
SERIAL=${SERIAL:-emulator-5554}
API_BASE=${API:-http://127.0.0.1:8080}
API=$API_BASE/api/v1
DEVICE_URL=${DEVICE_URL:-http://10.0.2.2:8081}
HOST_DEVICE_URL=${HOST_DEVICE_URL:-http://127.0.0.1:8081}
APK=${APK:-android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk}
: "${ADMIN:?set ADMIN to the admin token of the test server}"
SHOTS=${SHOTS:-}
NOTICES=${NOTICES:-}
JDK=${JDK:-/c/Program Files/Android/Android Studio/jbr}
BUILD_TOOLS=${BUILD_TOOLS:-$(ls -d "$SDK"/build-tools/* | tail -n1)}
WORK=${TMPDIR:-/tmp}/mydm-wp-next
win() { cygpath -w "$1" 2>/dev/null || echo "$1"; }
PKG=net.yplo.mydm.agent
. "$(dirname "$0")/ui.sh"
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
adb_() { MSYS_NO_PATHCONV=1 "$ADB" -s "$SERIAL" "$@"; }
api() { curl -fsS -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' "$@"; }
py() { python -c "import sys,json; d=json.load(sys.stdin); $1"; }
shot() { [ -n "$SHOTS" ] && mkdir -p "$SHOTS" && adb_ exec-out screencap -p > "$SHOTS/$1" && echo "screenshot $1"; }
# The managed profile's user id, empty when there is none.
profile_user() { adb_ shell pm list users 2>/dev/null | tr -d '\r' | grep -v 'UserInfo{0:' | sed -n 's/.*UserInfo{\([0-9]*\):.*/\1/p' | head -n1; }
sync_now() { [ -n "${WP:-}" ] && adb_ shell am broadcast --user "$WP" -n "$PKG/.sync.SyncNowReceiver" >/dev/null 2>&1; }
restriction_on() { adb_ shell dumpsys user 2>/dev/null | tr -d '\r' | awk -v u="$1" -v r="$2" '
  $0 ~ "UserInfo\\{" u ":" {inside=1; next} inside && /UserInfo\{/ {inside=0} inside && index($0, r) {found=1} END {exit !found}'; }

boot() {
  adb_ emu kill >/dev/null 2>&1 || true
  sleep 3
  "$EMU" -avd "$AVD" -no-window -no-audio -no-snapshot -no-boot-anim -gpu swiftshader_indirect -wipe-data >/dev/null 2>&1 &
  sleep 10
  adb_ wait-for-device
  for i in $(seq 1 150); do
    [ "$(adb_ shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ] && break
    sleep 3
  done
  adb_ shell input keyevent KEYCODE_WAKEUP
  adb_ shell wm dismiss-keyguard >/dev/null 2>&1
}

# Scripted work profile (pm/dpm), for COPE and as the fallback when Android's setup screens can't be
# walked: makes the profile, gives it the agent, makes it profile owner and enrolls with the token.
scripted_profile() {
  out=$(adb_ shell pm create-user --profileOf 0 --managed Work 2>&1 | tr -d '\r')
  WP=$(printf '%s' "$out" | sed -n 's/.*id \([0-9]*\).*/\1/p')
  [ -n "$WP" ] || { echo "   pm create-user: $out"; return 1; }
  adb_ shell pm install-existing --user "$WP" "$PKG" >/dev/null
  adb_ shell dpm set-profile-owner --user "$WP" "$PKG/.AdminReceiver" >/dev/null || return 1
  [ "${1:-}" = cope ] && { adb_ shell dpm mark-profile-owner-on-organization-owned-device --user "$WP" "$PKG/.AdminReceiver" >/dev/null || return 1; }
  adb_ shell am start-user -w "$WP" >/dev/null 2>&1 || adb_ shell am start-user "$WP" >/dev/null 2>&1
  for i in $(seq 1 20); do
    adb_ shell pm list packages --user "$WP" 2>/dev/null | grep -q "$PKG" && break
    sleep 2
  done
  sleep 3
  adb_ shell am start --user "$WP" -n "$PKG/.provisioning.AdbEnrollActivity" --es server_url "$DEVICE_URL"     --es enroll_token "$2" --es management_mode "$( [ "$1" = cope ] && echo cope_work_profile || echo byod_work_profile)" | tr -d '
' | sed 's/^/   /'
}
# What the agent logged, for a failed run.
agent_log() { adb_ logcat -d -b main,system,crash 2>/dev/null | tr -d '
' | grep -E ' mdm\.[a-z]+ *:|ManagedProvisioning|AndroidRuntime: (FATAL|java|Caused)|DevicePolicyManager' | tail -n 60 | sed 's/^/   log: /'; }

wait_device() { # $1 = group id; sets dev
  dev=""
  for i in $(seq 1 60); do
    dev=$(api "$API/devices?device_group_id=$1" | py "i=d['items'] if isinstance(d,dict) else d; print(i[0]['id'] if i else '')" 2>/dev/null)
    [ -n "$dev" ] && return 0
    sleep 3
    sync_now
  done
  return 1
}
state() { api "$API/devices/$dev/reports" | py "r=d[0] if isinstance(d,list) else d['items'][0]; print(' '.join(s['type']+('/'+s['scope'] if s.get('scope') else '')+'='+s['state'] for s in r['settings']))"; }
wait_state() { # waits until the report holds $1 (a type=state pair)
  for i in $(seq 1 40); do
    state 2>/dev/null | grep -q "$1" && return 0
    sync_now
    sleep 3
  done
  return 1
}
command_done() { # $1 = command type; waits for status done
  cid=$(api -d "{\"type\":\"$1\"}" "$API/devices/$dev/commands" | py "print(d['id'])")
  for i in $(seq 1 40); do
    api "$API/devices/$dev/commands?limit=5" | py "print(any(c['id']=='$cid' and c['status']=='done' for c in d))" | grep -q True && return 0
    sync_now
    sleep 3
  done
  return 1
}
gone_profile() { # waits up to a minute for the work profile to go
  for i in $(seq 1 20); do
    [ -z "$(profile_user)" ] && return 0
    sleep 3
  done
  adb_ shell pm list users | tr -d '
' | sed 's/^/   /'
  return 1
}
publish() { # $1 = policy id, $2 = settings JSON, $3 = group id
  out=$(curl -sS -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' -d "{\"settings\":$2}" "$API/policies/$1/versions")
  v=$(printf '%s' "$out" | py "print(d['version'])" 2>/dev/null)
  [ -n "$v" ] || { bad "policy publish: $out"; return 1; }
  ok "policy published (v$v)"
  api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$1\",\"version\":$v,\"priority\":10}]}" "$API/device-groups/$3/policies" >/dev/null
}

run=$(date +%s)
SETTINGS='[{"type":"android.password@1","id":"default","value":{"passwordMinimumLength":6,"passwordQuality":"NUMERIC"}},
 {"type":"android.screen_lock@1","id":"default","scope":"personal","value":{"maximumTimeToLock":"120000"}},
 {"type":"android.kiosk@1","id":"default","value":{"mode":"single_app","apps":["com.android.settings"]}},
 {"type":"android.work_profile@1","id":"default","value":{"crossProfileCopyPaste":"COPY_FROM_WORK_TO_PERSONAL_DISALLOWED","profileName":"Lab work"}}]'
WIFI=',{"type":"android.wifi@1","id":"allowed","value":{"GUID":"lab-allowed","Type":"WiFi","allowOnPersonalDevices":true,"WiFi":{"SSID":"MyDM-Lab-Allowed","Security":"WPA-PSK","Passphrase":"labpassword1","AutoConnect":false}}},
 {"type":"android.wifi@1","id":"kept","value":{"GUID":"lab-kept","Type":"WiFi","WiFi":{"SSID":"MyDM-Lab-Kept","Security":"WPA-PSK","Passphrase":"labpassword1","AutoConnect":false}}}]'
[ -n "$NOTICES" ] && SETTINGS="${SETTINGS%]}$WIFI"

echo "== public page"
code=$(curl -s -o /dev/null -w '%{http_code}' "$HOST_DEVICE_URL/mdm/byod")
[ "$code" = 200 ] && ok "/mdm/byod is served" || bad "/mdm/byod answered $code"
curl -s "$HOST_DEVICE_URL/mdm/byod" | grep -q 'intent://enroll' && ok "page builds the app link from the fragment" || bad "page has no app link"

echo "== part 1: personal phone ($AVD)"
boot
adb_ install -r "$APK" >/dev/null && ok "agent installed on the personal side" || bad "install"
gid=$(api -d "{\"name\":\"byod-$run\"}" "$API/device-groups" | py "print(d['id'])")
pid=$(api -d "{\"name\":\"Work profile $run\"}" "$API/policies" | py "print(d['id'])")
publish "$pid" "$SETTINGS" "$gid"
# The BYOD link needs an Android agent release on the server (the page's download).
curl -fsS -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/vnd.android.package-archive'   --data-binary "@$APK" "$API/agent-releases/android" >/dev/null 2>&1 || true
code=$(curl -s -o /dev/null -w '%{http_code}' "$HOST_DEVICE_URL/mdm/byod/app.apk")
[ "$code" = 200 ] && ok "the page's app download is served" || echo "   (no app download: $code)"
byod=$(api -d "{\"device_group_id\":\"$gid\",\"max_uses\":2}" "$API/enrollment/android-byod" 2>/dev/null)
if [ -n "$byod" ]; then
  ok "BYOD link generated"
  tok=$(printf '%s' "$byod" | py "print(d['token'])")
  printf '%s' "$byod" | py "print(d['link'])" | grep -q "/mdm/byod#s=" && ok "token only in the link's fragment" || bad "link: $byod"
else
  # No agent release uploaded on this server: a token bound to the mode does the same.
  echo "   (no BYOD link: no Android agent release on the server; using a byod token)"
  tok=$(api -d "{\"platform\":\"android\",\"device_group_id\":\"$gid\",\"management_mode\":\"byod_work_profile\",\"max_uses\":2}" "$API/enrollment-tokens" | py "print(d['token'])")
fi
# A fully managed enrollment with this token is refused.
deny=$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d "{\"token\":\"$tok\",\"platform\":\"android\",\"hostname\":\"x\",\"management_mode\":\"fully_managed\"}" "$HOST_DEVICE_URL/device/v1/enroll")
[ "$deny" = 403 ] && ok "BYOD token refuses a fully managed enrollment" || bad "fully managed enrollment answered $deny"

link="mydm://enroll?s=$(python -c "import urllib.parse,sys; print(urllib.parse.quote(sys.argv[1], safe=''))" "$DEVICE_URL")&t=$tok"
adb_ shell am start -a android.intent.action.VIEW -d "'$link'" >/dev/null
sleep 4
ui_has "Set up work profile" && ok "setup screen opened by the link" || bad "setup screen not shown"
ui_dump; grep -q "10.0.2.2" "${TMPDIR:-/tmp}/mdm-ui.xml" && ok "shows the server" || bad "server not shown"
shot android-work-profile-setup.png
ui_tap "Set up work profile"
WP=""
for i in $(seq 1 40); do
  WP=$(profile_user)
  [ -n "$WP" ] && break
  for b in "Accept & continue" "ACCEPT & CONTINUE" "Accept and continue" "Next" "NEXT" "Continue" "Accept" "Set up"; do
    ui_tap "$b" >/dev/null 2>&1 && break
  done
  sleep 3
done
if [ -n "$WP" ]; then
  ok "Android made the work profile (user $WP)"
  # Android hands the profile to the agent (ADMIN_POLICY_COMPLIANCE and PROFILE_PROVISIONING_COMPLETE)
  # only after the person leaves its last setup screen, as a real user would.
  for i in $(seq 1 30); do
    adb_ shell dumpsys activity activities 2>/dev/null | grep -E 'mResumedActivity|topResumedActivity' | grep -qi managedprovisioning || break
    for b in "Done" "DONE" "Next" "NEXT" "Finish" "Continue" "Got it" "OK" "Ok"; do
      ui_tap "$b" >/dev/null 2>&1 && break
    done
    sleep 3
  done
else
  echo "   Android's setup did not finish; screen:"; ui_dump; grep -o 'text="[^"]*"' "${TMPDIR:-/tmp}/mdm-ui.xml" | grep -v 'text=""' | head -n 15 | sed 's/^/     /'
  shot android-work-profile-setup-stuck.png
  adb_ logcat -d -b main,system,crash 2>/dev/null | tr -d '
' | grep -iE 'ManagedProvisioning|Provision|DevicePolicyManager|mdm\.' | grep -v SyncNowReceiver | tail -n 50 | sed 's/^/   log: /'
  echo "   NOTE: Android's setup did not finish on the emulator; using a scripted work profile"
  adb_ shell input keyevent KEYCODE_HOME
  scripted_profile byod "$tok" || bad "scripted profile"
fi
wait_device "$gid" && ok "enrolled" || { bad "did not enroll"; agent_log; adb_ emu kill; exit 1; }
api "$API/devices/$dev" | py "print(d.get('management_mode'))" | grep -q byod_work_profile && ok "device is byod_work_profile" || bad "mode: $(api "$API/devices/$dev")"
inv=$(api "$API/devices/$dev/inventory")
printf '%s' "$inv" | grep -qE '"serial"|"imeis"|"mac_addresses"' && bad "inventory holds hardware ids" || ok "no serial, IMEI or MAC in the inventory"
printf '%s' "$inv" | py "s=d.get('sections',d); print('network' in s)" | grep -q True && bad "inventory holds networks" || ok "no network section"
wait_state 'android.work_profile@1=' || true
echo "   state: $(state)"
state | grep -qE 'android.password@1(/device)?=(compliant|applied|pending)' && ok "password policy set in the work profile (pending until the user sets a work password)" || bad "password"
state | grep -qE 'android.screen_lock@1/personal=(compliant|applied)' && ok "screen lock applied on the parent" || bad "screen lock (personal)"
state | grep -qE 'android.kiosk@1(/device)?=not_allowed' && ok "kiosk not allowed on a work profile" || bad "kiosk"
state | grep -qE 'android.work_profile@1(/device)?=(compliant|applied)' && ok "android.work_profile@1 applied" || bad "work_profile"
restriction_on "$WP" no_cross_profile_copy_paste && ok "copy and paste to personal apps blocked" || bad "copy-paste restriction missing"
restriction_on 0 no_cross_profile_copy_paste && bad "restriction leaked to the personal side" || ok "personal side has no work restrictions"
store_icon() { adb_ shell cmd package query-activities --user "$1" --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER 2>/dev/null | grep -q "$PKG/.*StoreLauncher"; }
store_icon "$WP" && ok "MyDM Store is among the work apps" || bad "no store icon in the work profile"
store_icon 0 && bad "an empty store on the personal side" || ok "no store icon on the personal side"
shot android-work-profile-status.png

if [ -n "$NOTICES" ]; then
  echo "== notices from the personal side"
  if api "$API/audit?limit=200" | grep -q '"made_by":"device"'; then ok "the personal side's notice key reached the server"; else bad "no notice key registered"; fi
  state | grep -qE 'android.wifi@1(/device)?=(compliant|applied)' && ok "Wi-Fi with allowOnPersonalDevices added from the work profile" || bad "allowed Wi-Fi: $(state)"
  state | grep -qE 'android.wifi@1(/device)?=not_allowed' && ok "Wi-Fi without the opt-in not allowed" || bad "kept Wi-Fi: $(state)"
  adb_ shell cmd wifi list-networks 2>/dev/null | tr -d '\r' | grep -q 'MyDM-Lab-Allowed' && ok "the phone has the allowed network" || echo "   (cmd wifi list-networks does not show it: $(adb_ shell cmd wifi list-networks 2>/dev/null | tr -d '\r' | head -n 5))"
  mkdir -p "$WORK/cls"
  "$JDK/bin/javac" --release 11 -cp "$(win "$(ls -d "$SDK"/platforms/android-3[5-9]* | head -n1)/android.jar")" \
    -d "$(win "$WORK/cls")" "$(dirname "$0")/wp/QuietMode.java" &&
    cmd //c "$(win "$BUILD_TOOLS/d8.bat") --min-api 30 --output $(win "$WORK") $(win "$WORK/cls/net/yplo/mydm/wp/QuietMode.class")" &&
    adb_ push "$(win "$WORK/classes.dex")" /data/local/tmp/wp.dex >/dev/null && ok "quiet mode tool built" || bad "quiet mode tool"
  notice_check() { adb_ shell cmd jobscheduler run -f -u 0 "$PKG" 1101 >/dev/null 2>&1; sleep 8; }
  field() { api "$API/devices/$dev" | py "print(d.get('$1') or '')"; }
  adb_ shell "CLASSPATH=/data/local/tmp/wp.dex app_process /system/bin net.yplo.mydm.wp.QuietMode $WP on" | tr -d '\r' | sed 's/^/   /'
  notice_check
  [ -n "$(field work_off_since)" ] && ok "work apps off: told by the personal side" || { bad "work_off not recorded"; agent_log; }
  shot android-work-profile-work-off.png
  adb_ shell "CLASSPATH=/data/local/tmp/wp.dex app_process /system/bin net.yplo.mydm.wp.QuietMode $WP off" | tr -d '\r' | sed 's/^/   /'
  sleep 5; sync_now; sleep 15; notice_check
  [ -z "$(field work_off_since)" ] && ok "work apps on again: cleared" || bad "work_off_since still set"
  echo "== the person removes the work profile"
  adb_ shell pm remove-user "$WP" | tr -d '\r' | sed 's/^/   /'
  gone_profile && ok "work profile removed" || bad "profile still there"
  notice_check
  [ "$(field status)" = retired ] && ok "device retired after the removed notice" || { bad "status: $(field status)"; agent_log; }
  api "$API/audit?limit=200" | grep -q person_removed_work_profile && ok "audited as person_removed_work_profile" || bad "no audit entry"
  adb_ shell pm list packages --user 0 | grep -q "$PKG" && ok "personal side untouched (app still installed)" || bad "personal app gone"
else
echo "== wipe on a personal phone"
command_done wipe || bad "wipe not acknowledged"
gone_profile && ok "wipe removed only the work profile" || { bad "work profile still there"; agent_log; }
adb_ shell pm list packages --user 0 | grep -q "$PKG" && ok "personal side untouched (app still installed)" || bad "personal app gone"
[ "$(adb_ shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ] && ok "phone was not reset" || bad "phone rebooted"
fi

echo "== part 2: company-owned work profile"
boot
adb_ install -r "$APK" >/dev/null
gid2=$(api -d "{\"name\":\"cope-$run\"}" "$API/device-groups" | py "print(d['id'])")
pid2=$(api -d "{\"name\":\"COPE $run\"}" "$API/policies" | py "print(d['id'])")
publish "$pid2" '[{"type":"android.restrictions@1","id":"default","scope":"personal","value":{"bluetoothConfigDisabled":true}},{"type":"android.password@1","id":"default","value":{"passwordMinimumLength":4,"passwordQuality":"NUMERIC"}}]' "$gid2"
tok2=$(api -d "{\"platform\":\"android\",\"device_group_id\":\"$gid2\",\"management_mode\":\"cope_work_profile\"}" "$API/enrollment-tokens" | py "print(d['token'])")
dev=""
if scripted_profile cope "$tok2"; then ok "company-owned work profile (user $WP)"; else bad "COPE profile"; fi
wait_device "$gid2" && ok "enrolled" || bad "COPE did not enroll"
api "$API/devices/$dev" | py "print(d.get('management_mode'))" | grep -q cope_work_profile && ok "device is cope_work_profile" || bad "mode"
wait_state 'android.restrictions@1/personal=' || true
echo "   state: $(state)"
state | grep -qE 'android.restrictions@1/personal=(compliant|applied)' && ok "personal-side restrictions applied" || bad "restrictions (personal)"
restriction_on 0 no_config_bluetooth && ok "restriction set on the personal side" || bad "no_config_bluetooth missing on user 0"
command_done remove_work_profile || bad "remove_work_profile not acknowledged"
gone_profile && ok "remove_work_profile removed the profile" || { bad "profile still there"; agent_log; }

echo "== clean up"
api -X PUT -d '{"assignments":[]}' "$API/device-groups/$gid/policies" >/dev/null 2>&1
api -X PUT -d '{"assignments":[]}' "$API/device-groups/$gid2/policies" >/dev/null 2>&1
adb_ emu kill >/dev/null 2>&1 || true
echo "== work profiles on the emulator: $pass passed, $fail failed"
[ "$fail" = 0 ]
