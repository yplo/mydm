#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: pausing work apps (command pause_work_apps, sent by compliance plans; docs/design/
# compliance-configuration.md "How actions are built") on the emulator. Wipes and boots the AVD,
# makes a company-owned work profile with pm/dpm (as work-profile-emulator-test.sh part 2 does),
# enrolls it, then: `pause_work_apps {paused: true}` suspends the apps a person can open in the work
# profile but never the agent, shows a notification and keeps the personal side untouched; the pause
# survives a policy round; `{paused: false}` resumes them; bad params are refused by the server.
#
#   API=http://127.0.0.1:8080 DEVICE_URL=http://10.0.2.2:8081 ADMIN=<token> [AVD=mdm35] [SHOTS=<dir>] \
#     APK=<offline debug APK> sh android/scripts/pause-work-apps-emulator-test.sh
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
APK=${APK:-android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk}
: "${ADMIN:?set ADMIN to the test server's admin token}"
SHOTS=${SHOTS:-}
PKG=net.yplo.mydm.agent
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
adb_() { MSYS_NO_PATHCONV=1 "$ADB" -s "$SERIAL" "$@"; }
api() { curl -fsS -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' "$@"; }
py() { python -c "import sys,json; d=json.load(sys.stdin); $1"; }
shot() { [ -n "$SHOTS" ] && mkdir -p "$SHOTS" && adb_ exec-out screencap -p > "$SHOTS/$1" && echo "screenshot $1"; }
sync_now() { [ -n "${WP:-}" ] && adb_ shell am broadcast --user "$WP" -n "$PKG/.sync.SyncNowReceiver" >/dev/null 2>&1; }
agent_log() { adb_ logcat -d -b main,system,crash 2>/dev/null | tr -d '\r' | grep -E ' mdm\.[a-z]+ *:|mydm|AndroidRuntime: (FATAL|java|Caused)' | tail -n 40 | sed 's/^/   log: /'; }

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

# Apps a person can open in user $1 (package names).
launchable() {
  adb_ shell cmd package query-activities --brief --user "$1" -a android.intent.action.MAIN -c android.intent.category.LAUNCHER 2>/dev/null \
    | tr -d '\r' | sed -n 's#^ *\([A-Za-z0-9_.]*\)/.*#\1#p' | sort -u
}
# Whether package $2 is suspended for user $1.
is_suspended() {
  adb_ shell dumpsys package "$2" 2>/dev/null | tr -d '\r' | awk -v u="$1" '
    $0 ~ "^ *User " u ":" { if ($0 ~ /suspended=true/) found=1 } END { exit !found }'
}
count_suspended() { # $1 = user; counts the launchable apps suspended there
  n=0
  for p in $(launchable "$1"); do is_suspended "$1" "$p" && n=$((n + 1)); done
  echo "$n"
}
command() { # $1 = params JSON; waits for the result, prints status and detail
  cid=$(api -d "{\"type\":\"pause_work_apps\",\"params\":$1}" "$API/devices/$dev/commands" | py "print(d['id'])")
  for i in $(seq 1 40); do
    r=$(api "$API/devices/$dev/commands?limit=10" | py "c=[c for c in (d['items'] if isinstance(d,dict) else d) if c['id']=='$cid'][0]; print(c['status'], c.get('detail') or c.get('result') or '')")
    case "$r" in pending*|queued*|sent*|"") ;; *) echo "$r"; return 0 ;; esac
    sync_now
    sleep 3
  done
  echo "timeout"
}

run=$(date +%s)
echo "== server checks"
code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"type":"pause_work_apps","params":{}}' "$API/devices/00000000-0000-0000-0000-000000000000/commands")
[ "$code" = 400 ] || [ "$code" = 404 ] && ok "command without params.paused refused ($code)" || bad "answered $code"

echo "== company-owned work profile ($AVD)"
boot
adb_ install -r "$APK" >/dev/null && ok "agent installed" || bad "install"
gid=$(api -d "{\"name\":\"pause-$run\"}" "$API/device-groups" | py "print(d['id'])")
tok=$(api -d "{\"platform\":\"android\",\"device_group_id\":\"$gid\",\"management_mode\":\"cope_work_profile\"}" "$API/enrollment-tokens" | py "print(d['token'])")
out=$(adb_ shell pm create-user --profileOf 0 --managed Work 2>&1 | tr -d '\r')
WP=$(printf '%s' "$out" | sed -n 's/.*id \([0-9]*\).*/\1/p')
[ -n "$WP" ] && ok "work profile made (user $WP)" || { bad "pm create-user: $out"; exit 1; }
adb_ shell pm install-existing --user "$WP" "$PKG" >/dev/null
adb_ shell dpm set-profile-owner --user "$WP" "$PKG/.AdminReceiver" >/dev/null
adb_ shell dpm mark-profile-owner-on-organization-owned-device --user "$WP" "$PKG/.AdminReceiver" >/dev/null
adb_ shell am start-user -w "$WP" >/dev/null 2>&1 || adb_ shell am start-user "$WP" >/dev/null 2>&1
sleep 5
adb_ shell am start --user "$WP" -n "$PKG/.provisioning.AdbEnrollActivity" --es server_url "$DEVICE_URL" \
  --es enroll_token "$tok" --es management_mode cope_work_profile >/dev/null
dev=""
for i in $(seq 1 60); do
  dev=$(api "$API/devices?device_group_id=$gid" | py "i=d['items'] if isinstance(d,dict) else d; print(i[0]['id'] if i else '')" 2>/dev/null)
  [ -n "$dev" ] && break
  sleep 3
  sync_now
done
[ -n "$dev" ] && ok "enrolled ($dev)" || { bad "did not enroll"; agent_log; adb_ emu kill; exit 1; }

apps=$(launchable "$WP" | grep -v "^$PKG\$")
napps=$(printf '%s\n' "$apps" | grep -c .)
[ "$napps" -gt 0 ] && ok "$napps apps a person can open in the work profile" || bad "no launchable work apps to pause"
personal=$(launchable 0 | grep -v "^$PKG\$" | head -n 1)

echo "== pause"
r=$(command '{"paused":true}')
echo "   $r"
case "$r" in done*) ok "pause_work_apps acknowledged done" ;; *) bad "pause: $r"; agent_log ;; esac
n=$(count_suspended "$WP")
[ "$n" -gt 0 ] && ok "$n of $napps work apps suspended" || bad "no work app suspended"
is_suspended "$WP" "$PKG" && bad "the agent suspended itself" || ok "the agent stays usable"
[ -n "$personal" ] && { is_suspended 0 "$personal" && bad "personal app $personal suspended" || ok "personal side untouched ($personal)"; }
adb_ shell dumpsys notification --noredact 2>/dev/null | tr -d '\r' | grep -q "Work apps paused" && ok "notification shown" || bad "no notification"
shot android-work-apps-paused.png

echo "== a policy round keeps the pause"
for i in 1 2 3; do sync_now; sleep 3; done
n2=$(count_suspended "$WP")
[ "$n2" -ge "$n" ] && ok "still $n2 suspended after a round" || {
  bad "round resumed apps ($n2 of $n)"
  for p in $(launchable "$WP"); do is_suspended "$WP" "$p" || echo "   not suspended: $p"; done
}

echo "== resume"
r=$(command '{"paused":false}')
echo "   $r"
case "$r" in done*) ok "resume acknowledged done" ;; *) bad "resume: $r" ;; esac
n3=$(count_suspended "$WP")
[ "$n3" = 0 ] && ok "every work app resumed" || bad "$n3 still suspended"
adb_ shell dumpsys notification --noredact 2>/dev/null | tr -d '\r' | grep -q "Work apps resumed" && ok "resume notification shown" || bad "no resume notification"

echo "== clean up"
adb_ emu kill >/dev/null 2>&1 || true
echo "== pause work apps on the emulator: $pass passed, $fail failed"
[ "$fail" = 0 ]
