#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: wrong clocks and signed server time on the emulator (docs/contracts/v1.md §33).
# Wipes and boots the AVD headless with automatic date and time off, makes the agent device
# owner and enrolls it against the branch test server of server/deploy/lab-time-run.sh with
# mdm.signed_time@1. Checks: a right clock is compared, reported as os.clock and left alone; a
# clock in 2000 is set back by the device owner (DevicePolicyManager.setTime, reason impossible);
# with set_clock never the clock stays in 2000 while the agent keeps syncing; after a reboot (a
# sane clock is compared once a day, counted per boot) a clock two hours fast is corrected with
# when_no_time_source (reason skew); with automatic date and time on the agent leaves it alone.
#
#   sh server/deploy/lab-time-run.sh up
#   ADMIN=$(cat .lab-time/admin.txt) APK=<offline debug APK> sh android/scripts/signed-time-emulator-test.sh
#
# Always targets $SERIAL: a real phone may be attached too.
set -u
AVD=${AVD:-mdm35}
SDK=${ANDROID_SDK:-$HOME/AppData/Local/Android/Sdk}
ADB=${ADB:-$SDK/platform-tools/adb.exe}
EMU=${EMU:-$SDK/emulator/emulator.exe}
SERIAL=${SERIAL:-emulator-5554}
APIBASE=${API:-http://127.0.0.1:18790}
API=$APIBASE/api/v1
DEVICE_URL=${DEVICE_URL:-http://10.0.2.2:18791}
APK=${APK:-android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk}
: "${ADMIN:?set ADMIN to the admin token of the test server}"
PKG=net.yplo.mydm.agent
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
check() { if [ "$1" = 1 ]; then ok "$2"; else bad "$2"; fi; }
adb_() { MSYS_NO_PATHCONV=1 "$ADB" -s "$SERIAL" "$@"; }
api() { curl -fsS -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' "$@"; }
py() { python -c "import sys,json; d=json.load(sys.stdin); $1"; }
sync_now() { adb_ shell am broadcast -n "$PKG/.sync.SyncNowReceiver" >/dev/null 2>&1; }
dev_epoch() { adb_ shell date +%s | tr -d '\r'; }
# Sets the device clock to this Unix time (root).
set_clock() {
  t=$(python -c "import datetime; print(datetime.datetime.fromtimestamp($1, datetime.timezone.utc).strftime('%m%d%H%M%Y.%S'))")
  adb_ shell "TZ=UTC date $t" >/dev/null
  echo "   device clock: $(adb_ shell date -u | tr -d '\r')"
}
near_now() { [ $(( $(dev_epoch) - $(date +%s) )) -lt 60 ] && [ $(( $(date +%s) - $(dev_epoch) )) -lt 60 ]; }
clock_json() { api "$API/devices/$dev/inventory" | py "print(json.dumps(((d.get('sections') or {}).get('os') or {}).get('data',{}).get('clock') or {}))"; }
boot() {
  for i in $(seq 1 150); do
    [ "$(adb_ shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ] && break
    sleep 3
  done
  adb_ root >/dev/null 2>&1; sleep 3; adb_ wait-for-device
}
# Syncs until the device clock is near the real time (or 60 s pass).
sync_until_set() {
  for i in $(seq 1 12); do
    sync_now; sleep 5
    near_now && return 0
  done
  return 1
}
# Syncs and waits until os.clock changes from $1 (or 60 s pass).
sync_until_report() {
  for i in $(seq 1 12); do
    sync_now; sleep 5
    c=$(clock_json); [ "$c" != "$1" ] && [ "$c" != "{}" ] && return 0
  done
  return 1
}

echo "== fresh emulator ($AVD)"
adb_ emu kill >/dev/null 2>&1 || true
sleep 3
"$EMU" -avd "$AVD" -no-window -no-audio -no-snapshot -no-boot-anim -gpu swiftshader_indirect -wipe-data >/dev/null 2>&1 &
sleep 10
adb_ wait-for-device
boot
adb_ shell settings put global auto_time 0
owner=""
for i in 1 2 3 4 5; do  # adbd restarts as root just before: retry until it answers
  adb_ install -r "$APK" >/dev/null 2>&1 && adb_ shell dpm set-device-owner "$PKG/.AdminReceiver" >/dev/null 2>&1 && { owner=1; break; }
  sleep 5
done
[ -n "$owner" ] && ok "agent installed as device owner" || { bad "device owner"; exit 1; }

echo "== policy and enrollment"
run=$(date +%s)
# Many asks in a short run: allow more than the default 6 per device and hour.
api -X PATCH -d '{"values":{"time.max_per_device_hour":60}}' "$API/settings" >/dev/null
gid=$(api -d "{\"name\":\"clock-android-$run\"}" "$API/device-groups" | py "print(d['id'])")
pid=$(api -d "{\"name\":\"Clock $run\"}" "$API/policies" | py "print(d['id'])")
publish() {
  v=$(api -d "{\"settings\":[{\"type\":\"mdm.signed_time@1\",\"id\":\"default\",\"value\":$1}]}" "$API/policies/$pid/versions" | py "print(d['version'])")
  api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":$v,\"priority\":10}]}" "$API/device-groups/$gid/policies" >/dev/null
}
publish '{"set_clock":"impossible_only"}'
tok=$(api -d "{\"platform\":\"android\",\"device_group_id\":\"$gid\"}" "$API/enrollment-tokens" | py "print(d['token'])")
set_clock "$(date +%s)"
adb_ shell am start -n "$PKG/.provisioning.AdbEnrollActivity" --es server_url "$DEVICE_URL" --es enroll_token "$tok" >/dev/null
dev=""
for i in $(seq 1 60); do
  dev=$(api "$API/devices?device_group_id=$gid" | py "i=d['items'] if isinstance(d,dict) else d; print(i[0]['id'] if i else '')" 2>/dev/null)
  [ -n "$dev" ] && [ "$(clock_json)" != "{}" ] && break
  sleep 3
  sync_now
done
[ -n "$dev" ] && ok "enrolled ($dev)" || { bad "did not enroll"; exit 1; }

echo "== 1. a right clock"
c=$(clock_json); echo "   os.clock: $c"
check "$(echo "$c" | py "print(1 if abs(d.get('skew_seconds',99))<30 and d.get('time_source')=='none' and d.get('synced') is False and 'last_correction' not in d else 0)")" \
  "os.clock reported: within 30 s, no time source, not set"

echo "== 2. the clock in 2000"
set_clock 946684800
sync_until_set
near_now && ok "the device owner set the clock back to the server's time" || bad "clock still at $(adb_ shell date -u | tr -d '\r')"
sync_until_report "$c"
c=$(clock_json); echo "   os.clock: $c"
check "$(echo "$c" | py "print(1 if (d.get('last_correction') or {}).get('reason')=='impossible' else 0)")" "the correction is reported as impossible"

echo "== 3. set_clock never"
publish '{"set_clock":"never"}'
sync_now; sleep 10; sync_now; sleep 10
set_clock 946684800
seen0=$(api "$API/devices/$dev" | py "print(d.get('last_seen_at') or d.get('last_seen') or '')")
sync_now; sleep 20; sync_now; sleep 10
y=$(adb_ shell date -u +%Y | tr -d '\r')
[ "$y" = 2000 ] && ok "with set_clock never the clock is left in 2000" || bad "the clock was moved to $y"
seen1=$(api "$API/devices/$dev" | py "print(d.get('last_seen_at') or d.get('last_seen') or '')")
[ -n "$seen1" ] && [ "$seen1" != "$seen0" ] && ok "the agent still syncs with the clock in 2000 ($seen1)" || bad "no sync seen ($seen0 -> $seen1)"

echo "== 4. two hours fast with when_no_time_source (after a reboot)"
publish '{"set_clock":"when_no_time_source","max_skew_seconds":300}'
set_clock "$(date +%s)"
sync_now; sleep 15
adb_ reboot; sleep 10; adb_ wait-for-device; boot
adb_ shell settings put global auto_time 0
before=$(clock_json)
set_clock $(( $(date +%s) + 7200 ))
sync_until_set
near_now && ok "a clock two hours fast is corrected" || bad "clock still at $(adb_ shell date -u | tr -d '\r')"
sync_until_report "$before"
c=$(clock_json); echo "   os.clock: $c"
check "$(echo "$c" | py "print(1 if (d.get('last_correction') or {}).get('reason')=='skew' else 0)")" "the correction is reported as skew"

echo "== 5. automatic date and time on (after a reboot)"
adb_ reboot; sleep 10; adb_ wait-for-device; boot
adb_ shell settings put global auto_time 1
before=$(clock_json)
sync_until_report "$before"
c=$(clock_json); echo "   os.clock: $c"
check "$(echo "$c" | py "b=json.loads('''$before'''); print(1 if d.get('time_source')=='network' and d.get('synced') is True and d.get('last_correction')==b.get('last_correction') else 0)")" \
  "with automatic time on the agent reports it and sets nothing"

echo "== clean up"
api -X PUT -d '{"assignments":[]}' "$API/device-groups/$gid/policies" >/dev/null 2>&1
adb_ emu kill >/dev/null 2>&1 || true
echo "== signed time on the emulator: $pass passed, $fail failed"
[ "$fail" = 0 ]
