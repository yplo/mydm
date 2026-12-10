#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: the Android CIS hardening templates (docs/CIS-HARDENING.md) on the emulator.
# Wipes and boots the AVD headless, makes the agent device owner, publishes the template the way
# the console does (summary, then the template by id), enrolls, and checks that every setting is
# reported compliant or applied, that the device holds the values (screen timeout, restrictions,
# passcode rules; USB debugging is left on so adb keeps working), that a passcode meeting the rules makes the device compliant, and that a later
# empty version takes the restrictions away again.
#
#   TEMPLATE=cis-android-l1 API=http://127.0.0.1:8180 DEVICE_URL=http://10.0.2.2:8181 \
#     ADMIN=<token> APK=<offline debug APK> sh android/scripts/cis-emulator-test.sh
#
# Always targets $SERIAL: a real phone may be attached too.
set -u
TEMPLATE=${TEMPLATE:-cis-android-l1}
AVD=${AVD:-mdm35}
SDK=${ANDROID_SDK:-$HOME/AppData/Local/Android/Sdk}
ADB=${ADB:-$SDK/platform-tools/adb.exe}
EMU=${EMU:-$SDK/emulator/emulator.exe}
SERIAL=${SERIAL:-emulator-5554}
API=${API:-http://127.0.0.1:8180}/api/v1
DEVICE_URL=${DEVICE_URL:-http://10.0.2.2:8181}
APK=${APK:-android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk}
: "${ADMIN:?set ADMIN to the admin token of the test server}"
PKG=net.yplo.mydm.agent
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
adb_() { "$ADB" -s "$SERIAL" "$@"; }
api() { curl -fsS -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' "$@"; }
py() { python -c "import sys,json; d=json.load(sys.stdin); $1"; }
sync_now() { adb_ shell am broadcast -n "$PKG/.sync.SyncNowReceiver" >/dev/null 2>&1; }
DP="${TMPDIR:-/tmp}/mdm-cis-dp.txt"
restriction_on() {
  adb_ shell dumpsys device_policy 2>/dev/null | tr -d '\r' > "$DP"
  if grep -q "UserRestrictionPolicyKey" "$DP"; then
    grep -A8 "userRestriction_$1$" "$DP" | grep -A1 "Resolved Policy" | grep -q "mValue= true"
  else
    grep -q "$1" "$DP"
  fi
}
timeout_ms() { adb_ shell dumpsys device_policy 2>/dev/null | tr -d '\r' | sed -n 's/.*maximumTimeToUnlock=\([0-9]*\).*/\1/p' | head -n1; }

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

echo "== $TEMPLATE"
api "$API/policy-templates?summary=true" | py "t=[x for x in d['items'] if x['id']=='$TEMPLATE'][0]; assert 'settings' not in t; print(t['name'])" && ok "summary lists $TEMPLATE" || bad "summary"
# Lab tailoring: the templates turn USB debugging off, which would cut this script's adb connection,
# so the lab copy leaves debugging alone (the rest is checked on the device over adb).
api "$API/policy-templates/$TEMPLATE" | py "s=d['settings']; [x['value'].pop('debuggingFeaturesAllowed', None) for x in s if x['type']=='android.restrictions@1']; print(json.dumps({'settings': s}))" > "${TMPDIR:-/tmp}/cis-android.json"
run=$(date +%s)
gid=$(api -d "{\"name\":\"cis-android-$run\"}" "$API/device-groups" | py "print(d['id'])")
pid=$(api -d "{\"name\":\"$TEMPLATE $run\"}" "$API/policies" | py "print(d['id'])")
v=$(api -d @"${TMPDIR:-/tmp}/cis-android.json" "$API/policies/$pid/versions" | py "print(d['version'])")
[ "$v" = 1 ] && ok "template published as v1" || bad "publish"
api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":1,\"priority\":10}]}" "$API/device-groups/$gid/policies" >/dev/null
tok=$(api -d "{\"platform\":\"android\",\"device_group_id\":\"$gid\"}" "$API/enrollment-tokens" | py "print(d['token'])")
adb_ shell am start -n "$PKG/.provisioning.AdbEnrollActivity" --es server_url "$DEVICE_URL" --es enroll_token "$tok" >/dev/null

dev=""
states() { api "$API/devices/$dev/reports" | py "r=d[0] if isinstance(d,list) else d['items'][0]; print(' '.join(s['type']+'='+s['state'] for s in r['settings']))"; }
for i in $(seq 1 60); do
  dev=$(api "$API/devices?device_group_id=$gid" | py "i=d['items'] if isinstance(d,dict) else d; print(i[0]['id'] if i else '')" 2>/dev/null)
  [ -n "$dev" ] && api "$API/devices/$dev/reports" | grep -q merged_policy_sha256 && break
  sleep 2
done
[ -n "$dev" ] && ok "enrolled" || { bad "did not enroll"; exit 1; }
echo "   states: $(states)"
states | tr ' ' '\n' | grep -v 'android.password' | grep -qvE '=(compliant|applied)$' && bad "some settings not applied: $(states)" || ok "every setting but the passcode applied or compliant"

echo "== on the device"
case "$TEMPLATE" in
  *-l1) want_ms=120000 pin=739158 ;;
  *) want_ms=60000 pin=73915824 ;;
esac
[ "$(timeout_ms)" = "$want_ms" ] && ok "screen locks after $want_ms ms" || bad "screen timeout: $(timeout_ms)"
for r in no_safe_boot no_usb_file_transfer; do
  restriction_on "$r" && ok "restriction $r" || bad "restriction $r missing"
done
case "$TEMPLATE" in
  *-l2) for r in no_physical_media no_add_user no_outgoing_beam; do
          restriction_on "$r" && ok "restriction $r" || bad "restriction $r missing"
        done ;;
esac

echo "== a passcode that meets the rules"
adb_ shell locksettings set-pin "$pin" >/dev/null
for i in $(seq 1 30); do
  [ $((i % 5)) -eq 1 ] && sync_now
  states | grep -qE 'android.password@1=(compliant|applied)' && break
  sleep 2
done
states | grep -qE 'android.password@1=(compliant|applied)' && ok "passcode compliant after setting a $(printf %s "$pin" | wc -c)-digit PIN" || bad "passcode: $(states)"

echo "== empty version: restrictions lifted"
api -d '{"settings":[]}' "$API/policies/$pid/versions" >/dev/null
api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":2,\"priority\":10}]}" "$API/device-groups/$gid/policies" >/dev/null
for i in $(seq 1 30); do
  [ $((i % 5)) -eq 1 ] && sync_now
  restriction_on no_safe_boot || break
  sleep 2
done
adb_ get-state >/dev/null 2>&1 || bad "adb lost the emulator"
restriction_on no_safe_boot && bad "safe boot restriction still on" || ok "restrictions lifted"
adb_ shell locksettings clear --old "$pin" >/dev/null 2>&1
adb_ emu kill >/dev/null 2>&1
echo "== $TEMPLATE on the emulator: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
