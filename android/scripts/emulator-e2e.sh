#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# End-to-end lab test on the Android emulator (README test lab; month-1 checklist items 2 and 5).
# Needs: mdm-api on $API and mdm-device on 127.0.0.1:8081 with MDM_KEK set, signing bootstrapped
# (server/deploy/lab-setup.sh), and a booted emulator. A fresh emulator (-wipe-data) is cleanest;
# on a reused one the agent ignores a second enrollment.
#
#   SERIAL=emulator-5554 API=http://127.0.0.1:8080 ADMIN=<token> sh android/scripts/emulator-e2e.sh
#
# Always targets $SERIAL explicitly: a real phone may be attached too.
set -eu
SERIAL=${SERIAL:-emulator-5554}
API=${API:-http://127.0.0.1:8080}
DEVICE_URL_FROM_EMULATOR=${DEVICE_URL_FROM_EMULATOR:-http://10.0.2.2:8081}
APK=${APK:-android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk}
TESTAPP=${TESTAPP:-android/testapp/build/outputs/apk/debug/testapp-debug.apk}
ADB=${ADB:-adb}
: "${ADMIN:?set ADMIN to an admin token}"
PKG=net.yplo.mydm.agent
H="Authorization: Bearer $ADMIN"
J="Content-Type: application/json"
DP="${TMPDIR:-/tmp}/mdm-dp.txt"
adb_() { "$ADB" -s "$SERIAL" "$@"; }
jget() { printf '%s' "$1" | tr -d '\n' | sed -n "s/.*\"$2\": *\"\([^\"]*\)\".*/\1/p" | head -n1; }
fail() { echo "FAIL: $*" >&2; exit 1; }
# A device-policy user restriction is on when its resolved policy is true (API 34+ policy engine),
# or, on older releases, when it is listed among the device owner's restrictions.
restriction_on() {
  adb_ shell dumpsys device_policy 2>/dev/null | tr -d '\r' > "$DP"
  if grep -q "UserRestrictionPolicyKey" "$DP"; then
    grep -A8 "userRestriction_$1$" "$DP" | grep -A1 "Resolved Policy" | grep -q "mValue= true"
  else
    grep -q "$1" "$DP"
  fi
}
timeout_ms() { adb_ shell dumpsys device_policy 2>/dev/null | tr -d '\r' | sed -n 's/.*maximumTimeToUnlock=\([0-9]*\).*/\1/p' | head -n1; }
api() { curl -fsS -H "$H" -H "$J" "$@"; }

echo "== install agent and make it device owner"
adb_ install -r "$APK" >/dev/null
adb_ shell dpm list-owners | grep -q "$PKG" || adb_ shell dpm set-device-owner "$PKG/.AdminReceiver" >/dev/null

echo "== group, policy, token"
run=$(date +%s)
group=$(api -d "{\"name\":\"e2e-$run\"}" "$API/api/v1/device-groups")
gid=$(jget "$group" id)
pol=$(api -d "{\"name\":\"e2e-$run\"}" "$API/api/v1/policies")
pid=$(jget "$pol" id)
api -d '{"settings":[
  {"type":"android.screen_lock@1","value":{"maximumTimeToLock":"60000","keyguardDisabledFeatures":["CAMERA"]}},
  {"type":"android.restrictions@1","value":{"cameraDisabled":true,"addUserDisabled":true,"setWallpaperDisabled":true}},
  {"type":"mdm.agent_ui@1","value":{"show_settings":"basic"}}
]}' "$API/api/v1/policies/$pid/versions" >/dev/null
api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":1,\"priority\":10}]}" "$API/api/v1/device-groups/$gid/policies" >/dev/null
tok=$(jget "$(api -d "{\"platform\":\"android\",\"device_group_id\":\"$gid\"}" "$API/api/v1/enrollment-tokens")" token)

echo "== enroll over adb (lab path; QR provisioning hands the same extras to the agent)"
if [ -n "${CA_SHA256:-}" ]; then
  adb_ shell am start -n "$PKG/.provisioning.AdbEnrollActivity" --es server_url "$DEVICE_URL_FROM_EMULATOR" --es enroll_token "$tok" --es ca_sha256 "$CA_SHA256" >/dev/null
else
  adb_ shell am start -n "$PKG/.provisioning.AdbEnrollActivity" --es server_url "$DEVICE_URL_FROM_EMULATOR" --es enroll_token "$tok" >/dev/null
fi

echo "== wait for the first compliance report"
dev=""
for i in $(seq 1 60); do
  devs=$(api "$API/api/v1/devices?device_group_id=$gid")
  dev=$(jget "$devs" id)
  if [ -n "$dev" ]; then
    rep=$(api "$API/api/v1/devices/$dev/reports")
    printf '%s' "$rep" | grep -q merged_policy_sha256 && break
  fi
  sleep 2
done
[ -n "$dev" ] || fail "device did not enroll"

# Earlier runs' groups: this enrollment retired the emulator's previous device record (same
# hardware), so they are empty now and can go (DELETE archives a group; still-used ones answer 409).
api "$API/api/v1/device-groups" | tr '{' '\n' | sed -n 's/.*"id":"\([^"]*\)","name":"e2e-[0-9]*".*/\1/p' | while read -r old; do
  [ "$old" = "$gid" ] && continue
  curl -sS -o /dev/null -X DELETE -H "$H" "$API/api/v1/device-groups/$old" || true
done
printf '%s' "$rep" | grep -q '"android.restrictions@1"' || fail "no report for restrictions: $rep"

if [ -n "${CA_SHA256:-}" ]; then
  echo "== device certificate: issued at enrollment, used for mTLS"
  certs=$(api "$API/api/v1/pki" | sed -n 's/.*"live_issued_certificates":\([0-9]*\).*/\1/p')
  [ "${certs:-0}" -ge 1 ] || fail "no device certificate was issued"
fi

echo "== check the policy on the device"
[ "$(timeout_ms)" = "60000" ] || fail "screen timeout not applied"
restriction_on no_camera || fail "camera not disabled"
restriction_on no_add_user || fail "add-user restriction missing"
restriction_on no_set_wallpaper || fail "wallpaper restriction missing"

echo "== policy v2: lift the camera, drop the other settings; the agent must undo them"
api -d '{"settings":[{"type":"android.restrictions@1","value":{"cameraDisabled":false}}]}' "$API/api/v1/policies/$pid/versions" >/dev/null
api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":2,\"priority\":10}]}" "$API/api/v1/device-groups/$gid/policies" >/dev/null
for i in $(seq 1 30); do
  # Ask for a sync now (lab trigger; devices get an MQTT nudge), again every few tries.
  [ $((i % 5)) -eq 1 ] && adb_ shell am broadcast -n "$PKG/.sync.SyncNowReceiver" >/dev/null
  restriction_on no_camera || break
  sleep 2
done
restriction_on no_camera && fail "policy v2 did not lift the camera restriction"
restriction_on no_add_user && fail "restriction dropped from the policy was not undone"
[ "$(timeout_ms)" = "60000" ] && fail "screen lock dropped from the policy was not undone"

echo "== signed command: lock"
cmd=$(api -d '{"type":"lock"}' "$API/api/v1/devices/$dev/commands")
cid=$(jget "$cmd" id)
# The list holds only this device's commands, newest first; the lock is the newest.
lock_done() {
  st=$(api "$API/api/v1/devices/$dev/commands?limit=1")
  printf '%s' "$st" | grep -q "\"id\":\"$cid\"" && printf '%s' "$st" | grep -q '"status":"done"'
}
for i in $(seq 1 60); do
  [ $((i % 5)) -eq 1 ] && adb_ shell am broadcast -n "$PKG/.sync.SyncNowReceiver" >/dev/null
  lock_done && break
  sleep 2
done
lock_done || fail "lock was not acknowledged"

echo "== silent app install from the content store (android.applications@1)"
up=$(curl -fsS -H "$H" -H "Content-Type: application/vnd.android.package-archive" --data-binary "@$TESTAPP" "$API/api/v1/apps/android")
setting=$(printf '%s' "$up" | tr -d '\n' | sed -n 's/.*"setting":\({.*}\)}$/\1/p')
[ -n "$setting" ] || fail "no setting in upload response: $up"
api -d "{\"settings\":[{\"type\":\"android.applications@1\",\"id\":\"net.yplo.mydm.testapp\",\"value\":$setting}]}" "$API/api/v1/policies/$pid/versions" >/dev/null
api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":3,\"priority\":10}]}" "$API/api/v1/device-groups/$gid/policies" >/dev/null
installed() { adb_ shell pm list packages net.yplo.mydm.testapp 2>/dev/null | tr -d '\r' | grep -q "package:net.yplo.mydm.testapp$"; }
for i in $(seq 1 60); do
  [ $((i % 5)) -eq 1 ] && adb_ shell am broadcast -n "$PKG/.sync.SyncNowReceiver" >/dev/null
  installed && break
  sleep 2
done
installed || fail "test app was not installed"

echo "== BLOCKED removes it"
blocked=$(printf '%s' "$setting" | sed 's/"installType":"FORCE_INSTALLED"/"installType":"BLOCKED"/')
api -d "{\"settings\":[{\"type\":\"android.applications@1\",\"id\":\"net.yplo.mydm.testapp\",\"value\":$blocked}]}" "$API/api/v1/policies/$pid/versions" >/dev/null
api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":4,\"priority\":10}]}" "$API/api/v1/device-groups/$gid/policies" >/dev/null
for i in $(seq 1 60); do
  [ $((i % 5)) -eq 1 ] && adb_ shell am broadcast -n "$PKG/.sync.SyncNowReceiver" >/dev/null
  installed || break
  sleep 2
done
installed && fail "blocked app was not removed"

echo "== Wi-Fi network and CA certificate (android.wifi@1, android.ca_certificate@1)"
settings='{"type":"android.wifi@1","id":"lab","value":{"GUID":"lab","Type":"WiFi","WiFi":{"SSID":"MyDM-Lab","Security":"WPA-PSK","Passphrase":"correct horse battery"}}}'
if [ -n "${CA_DER:-}" ] && [ -f "$CA_DER" ]; then
  x509=$(base64 "$CA_DER" | tr -d '\n')
  settings="$settings,{\"type\":\"android.ca_certificate@1\",\"id\":\"labca\",\"value\":{\"GUID\":\"labca\",\"Type\":\"Authority\",\"X509\":\"$x509\"}}"
fi
api -d "{\"settings\":[$settings]}" "$API/api/v1/policies/$pid/versions" >/dev/null
ver=$(api "$API/api/v1/policies/$pid" | tr -d '\n' | sed -n 's/.*"latest_version":\([0-9]*\).*/\1/p')
api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":$ver,\"priority\":10}]}" "$API/api/v1/device-groups/$gid/policies" >/dev/null
has_wifi() { adb_ shell cmd wifi list-networks 2>/dev/null | grep -q "MyDM-Lab"; }
for i in $(seq 1 30); do
  [ $((i % 5)) -eq 1 ] && adb_ shell am broadcast -n "$PKG/.sync.SyncNowReceiver" >/dev/null
  has_wifi && break
  sleep 2
done
has_wifi || fail "Wi-Fi network was not added"
if [ -n "${CA_DER:-}" ] && [ -f "$CA_DER" ]; then
  rep=$(api "$API/api/v1/devices/$dev/reports?limit=1")
  printf '%s' "$rep" | tr '}' '\n' | grep '"id":"labca"' | grep -qE '"state":"(applied|compliant)"' || fail "CA certificate not installed: $rep"
fi
echo "PASS: device $dev: enrollment, policy apply and undo, signed lock, silent app install and removal, Wi-Fi and CA certificate"
