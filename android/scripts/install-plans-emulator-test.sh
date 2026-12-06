#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: install plans (mdm.install_plan@1, docs/contracts/v1.md §38) on the emulator.
# Wipes and boots the AVD headless, makes the agent device owner and enrolls it into a policy with
# the test app (versionCode 1) under `require`: the server approves it and it installs. The policy
# then moves to versionCode 2, whose tracked app's rollout is halted (rows written into the lab
# database, as the app-update engine would): held and reported pending, versionCode 1 stays, also
# under `prefer` (the server answered); once the halt is lifted the update installs under
# `require`. The device's last plan is read back through GET /api/v1/devices/{id}/install-plan.
#
#   CARGO_TARGET_DIR=… sh server/deploy/lab-plans-run.sh up          # branch test server
#   ADMIN=$(cat .lab-plans/admin.txt) TESTAPPS=<dir with testapp-1.apk, testapp-2.apk> \
#     sh android/scripts/install-plans-emulator-test.sh
#   sh server/deploy/lab-plans-run.sh down
#
# Build the test apps with ./gradlew :testapp:assembleDebug -PtestappVersionCode=N (same debug key).
# Always targets $SERIAL: a real phone may be attached too.
set -u
AVD=${AVD:-mdm35}
SDK=${ANDROID_SDK:-$HOME/AppData/Local/Android/Sdk}
ADB=${ADB:-$SDK/platform-tools/adb.exe}
EMU=${EMU:-$SDK/emulator/emulator.exe}
SERIAL=${SERIAL:-emulator-5554}
API=${API:-http://127.0.0.1:18800}/api/v1
DEVICE_URL=${DEVICE_URL:-http://10.0.2.2:18801}
DB=${DB:-mdm_plans_lab}
TENANT=00000000-0000-0000-0000-000000000001
APK=${APK:-android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk}
: "${ADMIN:?set ADMIN to the test server's admin token}"
: "${TESTAPPS:?set TESTAPPS to the folder with testapp-1.apk and testapp-2.apk}"
PKG=net.yplo.mydm.agent
APP=net.yplo.mydm.testapp
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
adb_() { "$ADB" -s "$SERIAL" "$@"; }
api() { curl -fsS -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' "$@"; }
py() { python -c "import sys,json; d=json.load(sys.stdin); $1"; }
sql() { podman exec mdm-db psql -U mdm -d "$DB" -tAc "$1" 2>/dev/null || wsl -d podman-machine-default -u root -- podman exec mdm-db psql -U mdm -d "$DB" -tAc "$1"; }
sync_now() { adb_ shell am broadcast -n "$PKG/.sync.SyncNowReceiver" >/dev/null 2>&1; }
vc() { adb_ shell dumpsys package "$APP" 2>/dev/null | tr -d '\r' | sed -n 's/.*versionCode=\([0-9]*\).*/\1/p' | head -1; }
# The app setting's state and detail in the device's latest report.
app_report() { api "$API/devices/$dev/reports" | py "r=d[0] if isinstance(d,list) else d['items'][0]; print(' | '.join(s['state']+': '+(s.get('detail') or '') for s in r['settings'] if s['type'].startswith('android.applications')))"; }
gid="" pid="" ver=0
app_setting() {
  up=$(curl -fsS -H "Authorization: Bearer $ADMIN" -H "Content-Type: application/vnd.android.package-archive" --data-binary "@$TESTAPPS/testapp-$1.apk" "$API/apps/android")
  printf '%s' "$up" | tr -d '\n' | sed -n 's/.*"setting":\({.*}\)}$/\1/p'
}
publish() { # $1 = test app versionCode, $2 = mode
  s=$(app_setting "$1")
  [ -n "$s" ] || { bad "upload of versionCode $1"; return; }
  ver=$(api -d "{\"settings\":[{\"type\":\"android.applications@1\",\"id\":\"$APP\",\"value\":$s},{\"type\":\"mdm.install_plan@1\",\"value\":{\"mode\":\"$2\",\"approval_hours\":2}}]}" "$API/policies/$pid/versions" | py "print(d['version'])")
  api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":$ver,\"priority\":10}]}" "$API/device-groups/$gid/policies" >/dev/null
}
until_() { # $1 = seconds, rest = condition
  t=$1; shift
  for i in $(seq 1 $((t / 5))); do
    eval "$@" && return 0
    [ $((i % 3)) -eq 1 ] && sync_now
    sleep 5
  done
  eval "$@"
}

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
api -X PATCH -d '{"values":{"install_plans.max_per_device_hour":120}}' "$API/settings" >/dev/null

echo "== require: approved and installed"
run=$(date +%s)
gid=$(api -d "{\"name\":\"plans-android-$run\"}" "$API/device-groups" | py "print(d['id'])")
pid=$(api -d "{\"name\":\"Install plans $run\"}" "$API/policies" | py "print(d['id'])")
publish 1 require
tok=$(api -d "{\"platform\":\"android\",\"device_group_id\":\"$gid\"}" "$API/enrollment-tokens" | py "print(d['token'])")
adb_ shell am start -n "$PKG/.provisioning.AdbEnrollActivity" --es server_url "$DEVICE_URL" --es enroll_token "$tok" >/dev/null
dev=""
for i in $(seq 1 60); do
  dev=$(api "$API/devices?device_group_id=$gid" | py "i=d['items'] if isinstance(d,dict) else d; print(i[0]['id'] if i else '')" 2>/dev/null)
  [ -n "$dev" ] && break
  sleep 3
done
[ -n "$dev" ] && ok "enrolled ($dev)" || { bad "did not enroll"; exit 1; }
until_ 180 '[ "$(vc)" = 1 ]' && ok "require: versionCode 1 approved and installed" || bad "test app not installed (vc=$(vc)): $(app_report)"
api "$API/devices/$dev/install-plan" | py "sys.exit(0 if d and any(i['kind']=='android_app' for i in d['approved']) else 1)" \
  && ok "the server kept the plan with the app approved" || bad "no approved plan on the server"

echo "== versionCode 2 tracked with its rollout halted"
# The tracked version is written first, so no round can install it before the halt is there.
app_setting 2 >/dev/null
SHA2=$(sha256sum "$TESTAPPS/testapp-2.apk" | cut -d' ' -f1)
app_id=$(sql "SELECT id FROM apps WHERE identifier = '$APP' LIMIT 1")
feed_id=$(python -c "import uuid; print(uuid.uuid4())")
source_id=$(python -c "import uuid; print(uuid.uuid4())")
sql "INSERT INTO app_feeds (id, tenant_id, name, kind, url, created_by) VALUES ('$feed_id', '$TENANT', 'Plans lab $run', 'fdroid', 'https://example.org/repo', 'lab')" >/dev/null
sql "INSERT INTO app_sources (id, tenant_id, feed_id, package_id, app_id, created_by, halted_at) VALUES ('$source_id', '$TENANT', '$feed_id', '$APP', '$app_id', 'lab', now())" >/dev/null
sql "INSERT INTO app_upstream_versions (tenant_id, source_id, version, status, sha256) VALUES ('$TENANT', '$source_id', '2-$run', 'approved', '$SHA2')" >/dev/null
[ -n "$(sql "SELECT 1 FROM app_upstream_versions WHERE sha256 = '$SHA2' AND source_id = '$source_id'")" ] && ok "tracked version recorded with its rollout halted" || bad "lab rows not written (app $app_id)"
publish 2 require
until_ 150 'app_report | grep -qi "halted"' && ok "require: versionCode 2 held: $(app_report)" || bad "no hold reported: $(app_report)"
[ "$(vc)" = 1 ] && ok "versionCode 1 still installed" || bad "updated despite the halt (vc=$(vc))"
api "$API/devices/$dev/install-plan" | py "sys.exit(0 if any(h['reason']=='rollout_halted' for h in d['held']) else 1)" \
  && ok "the device's plan shows rollout_halted" || bad "plan without rollout_halted"

echo "== prefer: the server's answer still holds it"
publish 2 prefer
sleep 5
sync_now; sleep 30
[ "$(vc)" = 1 ] && app_report | grep -qi "halted" && ok "prefer online: still held: $(app_report)" || bad "prefer: vc=$(vc) $(app_report)"

echo "== halt lifted: installs under require"
sql "UPDATE app_sources SET halted_at = NULL WHERE id = '$source_id'" >/dev/null
publish 2 require
until_ 180 '[ "$(vc)" = 2 ]' && ok "halt lifted: versionCode 2 installed" || bad "not installed after the halt was lifted (vc=$(vc)): $(app_report)"

adb_ emu kill >/dev/null 2>&1 || true
echo "== mdm.install_plan@1 on the emulator: $pass passed, $fail failed"
[ "$fail" = 0 ]
