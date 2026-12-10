#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: app control on Android (android.app_control@1; PLAN.md "Application allow and block
# lists (app control)") on a wiped emulator against the branch test server of
# server/deploy/lab-appctl-run.sh.
#
#   LAB=.lab-appctl API=http://127.0.0.1:18780 DEVICE_URL=https://10.0.2.2:18743 \
#     sh android/scripts/appctl-emulator-test.sh
#
# Enrolls the debug APK as device owner, sideloads the lab test app, then: training reports the
# installed app and suggests it with its signing certificate, and with usage access counts its
# launches; a block list suspends it (and the
# block reaches the server); hide hides it; an enforced allow list naming nothing hides it and
# turns installs from unknown sources off while system apps stay; an app added to the catalog is
# approved (Play apps only when Google Play installed them, uploads by their signer); dropping the
# setting brings everything back. Wipes the emulator first (-wipe-data) and stops it at the end.
set -eu
AVD=${AVD:-mdm35}
LAB=${LAB:-.lab-appctl}
API=${API:-http://127.0.0.1:18780}
DEVICE_URL=${DEVICE_URL:-https://10.0.2.2:18743}
SDK=${ANDROID_SDK:-$HOME/AppData/Local/Android/Sdk}
ADB=${ADB:-$SDK/platform-tools/adb.exe}
EMU=${EMU:-$SDK/emulator/emulator.exe}
SERIAL=${SERIAL:-emulator-5554}
APK=${APK:-android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk}
TESTAPK=${TESTAPK:-android/testapp/build/outputs/apk/debug/testapp-debug.apk}
PKG=net.yplo.mydm.agent
TPKG=net.yplo.mydm.testapp
ADMIN=$(cat "$LAB/admin.txt")
CA=$(cat "$LAB/ca_sha256.txt")
H="Authorization: Bearer $ADMIN"
J="Content-Type: application/json"
adb_() { "$ADB" -s "$SERIAL" "$@"; }
api() { curl -fsS -H "$H" -H "$J" "$@"; }
jget() { printf '%s' "$1" | tr -d '\n' | sed -n "s/.*\"$2\": *\"\([^\"]*\)\".*/\1/p" | head -n1; }
pass=0; fail=0
ok() { if eval "$1"; then pass=$((pass+1)); echo "PASS: $2"; else fail=$((fail+1)); echo "FAIL: $2"; fi; }
sync_now() { adb_ shell am broadcast -n "$PKG/.sync.SyncNowReceiver" >/dev/null 2>&1; sleep 15; }
pkg_state() { adb_ shell dumpsys package "$TPKG" | tr -d '\r' | grep -m1 -o "$1=[a-z]*"; }
publish() { # publish <policy id> <settings json> ; assigns the new version to the group
  v=$(api -d "{\"settings\":$2}" "$API/api/v1/policies/$1/versions" | sed -n 's/.*"version": *\([0-9]*\).*/\1/p')
  api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$1\",\"version\":$v}]}" "$API/api/v1/device-groups/$gid/policies" >/dev/null
}

adb_ emu kill >/dev/null 2>&1 || true
sleep 3
"$EMU" -avd "$AVD" -no-window -no-audio -no-snapshot -no-boot-anim -gpu swiftshader_indirect -wipe-data >"$LAB/emulator.log" 2>&1 &
sleep 10
adb_ wait-for-device
for i in $(seq 1 150); do
  [ "$(adb_ shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ] && break
  sleep 3
done
adb_ install -r "$APK" >/dev/null
# Right after boot the system can briefly report accounts: retry.
for i in $(seq 1 10); do
  adb_ shell dpm set-device-owner "$PKG/.AdminReceiver" >/dev/null 2>&1 && break
  sleep 6
done
# With Google Play named as the installer, which adb may claim but did not start the install as.
adb_ install -r -i com.android.vending "$TESTAPK" >/dev/null
ok 'adb_ shell pm list packages | grep -q "$TPKG"' "the test app is installed"

run=$(date +%s)
gid=$(jget "$(api -d "{\"name\":\"App control android $run\"}" "$API/api/v1/device-groups")" id)
pid=$(jget "$(api -d "{\"name\":\"App control android $run\"}" "$API/api/v1/policies")" id)
publish "$pid" '[{"type":"android.app_control@1","value":{"mode":"train","list_kind":"allow","training":{"duration_days":1}}}]'
tok=$(jget "$(api -d "{\"platform\":\"android\",\"device_group_id\":\"$gid\"}" "$API/api/v1/enrollment-tokens")" token)
adb_ shell am start -n "$PKG/.provisioning.AdbEnrollActivity" --es server_url "$DEVICE_URL" --es enroll_token "$tok" --es ca_sha256 "$CA" >/dev/null
dev=""
for i in $(seq 1 60); do
  dev=$(jget "$(api "$API/api/v1/devices?device_group_id=$gid")" id)
  [ -n "$dev" ] && break
  sleep 2
done
ok '[ -n "$dev" ]' "enrolled"
# Android may already restrict unknown sources for a device owner: remember how it was.
# The user's restrictions as UserManager reports them (dumpsys device_policy also keeps history).
srcs() { adb_ shell pm list users >/dev/null; adb_ shell dumpsys user | tr -d '\r' | grep -c "no_install_unknown_sources" || true; }
srcs_before=$(srcs)
sleep 20
sync_now
# Training from launches: usage access given (a user's switch in Settings; adb in the lab), then
# the test app opened three times.
adb_ shell appops set "$PKG" GET_USAGE_STATS allow
for i in 1 2 3; do
  adb_ shell monkey -p "$TPKG" -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1
  sleep 3
  adb_ shell input keyevent KEYCODE_HOME
  sleep 2
done
sync_now

# Training: the installed app with its certificate.
lst=$(jget "$(api -d "{\"name\":\"Phones $run\",\"platform\":\"android\",\"kind\":\"block\"}" "$API/api/v1/app-lists")" id)
sug=$(api "$API/api/v1/app-control/suggest?list_id=$lst&days=1")
ok 'printf %s "$sug" | grep -q "\"package\":\"$TPKG\""' "training reports the installed test app"
ok 'printf %s "$sug" | grep -q "android_package" && printf %s "$sug" | grep -q signing_cert_sha256' "suggested with its package name and signing certificate"
runs=$(printf %s "$sug" | python -c "import json,sys; print(max([x.get('runs',0) for x in json.load(sys.stdin)['suggestions'] if '$TPKG' in json.dumps(x)] or [0]))" 2>/dev/null || echo 0)
echo "  launches of the test app recorded: $runs"
ok '[ "$runs" -ge 3 ]' "training counts the test app's launches (usage access)"
cert=$(printf %s "$sug" | tr -d '\n' | sed -n "s/.*\"package\":\"$TPKG\",\"signing_cert_sha256\":\"\([0-9a-f]*\)\".*/\1/p" | head -n1)
[ -n "$cert" ] || cert=$(printf %s "$sug" | tr -d '\n' | sed -n "s/.*\"signing_cert_sha256\":\"\([0-9a-f]*\)\",\"package\":\"$TPKG\".*/\1/p" | head -n1)

# Block list: suspended.
api -d "{\"match\":{\"kind\":\"android_package\",\"package\":\"$TPKG\"},\"name\":\"Lab test app\"}" "$API/api/v1/app-lists/$lst/entries" >/dev/null
api -d '{}' "$API/api/v1/app-lists/$lst/publish" >/dev/null
publish "$pid" "[{\"type\":\"android.app_control@1\",\"value\":{\"mode\":\"enforce\",\"list_kind\":\"block\",\"lists\":[{\"id\":\"$lst\"}]}}]"
sync_now
ok '[ "$(pkg_state suspended)" = "suspended=true" ]' "a block list suspends the app"
sync_now
ok 'api "$API/api/v1/app-control/events?device_id=$dev" | grep -q "\"kind\":\"blocked\""' "the block reaches the server"

# Hidden instead.
publish "$pid" "[{\"type\":\"android.app_control@1\",\"value\":{\"mode\":\"enforce\",\"list_kind\":\"block\",\"block_action\":\"hide\",\"lists\":[{\"id\":\"$lst\"}]}}]"
sync_now
ok '[ "$(pkg_state suspended)" = "suspended=false" ] && adb_ shell dumpsys package "$TPKG" | grep -q "hidden=true"' "block_action hide hides it instead"

# An enforced allow list naming nothing: the app stays hidden, unknown sources are off, system apps stay.
publish "$pid" '[{"type":"android.app_control@1","value":{"mode":"enforce","list_kind":"allow"}}]'
sync_now
ok 'adb_ shell dumpsys package "$TPKG" | grep -q "hidden=true"' "an allow list hides an unlisted app"
during=$(srcs)
echo "  unknown-sources restriction lines: before $srcs_before, with the allow list $during"
ok '[ "$during" -gt "$srcs_before" ]' "installs from unknown sources are off"
ok 'adb_ shell pm list packages | grep -q "com.android.settings"' "system apps stay"
ok 'adb_ shell pm list packages | grep -q "$PKG"' "the agent stays"

# Catalog apps are approved when they are added (docs/design/app-provenance-tracing.md, "As built").
al=$(jget "$(api -d "{\"name\":\"Phones allow $run\",\"platform\":\"android\",\"kind\":\"allow\"}" "$API/api/v1/app-lists")" id)
api -d '{}' "$API/api/v1/app-lists/$al/publish" >/dev/null
publish "$pid" "[{\"type\":\"android.app_control@1\",\"value\":{\"mode\":\"enforce\",\"list_kind\":\"allow\",\"lists\":[{\"id\":\"$al\"}]}}]"
api -d "{\"packages\":[{\"package\":\"$TPKG\",\"name\":\"Lab test app from Play\"}]}" "$API/api/v1/apps/play" >/dev/null
ok '! api "$API/api/v1/app-lists/$al" | grep -q "\"channel\":\"store\""' "an app on a block list is not approved by itself"
play=$(api "$API/api/v1/apps?platform=android" | python -c "import json,sys; print(next(a['id'] for a in json.load(sys.stdin) if a['identifier'] == 'play:$TPKG'))" | tr -d '')
api -X DELETE "$API/api/v1/apps/$play/block" >/dev/null
api -d '{}' "$API/api/v1/apps/$play/approve" >/dev/null
ok 'api "$API/api/v1/app-lists/$al" | grep -q "\"channel\":\"store\""' "unblocked and approved, the Play app is approved as installed by Google Play"
sync_now
sync_now
ok 'adb_ shell dumpsys package "$TPKG" | grep -q "hidden=true"' "installed over adb in Google Play's name it stays hidden"
curl -fsS -H "$H" -H "Content-Type: application/octet-stream" --data-binary @"$TESTAPK" "$API/api/v1/apps/android" >/dev/null
sync_now
sync_now
ok '! adb_ shell dumpsys package "$TPKG" | grep -q "hidden=true"' "uploaded to the catalog, the app with that signer is approved and back"

# Dropping the setting brings everything back.
publish "$pid" '[{"type":"mdm.agent_config@1","value":{"poll_interval_secs":900}}]'
sync_now
ok '! adb_ shell dumpsys package "$TPKG" | grep -q "hidden=true" && [ "$(pkg_state suspended)" = "suspended=false" ]' "dropping the setting brings the app back"
after=$(srcs)
echo "  unknown-sources restriction lines after: $after"
ok '[ "$after" = "$srcs_before" ]' "and the unknown-sources restriction is back as it was"
adb_ logcat -d -s MyDM.AppControl:* mdm.sync:* > "$LAB/logcat.txt" 2>/dev/null || true
adb_ emu kill >/dev/null 2>&1 || true
echo "== Android app control: $pass passed, $fail failed"
[ "$fail" = 0 ]
