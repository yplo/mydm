#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: the storage job on Android (mdm.agent_storage@1; docs/design/storage-limits-and-logging-controls.md,
# "Agent storage job", Android). Wipes and boots the AVD headless, installs the agent as device owner,
# enrolls it with the lab server, then plants downloaded files in the agent's folders and checks:
#   - an APK no setting names, older than 7 days, goes whatever the budget says; a new one stays;
#   - the check reaches the server (GET /api/v1/storage/devices);
#   - a budget of 1 MB deletes the oldest unprotected file and stops at the stop mark.
# Needs the lab server (server/deploy/lab-container.sh) with signing set up (lab-setup.sh).
#
#   LAB=.lab [APK=<offline debug APK>] sh android/scripts/storage-emulator-test.sh
#   (a branch server: sh server/deploy/lab.sh build|up storage, then
#    LAB=.lab-storage API=http://127.0.0.1:19180 DEVICE_URL=https://10.0.2.2:19143 sh …)
#
# Always targets $SERIAL: a real phone may be attached too. Shuts the emulator down at the end.
set -u
export MSYS_NO_PATHCONV=1
AVD=${AVD:-mdm35}
LAB=${LAB:-.lab}
SDK=${ANDROID_SDK:-$HOME/AppData/Local/Android/Sdk}
ADB=${ADB:-$SDK/platform-tools/adb.exe}
EMU=${EMU:-$SDK/emulator/emulator.exe}
SERIAL=${SERIAL:-emulator-5554}
API=${API:-http://127.0.0.1:8080}
# How the emulator reaches the device API over TLS (10.0.2.2 is this PC).
DEVICE_URL=${DEVICE_URL:-https://10.0.2.2:8443}
APK=${APK:-android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk}
PKG=net.yplo.mydm.agent
ADMIN=$(cat "$LAB/admin.txt")
H="Authorization: Bearer $ADMIN"
J="Content-Type: application/json"
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
adb_() { "$ADB" -s "$SERIAL" "$@"; }
api() { curl -fsS -H "$H" -H "$J" "$@"; }
jget() { printf '%s' "$1" | tr -d '\n' | sed -n "s/.*\"$2\": *\"\([^\"]*\)\".*/\1/p" | head -n1; }
# One string for the phone's shell, whose single quotes keep backslashes as they are.
as_app() { adb_ shell "run-as $PKG sh -c '$1'"; }
storage() { as_app "cat no_backup/backend.json" 2>/dev/null | tr -d '\r' | sed -n 's/.*"storage":\({[^}]*}\).*/\1/p'; }
num() { printf '%s' "$1" | sed -n "s/.*\"$2\":\([0-9]*\).*/\1/p"; }
# Run the storage check again at the next round (it runs at most once an hour) and start a round.
again() {
  # sed straight from run-as: an inner sh -c would take the backslashes away.
  adb_ shell "run-as $PKG sed -i -e 's/\\(checked_ms.:\\)[0-9]*/\\10/' no_backup/backend.json" >/dev/null 2>&1
  adb_ shell am broadcast -n "$PKG/.sync.SyncNowReceiver" >/dev/null
}
exists() { as_app "test -f $1 && echo yes" 2>/dev/null | tr -d '\r' | grep -q yes; }
HEX_OLD=$(printf 'a%.0s' $(seq 1 64))
HEX_NEW=$(printf 'b%.0s' $(seq 1 64))
HEX_IMG=$(printf 'c%.0s' $(seq 1 64))
TEN_DAYS_AGO=$(date -u -d "@$(( $(date +%s) - 864000 ))" +%Y%m%d%H%M)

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
adb_ install -r "$APK" >/dev/null && ok "agent installed" || bad "install"
# Right after boot the system can briefly report accounts: retry.
owner=""
for i in $(seq 1 10); do
  adb_ shell dpm set-device-owner "$PKG/.AdminReceiver" >/dev/null 2>&1 && { owner=1; break; }
  sleep 6
done
[ -n "$owner" ] && ok "device owner" || bad "dpm set-device-owner"

echo "== group, policy with the default budget, enrollment"
run=$(date +%s)
gid=$(jget "$(api -d "{\"name\":\"storage-$run\"}" "$API/api/v1/device-groups")" id)
pid=$(jget "$(api -d "{\"name\":\"storage-$run\"}" "$API/api/v1/policies")" id)
api -d '{"settings":[{"type":"mdm.agent_storage@1","value":{}}]}' "$API/api/v1/policies/$pid/versions" >/dev/null
api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":1,\"priority\":10}]}" "$API/api/v1/device-groups/$gid/policies" >/dev/null
tok=$(jget "$(api -d "{\"platform\":\"android\",\"device_group_id\":\"$gid\"}" "$API/api/v1/enrollment-tokens")" token)
CA=$(cat "$LAB/ca_sha256.txt")
adb_ shell am start -n "$PKG/.provisioning.AdbEnrollActivity" --es server_url "$DEVICE_URL" --es enroll_token "$tok" --es ca_sha256 "$CA" >/dev/null
dev=""
for i in $(seq 1 90); do
  dev=$(jget "$(api "$API/api/v1/devices?device_group_id=$gid")" id)
  [ -n "$dev" ] && [ -n "$(storage)" ] && break
  sleep 2
done
[ -n "$dev" ] && ok "enrolled as $dev" || bad "device did not enroll"
s=$(storage)
[ -n "$s" ] && ok "storage checked in the first round: $s" || bad "no storage check after the first round"
api "$API/api/v1/devices/$dev/reports" | tr -d '\n' | grep -q '"mdm.agent_storage@1"[^}]*"state": *"compliant"\|"state": *"compliant"[^}]*"mdm.agent_storage@1"' \
  && ok "setting reported compliant" || echo "note: setting state not matched in the reports answer"

echo "== leftover APKs"
as_app "mkdir -p cache/apk files/branding && head -c 1048576 /dev/zero > cache/apk/$HEX_OLD.apk && touch -t $TEN_DAYS_AGO cache/apk/$HEX_OLD.apk && head -c 1048576 /dev/zero > cache/apk/$HEX_NEW.apk && head -c 524288 /dev/zero > files/branding/$HEX_IMG.img" \
  && ok "planted an old and a new APK and a branding picture" || bad "could not plant files"
for i in $(seq 1 30); do
  again
  sleep 4
  [ "$(num "$(storage)" expired_installers)" = "1" ] && break
done
s=$(storage)
[ "$(num "$s" expired_installers)" = "1" ] && ok "one leftover APK expired: $s" || bad "expired_installers not 1: $s"
exists "cache/apk/$HEX_OLD.apk" && bad "old APK still there" || ok "old APK deleted"
exists "cache/apk/$HEX_NEW.apk" && ok "new APK kept" || bad "new APK deleted"
exists "files/branding/$HEX_IMG.img" && ok "branding picture kept within the budget" || bad "branding picture deleted within the budget"
[ "$(num "$s" deleted)" = "0" ] && ok "nothing deleted for the budget" || bad "deleted for the budget: $s"

echo "== the server sees the check"
seen=""
for i in $(seq 1 20); do
  api "$API/api/v1/storage/devices?limit=500" | grep -q "$dev" && { seen=1; break; }
  adb_ shell am broadcast -n "$PKG/.sync.SyncNowReceiver" >/dev/null
  sleep 3
done
[ -n "$seen" ] && ok "listed under Storage on devices" || bad "not in /api/v1/storage/devices"

echo "== a budget of 1 MB"
api -d '{"settings":[{"type":"mdm.agent_storage@1","value":{"fixed_mb":1}}]}' "$API/api/v1/policies/$pid/versions" >/dev/null
api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":2,\"priority\":10}]}" "$API/api/v1/device-groups/$gid/policies" >/dev/null
# Pruning goes oldest first (the APK, written first) and stops at the stop mark, 80 % of the budget:
# without the 1 MB APK the agent holds about 0.5 MB, so the branding picture stays.
gone=""
for i in $(seq 1 30); do
  again
  sleep 4
  s=$(storage)
  [ "$(num "$s" limit_bytes)" = "1048576" ] && ! exists "cache/apk/$HEX_NEW.apk" && { gone=1; break; }
done
[ "$(num "$s" limit_bytes)" = "1048576" ] && ok "budget of 1 MB in use" || bad "limit not 1 MB: $s"
[ -n "$gone" ] && ok "the APK went for the budget" || bad "new APK kept over the budget: $s"
exists "files/branding/$HEX_IMG.img" && ok "branding picture kept: below the stop mark without the APK" || bad "branding picture deleted too"
[ "$(num "$s" own_bytes)" -le 838860 ] && ok "agent holds $(num "$s" own_bytes) bytes, below the stop mark" || bad "still above the stop mark: $s"
printf '%s' "$s" | grep -q '"still_over":false' && ok "not reported over the budget" || bad "still_over: $s"
exists "no_backup/backend.json" && ok "agent state untouched" || bad "agent state gone"

n=$(adb_ logcat -d -b crash 2>/dev/null | tr -d '\r' | grep -c "Process: $PKG")
[ "$n" = 0 ] && ok "no crash of the agent" || bad "$n crashes"

adb_ emu kill >/dev/null 2>&1 || true
echo "== $pass passed, $fail failed"
[ "$fail" = 0 ]
