#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: the full-screen app store on Android (PLAN.md "App lifecycle and internal app store")
# on a wiped emulator against the branch test server of server/deploy/lab-store-run.sh, seeded by
# server/deploy/lab-store-seed.py (four lab apps offered AVAILABLE, unapproved apps allowed).
#
#   sh android/scripts/store-emulator-test.sh
#
# Enrolls the debug APK as device owner in the seeded group, opens the store: the four apps in
# name order with their filters and categories; search; installs one from the store and sees it
# installed; the unapproved list shows F-Droid's apps only and a request reaches the server, then
# the admin's approval reaches the store. Screenshots go to agent/dist/shots/android-store*.png.
# Wipes the emulator first (-wipe-data) and stops it at the end.
set -eu
# Git Bash would turn /sdcard/… into a Windows path.
export MSYS_NO_PATHCONV=1
AVD=${AVD:-mdm35}
LAB=${LAB:-.lab-store}
API=${API:-http://127.0.0.1:18880}
DEVICE_URL=${DEVICE_URL:-https://10.0.2.2:18843}
SDK=${ANDROID_SDK:-$HOME/AppData/Local/Android/Sdk}
ADB=${ADB:-$SDK/platform-tools/adb.exe}
EMU=${EMU:-$SDK/emulator/emulator.exe}
SERIAL=${SERIAL:-emulator-5554}
APK=${APK:-android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk}
SHOTS=${SHOTS:-agent/dist/shots}
PKG=net.yplo.mydm.agent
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
ui() { adb_ shell uiautomator dump /sdcard/ui.xml >/dev/null 2>&1; adb_ exec-out cat /sdcard/ui.xml; }
shot() { mkdir -p "$SHOTS"; adb_ exec-out screencap -p > "$SHOTS/$1.png"; }
# Tap the first node whose text is exactly $1.
tap() {
  b=$(ui | tr '>' '\n' | grep -m1 "text=\"$1\"" | sed -n 's/.*bounds="\[\([0-9]*\),\([0-9]*\)\]\[\([0-9]*\),\([0-9]*\)\]".*/\1 \2 \3 \4/p')
  [ -n "$b" ] || return 1
  set -- $b
  adb_ shell input tap $(( ($1 + $3) / 2 )) $(( ($2 + $4) / 2 ))
}
# The store isn't exported: open it as a user does, from the status screen's App store button,
# with an empty search box.
store() {
  adb_ shell am force-stop "$PKG" >/dev/null 2>&1 || true
  adb_ shell am start -n "$PKG/net.yplo.mydm.agent.ui.StatusActivity" >/dev/null 2>&1
  sleep 4
  tap "App store" || { adb_ shell input swipe 500 1500 500 500; sleep 1; tap "App store"; }
  sleep 4
  search_box
  adb_ shell input keyevent KEYCODE_MOVE_END
  adb_ shell input keyevent $(printf 'KEYCODE_DEL %.0s' $(seq 1 20))
  adb_ shell input keyevent 111
  sleep 2
}
# Tap the store's search box (the first text field).
search_box() {
  b=$(ui | tr '>' '\n' | grep -m1 'class="android.widget.EditText"' | sed -n 's/.*bounds="\[\([0-9]*\),\([0-9]*\)\]\[\([0-9]*\),\([0-9]*\)\]".*/\1 \2 \3 \4/p')
  set -- $b
  adb_ shell input tap $(( ($1 + $3) / 2 )) $(( ($2 + $4) / 2 ))
}
# Turn "Show unapproved apps" on (a tap can land while the keyboard closes: try again).
unapproved_on() {
  for _ in 1 2 3; do
    tap "Show unapproved apps" || true
    sleep 3
    ui | grep -q "approved for this device" && return 0
  done
}
# Whether the launcher has "MyDM Store" (ui/StoreLauncher), and MyDM's own icon.
launcher() {
  adb_ shell cmd package query-activities --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER 2>/dev/null \
    | tr -d '\r' | grep "$PKG/"
}
in_launcher() { launcher | grep -q "ui.StoreLauncher"; }
# Search the store for $1.
find_() {
  q=$1
  store
  search_box
  adb_ shell input text "$q"
  sleep 2
  adb_ shell input keyevent 111
  sleep 1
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
for i in $(seq 1 10); do
  adb_ shell dpm set-device-owner "$PKG/.AdminReceiver" >/dev/null 2>&1 && break
  sleep 6
done
ok "! in_launcher" "no store icon before enrollment"
adb_ shell settings put system screen_off_timeout 1800000
adb_ shell svc power stayon true

tok=$(sed -n 's/.*"android": *"\([^"]*\)".*/\1/p' "$LAB/seed.json")
gid=$(sed -n 's/.*"group": *"\([^"]*\)".*/\1/p' "$LAB/seed.json")
ids() { api "$API/api/v1/devices?device_group_id=$gid&limit=200" | tr ',' '\n' | sed -n 's/.*"id": *"\([0-9a-f-]*\)".*/\1/p' | sort; }
before=$(ids)
adb_ shell am start -n "$PKG/.provisioning.AdbEnrollActivity" --es server_url "$DEVICE_URL" --es enroll_token "$tok" --es ca_sha256 "$CA" >/dev/null
dev=""
for i in $(seq 1 60); do
  dev=$(ids | grep -v -x -F "$before" | head -n1 || true)
  [ -z "$before" ] && dev=$(ids | head -n1)
  [ -n "$dev" ] && break
  sleep 2
done
ok '[ -n "$dev" ]' "enrolled"
sleep 10
sync_now
sync_now

# The launcher's icon, opened the way a launcher does it.
ok 'in_launcher && launcher | grep -q "ui.StatusActivity"' "the launcher has MyDM Store beside MyDM Agent"
adb_ shell am force-stop "$PKG" >/dev/null 2>&1 || true
adb_ shell am start -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -f 0x10200000 \
  -n "$PKG/net.yplo.mydm.agent.ui.StoreLauncher" --es query shift >/dev/null 2>&1
sleep 6
x=$(ui)
ok 'printf %s "$x" | grep -q "text=\"Team Notes\""' "its icon opens the store, without another app's search"
adb_ shell input keyevent KEYCODE_HOME
sleep 1
adb_ shell input swipe 540 1900 540 500
sleep 3
shot android-launcher-store

store
x=$(ui)
for a in "Expense Scanner" "Field Survey" "Shift Planner" "Team Notes"; do
  ok 'printf %s "$x" | grep -q "text=\"$a\""' "the store lists $a"
done
ok 'printf %s "$x" | grep -q "text=\"All (4)\"" && printf %s "$x" | grep -q "text=\"Available (4)\""' "filters count four available apps"
ok 'printf %s "$x" | grep -q "Show unapproved apps"' "the unapproved switch is offered"
shot android-store

# The apps' own icons (mdm.icon): the server reads them from the packages and publishes them by
# itself, the phone keeps them for apps that aren't installed. Each file is one the policy names.
pol=$(sed -n 's/.*"policy": *"\([^"]*\)".*/\1/p' "$LAB/seed.json")
icons_in_policy() {
  n=$(api "$API/api/v1/policies/$pol" | tr ',{' '\n\n' | sed -n 's/^"version": *\([0-9]*\).*/\1/p' | sort -n | tail -n1)
  api "$API/api/v1/policies/$pol/versions/$n" | tr '{}' '\n\n' | grep '"media_type"' | sed -n 's/.*"sha256": *"\([0-9a-f]*\)".*/\1/p'
}
icons_on_phone() { adb_ shell run-as "$PKG" ls files/store-app-icons 2>/dev/null | tr -d '\r' | sed -n 's/\.img$//p'; }
have=""
for i in $(seq 1 12); do
  have=$(icons_on_phone)
  [ -n "$have" ] && break
  sync_now
done
want=$(icons_in_policy)
ok '[ -n "$have" ] && ! printf "%s\n" "$have" | grep -vxF "$want"' "the phone has the server's icons of the offered apps"

# Search.
find_ shift
x=$(ui)
ok 'printf %s "$x" | grep -q "text=\"Shift Planner\"" && ! printf %s "$x" | grep -q "text=\"Team Notes\""' "search narrows the list"

# Install Team Notes from the store.
find_ notes
tap "Install" || true
for i in $(seq 1 30); do
  adb_ shell pm list packages | grep -q net.yplo.mydm.lab.notes && break
  sleep 3
done
ok 'adb_ shell pm list packages | grep -q net.yplo.mydm.lab.notes' "Team Notes installs from the store"
store
x=$(ui)
ok 'printf %s "$x" | grep -q "text=\"Installed (1)\"" && printf %s "$x" | grep -q "text=\"Open\""' "it shows as installed with Open"
shot android-store-installed

# The history (contract §72): the install, and nothing that was there before.
adb_ shell input swipe 900 $(ui | tr '>' '\n' | grep -m1 'text="Installed (1)"' | sed -n 's/.*bounds="\[[0-9]*,\([0-9]*\)\]\[[0-9]*,\([0-9]*\)\]".*/\1 \2/p' | awk '{y=int(($1+$2)/2); print y, 100, y}') || true
sleep 1
tap "History" || true
sleep 2
x=$(ui)
ok 'printf %s "$x" | grep -q "text=\"Installed · " && printf %s "$x" | grep -q "text=\"Team Notes\""' "the history has the install"
ok '! printf %s "$x" | grep -q "text=\"Field Survey\""' "and only what changed"
shot android-store-history

# Unapproved apps: F-Droid only; a request reaches the server; the approval comes back.
store
unapproved_on
sleep 3
x=$(ui)
ok 'printf %s "$x" | grep -q "text=\"AntennaPod\"" && ! printf %s "$x" | grep -q "text=\"PuTTY\"" && ! printf %s "$x" | grep -q "text=\"GIMP\""' "unapproved apps come from F-Droid only"
shot android-store-unapproved
tap "Request" || true
sleep 2
adb_ shell input text "For%sthe%sfield%steam"
shot android-store-request
tap "Send request" || true
sleep 5
req=$(api "$API/api/v1/store-requests?state=pending")
ok 'printf %s "$req" | grep -q "\"device_id\":\"$dev\""' "the request reaches the console's queue"
rid=$(printf %s "$req" | tr -d '\n' | sed -n "s/.*{\"id\":\"\([^\"]*\)\",\"device_id\":\"$dev\".*/\1/p" | head -n1)
[ -n "$rid" ] && api -d '{"note":"Added to the store this week"}' "$API/api/v1/store-requests/$rid/approve" >/dev/null
store
unapproved_on
sleep 6
shot android-store-approved
ok 'ui | grep -q "Approved, being prepared"' "the approval shows in the store"

# The store turned off by policy: its icon goes, and comes back with it.
pid=$(sed -n 's/.*"policy": *"\([^"]*\)".*/\1/p' "$LAB/seed.json")
pver=$(sed -n 's/.*"version": *\([0-9]*\).*/\1/p' "$LAB/seed.json")
off=$(jget "$(api -d "{\"name\":\"Store off $(date +%s)\"}" "$API/api/v1/policies")" id)
api -d '{"settings":[{"type":"mdm.agent_ui@1","id":"default","value":{"show_app_store":false}}]}' "$API/api/v1/policies/$off/versions" >/dev/null
assign() { api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":$pver,\"priority\":10}$1]}" "$API/api/v1/device-groups/$gid/policies" >/dev/null; }
assign ",{\"policy_id\":\"$off\",\"version\":1,\"priority\":1000}"
sync_now; sync_now
ok '! in_launcher && launcher | grep -q "ui.StatusActivity"' "store off: only MyDM Agent is left in the launcher"
assign ""
sync_now; sync_now
ok 'in_launcher' "store on again: the icon is back"

adb_ emu kill >/dev/null 2>&1 || true
echo "$pass/$((pass+fail)) passed"
[ "$fail" -eq 0 ]
