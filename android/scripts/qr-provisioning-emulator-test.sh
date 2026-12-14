#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab run of the QR provisioning spike (TODO.md phase 0, docs/design/android-kiosk-mode-and-qr-provisioning.md
# "Spike results"): the console's QR payload, with Wi-Fi and a plain-HTTP download location on the
# lab network, provisions a wiped API 35 emulator as fully managed (part 1) and as a company-owned
# work profile (part 2), and the agent enrolls from the QR's admin extras by itself.
#
# Emulator images have no setup wizard with the six-tap QR scanner, so qr/StartProvisioning.java
# (run as root) hands the QR's JSON to Android's managed provisioning as the scanner would. From
# there on everything is Android's own path: joining the Wi-Fi from the QR, downloading the agent
# over HTTP, checking the signature checksum, device owner or work profile, the agent's GetProvisioningMode
# and policy compliance screens.
#
#   API=http://127.0.0.1:18960 ADMIN=<token> [AVD=mdm35] [SHOTS=<dir>] [APK=<offline debug APK>] \
#     sh android/scripts/qr-provisioning-emulator-test.sh
#
# The server's MDM_PUBLIC_URL must be the device API as the emulator reaches it over plain HTTP
# (http://10.0.2.2:<port>; server/deploy/labs/qrspike.env). Always targets $SERIAL. Wipes the AVD.
set -u
AVD=${AVD:-mdm35}
SDK=${ANDROID_SDK:-$HOME/AppData/Local/Android/Sdk}
ADB=${ADB:-$SDK/platform-tools/adb.exe}
EMU=${EMU:-$SDK/emulator/emulator.exe}
SERIAL=${SERIAL:-emulator-5554}
JDK=${JDK:-/c/Program Files/Android/Android Studio/jbr}
BUILD_TOOLS=${BUILD_TOOLS:-$(ls -d "$SDK"/build-tools/* | tail -n1)}
API=${API:-http://127.0.0.1:18960}/api/v1
APK=${APK:-android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk}
: "${ADMIN:?set ADMIN to the admin token of the test server}"
SHOTS=${SHOTS:-}
PKG=net.yplo.mydm.agent
WORK=${TMPDIR:-/tmp}/mydm-qr-spike
. "$(dirname "$0")/ui.sh"
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
adb_() { MSYS_NO_PATHCONV=1 "$ADB" -s "$SERIAL" "$@"; }
api() { curl -fsS -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' "$@"; }
py() { python -c "import sys,json; d=json.load(sys.stdin); $1"; }
win() { cygpath -w "$1" 2>/dev/null || echo "$1"; }
shot() { [ -n "$SHOTS" ] && mkdir -p "$SHOTS" && adb_ exec-out screencap -p > "$SHOTS/$1" && echo "screenshot $1"; }
profile_user() { adb_ shell pm list users 2>/dev/null | tr -d '\r' | grep -v 'UserInfo{0:' | sed -n 's/.*UserInfo{\([0-9]*\):.*/\1/p' | head -n1; }
prov_log() { adb_ logcat -d 2>/dev/null | tr -d '\r' | grep -E 'ManagedProvisioning|WifiConfigurationUtil|validateSsid' | grep -v -E 'fsync|Extra key' | tail -n "${1:-25}" | sed 's/^/   log: /'; }

boot() {
  adb_ emu kill >/dev/null 2>&1 || true
  sleep 3
  "$EMU" -avd "$AVD" -no-window -no-audio -no-snapshot -no-boot-anim -gpu swiftshader_indirect -wipe-data >/dev/null 2>&1 &
  sleep 10
  adb_ wait-for-device
  for _ in $(seq 1 150); do
    [ "$(adb_ shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ] && break
    sleep 3
  done
  adb_ root >/dev/null; sleep 3; adb_ wait-for-device
  adb_ shell input keyevent KEYCODE_WAKEUP
  adb_ shell wm dismiss-keyguard >/dev/null 2>&1
  adb_ push "$(win "$WORK/classes.dex")" /data/local/tmp/qr.dex >/dev/null
}

# Forget the saved networks, so the Wi-Fi from the QR is what connects the phone.
forget_wifi() {
  for n in $(adb_ shell cmd wifi list-networks | tr -d '\r' | awk 'NR>1 {print $1}' | sort -u); do
    adb_ shell cmd wifi forget-network "$n" >/dev/null 2>&1
  done
}

# Keep setup unfinished while provisioning runs (StartProvisioning --hold), as a phone's setup
# wizard does; stopped once the agent is owner, so Android's own finish marks setup complete.
hold_start() {
  adb_ shell 'CLASSPATH=/data/local/tmp/qr.dex nohup app_process /system/bin net.yplo.mydm.qr.StartProvisioning --hold >/dev/null 2>&1 &'
}
hold_stop() {
  adb_ shell 'pkill -f "StartProvisioning --hold"' >/dev/null 2>&1 || true
}
# The end of a phone's setup wizard: setup complete, then PROVISION_FINALIZATION, which makes
# managed provisioning hand the admin extras to the agent.
finalize() {
  adb_ shell 'CLASSPATH=/data/local/tmp/qr.dex app_process /system/bin net.yplo.mydm.qr.StartProvisioning --finalize' | tr -d '\r' | sed 's/^/   /'
  sleep 5
  finish_screens
}

unprovision() {
  adb_ shell settings put global device_provisioned 0
  adb_ shell settings put secure user_setup_complete 0
}

# The QR's JSON from the console API, handed to managed provisioning; then through Android's
# screens until it hands over (device owner, or a work profile whose last screen was left).
provision() {
  python -c "import json,sys; json.dump(json.load(open(sys.argv[1]))['provisioning'], open(sys.argv[2],'w'))" \
    "$(win "$WORK/qr-$1.out")" "$(win "$WORK/qr-$1.json")"
  adb_ push "$(win "$WORK/qr-$1.json")" /data/local/tmp/qr.json >/dev/null
  adb_ logcat -c
  # A phone in its setup wizard is not provisioned yet. The emulator has no setup wizard and marks
  # itself provisioned soon after its first boot, which managed provisioning then refuses
  # ("Device already provisioned"), so put the two flags back to where a new phone has them.
  unprovision
  hold_start
  adb_ shell 'CLASSPATH=/data/local/tmp/qr.dex app_process /system/bin net.yplo.mydm.qr.StartProvisioning /data/local/tmp/qr.json' | tr -d '\r' | sed 's/^/   /'
  sleep 6
  shot "qr-$1-start.png"
  for _ in $(seq 1 60); do
    echo "   provisioned=$(adb_ shell settings get global device_provisioned | tr -d '\r')"
    if [ "$1" = fm ]; then adb_ shell dpm list-owners 2>/dev/null | grep -q "$PKG" && { hold_stop; return 0; }
    else [ -n "$(profile_user)" ] && { hold_stop; return 0; }; fi
    for b in "Next" "NEXT" "Accept & continue" "ACCEPT & CONTINUE" "Accept and continue" "Continue" "Accept" "I agree"; do
      ui_tap "$b" >/dev/null 2>&1 && break
    done
    ui_has "Can't set up device" && { hold_stop; shot "qr-$1-failed.png"; return 1; }
    sleep 4
  done
  hold_stop
  return 1
}

# Leave managed provisioning's last screens, as a person would.
finish_screens() {
  for _ in $(seq 1 30); do
    adb_ shell dumpsys activity activities 2>/dev/null | grep -E 'mResumedActivity|topResumedActivity' | grep -qi managedprovisioning || return 0
    for b in "Done" "DONE" "Next" "NEXT" "Finish" "Continue" "Got it" "OK" "Ok"; do
      ui_tap "$b" >/dev/null 2>&1 && break
    done
    sleep 3
  done
}

# What the agent said about enrolling, for a failed run.
agent_log() {
  adb_ logcat -d 2>/dev/null | tr -d '\r' |
    grep -E ' (mdm\.[a-z]+|mdm-clock|ManagedProvisioning|DevicePolicyManager)[ ]*:|ADMIN_POLICY_COMPLIANCE|GET_PROVISIONING_MODE|PROFILE_PROVISIONING_COMPLETE|AndroidRuntime' |
    tail -40 | sed 's/^/   agent: /'
}

wait_device() {
  for _ in $(seq 1 60); do
    dev=$(api "$API/devices?device_group_id=$1" | py "d=d.get('items',d); print(d[0]['id'] if d else '')")
    [ -n "$dev" ] && return 0
    sleep 5
  done
  return 1
}

# A setting state from the newest report, e.g. android.password@1/device=compliant.
state() { api "$API/devices/$1/reports" | py "r=d[0] if isinstance(d,list) else d['items'][0]; print(' '.join(s['type']+('/'+s['scope'] if s.get('scope') else '')+'='+s['state'] for s in r['settings']))" 2>/dev/null; }
wait_state() {
  for _ in $(seq 1 40); do state "$1" | grep -qE "$2" && return 0; sleep 6; done
  return 1
}

group_with_policy() {
  g=$(api -d "{\"name\":\"$1-$run\"}" "$API/device-groups" | py "print(d['id'])")
  p=$(api -d "{\"name\":\"QR spike $1 $run\"}" "$API/policies" | py "print(d['id'])")
  v=$(api -d "{\"settings\":$2}" "$API/policies/$p/versions" | py "print(d['version'])")
  api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$p\",\"version\":$v,\"priority\":10}]}" "$API/device-groups/$g/policies" >/dev/null
  echo "$g"
}

echo "== tool and server"
mkdir -p "$WORK/cls"
"$JDK/bin/javac" --release 11 -cp "$(win "$(ls -d "$SDK"/platforms/android-3[5-9]* | head -n1)/android.jar")" \
  -d "$(win "$WORK/cls")" "$(dirname "$0")/qr/StartProvisioning.java" &&
  cmd //c "$(win "$BUILD_TOOLS/d8.bat") --min-api 30 --output $(win "$WORK") $(win "$WORK/cls/net/yplo/mydm/qr/StartProvisioning.class")" &&
  [ -s "$WORK/classes.dex" ] && ok "QR hand-off tool built" || { bad "tool build"; exit 1; }
curl -fsS -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/vnd.android.package-archive' \
  --data-binary "@$APK" "$API/agent-releases/android" >/dev/null && ok "agent release uploaded" || bad "agent release upload"
run=$(date +%H%M%S)

echo "== part 1: fully managed from the QR"
gid=$(group_with_policy qr-fm '[{"type":"android.password@1","id":"default","value":{"passwordMinimumLength":4,"passwordQuality":"NUMERIC"}}]')
api -d "{\"device_group_id\":\"$gid\",\"wifi\":{\"ssid\":\"AndroidWifi\"}}" "$API/enrollment/android-qr" > "$WORK/qr-fm.out"
py "p=d['provisioning']; print(p['android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_DOWNLOAD_LOCATION'])" < "$WORK/qr-fm.out" | grep -q '^http://' &&
  ok "download location is plain HTTP on the lab network" || bad "download location"
[ "$(py "print(d['provisioning']['android.app.extra.PROVISIONING_WIFI_SSID'])" < "$WORK/qr-fm.out")" = '"AndroidWifi"' ] &&
  ok "SSID in quotes, as provisioning wants it" || bad "SSID not quoted"
boot
forget_wifi
# The emulator image has no setup wizard and may mark itself provisioned during first boot; the
# hold step below puts it back to "setup running", so this only says which way it came up.
echo "   device_provisioned after boot: $(adb_ shell settings get global device_provisioned | tr -d '\r') (the hold step resets it)"
if provision fm; then ok "agent is device owner"; else bad "fully managed provisioning"; prov_log; fi
prov_log 200 | grep -q 'validateSsid failed' && bad "Wi-Fi from the QR refused" || ok "Wi-Fi from the QR accepted"
prov_log 200 | grep -q 'Starting download.*http://' && ok "agent downloaded over HTTP" || bad "no download seen"
adb_ shell cmd wifi status | grep -q 'AndroidWifi' && ok "joined the QR's Wi-Fi" || bad "not on the QR's Wi-Fi"
finish_screens; finalize
if wait_device "$gid"; then ok "enrolled from the QR's admin extras"; else bad "did not enroll"; agent_log; fi
api "$API/devices/$dev" | py "print(d.get('management_mode'))" | grep -q fully_managed && ok "device is fully_managed" || bad "mode"
wait_state "$dev" 'android.password@1(/[a-z_]+)?=(compliant|applied|pending)' && ok "policy reached the device" || bad "no report: $(state "$dev")"
shot qr-fm-done.png

echo "== part 2: company-owned work profile from the QR"
gid2=$(group_with_policy qr-cope '[{"type":"android.restrictions@1","id":"default","scope":"personal","value":{"bluetoothConfigDisabled":true}}]')
api -d "{\"device_group_id\":\"$gid2\",\"management_mode\":\"cope_work_profile\",\"wifi\":{\"ssid\":\"AndroidWifi\"}}" "$API/enrollment/android-qr" > "$WORK/qr-cope.out"
boot
forget_wifi
if provision cope; then WP=$(profile_user); ok "Android made the work profile (user $WP)"; else bad "COPE provisioning"; prov_log 40; fi
finish_screens; finalize
adb_ shell dpm list-owners 2>/dev/null | tr -d '\r' | grep -q "$PKG" && ok "agent owns the profile" || bad "no owner"
if wait_device "$gid2"; then ok "enrolled from the QR's admin extras"; else bad "did not enroll"; agent_log; fi
api "$API/devices/$dev" | py "print(d.get('management_mode'))" | grep -q cope_work_profile && ok "device is cope_work_profile" || bad "mode"
wait_state "$dev" 'android.restrictions@1/personal=(compliant|applied)' && ok "personal-side restriction applied" || bad "state: $(state "$dev")"
shot qr-cope-done.png

adb_ emu kill >/dev/null 2>&1
echo "== $pass passed, $fail failed"
[ "$fail" = 0 ]
