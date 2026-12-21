#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: roaming, metered networks and the person's pause (mdm.download_rules@1, contract §45,
# docs/design/roaming-metered-networks-and-user-pause.md) on the emulator, against a branch server.
# Wipes and boots the AVD headless with automatic date and time off (the clock is moved forward in
# parts 4 and 5, and never back: a clock moved back never extends a pause), makes the agent device
# owner and enrolls it on Wi-Fi into a policy with the test app and the download rules. Then:
#   1. roaming: NOT RUN. The API 35 image's mobile data never comes up (telephony refuses it with
#      SIM_NOT_READY, DATA_CONFIG_NOT_READY and NO_SUITABLE_DATA_PROFILE, and the modem's eth0 stays
#      down, also with the data SIM set), so `gsm data roaming` sets the roaming flag on a phone
#      without a network to sync over. Wi-Fi is never roaming. Roaming is left to a real phone;
#      core/DownloadRules' JVM tests cover the decision;
#   2. metered (the emulator's Wi-Fi marked metered with `cmd netpolicy`): an update under the
#      1 MB limit installs, an app over it waits (held_metered, pending, never failed) and the
#      policy still syncs; with `metered: pause` even a small update waits; both install once the
#      network is unmetered again;
#   3. the person's pause from the status screen: the picker offers no more than `max_days`, the
#      schema refuses more than 7, an update waits (held_user_pause until …), the pause events,
#      the `downloads` section and the --downloads-held filter reach the server; `mdm.critical`
#      installs during the pause, waits with critical_overrides_pause off, and force now installs;
#   4. the reminder: a 1-day pause, the clock moved to 59 minutes before its end: the notification
#      comes once, tapping it opens the status screen; a pause that runs out ends (who expired); a
#      second pause's reminder goes away when the person resumes (who user);
#   5. a multi-app kiosk: with in_kiosk off neither the store menu nor Device settings offers a
#      pause, with it on both do; the reminder tapped in lock task stays in the kiosk with each
#      home: the Launcher3 fork (store; with in_kiosk off, Device settings), the basic grid after
#      three crashes (store) and a single-app kiosk (nothing opens).
#
#   sh server/deploy/lab.sh build dlrules && sh server/deploy/lab.sh up dlrules
#   (cd android && ./gradlew :app:assembleOfflineDebug)
#   for v in 1 2 3 4; do ./gradlew :testapp:assembleDebug -PtestappVersionCode=$v; copy to testapp-$v.apk; done
#   ./gradlew :testapp:assembleDebug -PtestappId=net.yplo.mydm.bigapp -PtestappPadMb=2   -> bigapp-1.apk
#   ./gradlew :testapp:assembleDebug -PtestappId=net.yplo.mydm.critapp -PtestappVersionCode=1|2 -> critapp-1|2.apk
#   ADMIN=$(cat .lab-dlrules/admin.txt) TESTAPPS=<that folder> sh android/scripts/download-rules-emulator-test.sh
#   sh server/deploy/lab.sh drop dlrules
#
# The basic grid needs the debug APK (lab/KioskCrashReceiver). SHOTS=<folder> saves screenshots.
# Always targets $SERIAL: a real phone may be attached too.
set -u
export MSYS_NO_PATHCONV=1
AVD=${AVD:-mdm35}
SDK=${ANDROID_SDK:-$HOME/AppData/Local/Android/Sdk}
ADB=${ADB:-$SDK/platform-tools/adb.exe}
EMU=${EMU:-$SDK/emulator/emulator.exe}
SERIAL=${SERIAL:-emulator-5554}
API=${API:-http://127.0.0.1:21440}/api/v1
DEVICE_URL=${DEVICE_URL:-http://10.0.2.2:21441}
APK=${APK:-android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk}
SHOTS=${SHOTS:-}
PUB=${PUB:-.lab-dlrules/publish.json}  # the last publish answer
: "${ADMIN:?set ADMIN to the admin token of the test server}"
: "${TESTAPPS:?set TESTAPPS to the folder with the test apps}"
PKG=net.yplo.mydm.agent
APP=net.yplo.mydm.testapp
BIG=net.yplo.mydm.bigapp
CRIT=net.yplo.mydm.critapp
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
note() { echo "NOTE: $*"; }
adb_() { "$ADB" -s "$SERIAL" "$@"; }
api() { curl -fsS -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' "$@"; }
py() { python -c "import sys,json; d=json.load(sys.stdin); $1"; }
sync_now() { adb_ shell am broadcast -n "$PKG/.sync.SyncNowReceiver" >/dev/null 2>&1; }
vc() { adb_ shell dumpsys package "$1" 2>/dev/null | tr -d '\r' | sed -n 's/.*versionCode=\([0-9]*\).*/\1/p' | head -1; }
awake() { adb_ shell input keyevent KEYCODE_WAKEUP; adb_ shell wm dismiss-keyguard; adb_ shell svc power stayon true; }
shot() { [ -z "$SHOTS" ] || adb_ exec-out screencap -p > "$SHOTS/$1.png"; }
resumed() { adb_ shell dumpsys activity activities 2>/dev/null | tr -d '\r' | grep -E "topResumedActivity|mResumedActivity" | head -1; }
locked() { adb_ shell dumpsys activity activities 2>/dev/null | tr -d '\r' | grep -q "mLockTaskModeState=LOCKED"; }
ui() { adb_ shell uiautomator dump /sdcard/ui.xml >/dev/null 2>&1; adb_ shell cat /sdcard/ui.xml 2>/dev/null | tr -d '\r'; }
# Centre of the first node whose text or content-desc is $1, in the dump $2.
centre() {
  printf '%s' "$2" | tr '>' '\n' | grep -E "(text|content-desc)=\"$1\"" | head -1 \
    | sed -n 's/.*bounds="\[\([0-9]*\),\([0-9]*\)\]\[\([0-9]*\),\([0-9]*\)\]".*/\1 \2 \3 \4/p' \
    | { read -r a b c d && echo "$(((a + c) / 2)) $(((b + d) / 2))"; }
}
# Tap the node with this text (scrolling down up to $2 times to find it); false when not there.
tap() {
  for _ in $(seq 0 "${2:-0}"); do
    x=$(ui)
    p=$(centre "$1" "$x")
    if [ -n "$p" ]; then adb_ shell input tap $p; sleep 2; return 0; fi
    adb_ shell input swipe 540 1600 540 600 300; sleep 1
  done
  return 1
}
# Whether this text is on screen, scrolling down up to $2 times.
shows() {
  for _ in $(seq 0 "${2:-0}"); do
    ui | grep -q "text=\"$1" && return 0
    adb_ shell input swipe 540 1600 540 600 300; sleep 1
  done
  return 1
}
until_() { # $1 = seconds, rest = condition; syncs every 15 s
  t=$1; shift
  for i in $(seq 1 $((t / 5))); do
    eval "$@" && return 0
    [ $((i % 3)) -eq 1 ] && sync_now
    sleep 5
  done
  eval "$@"
}

# ---- server side ----
latest_report() { api "$API/devices/$dev/reports" | py "r=d[0] if isinstance(d,list) else d['items'][0]; print(json.dumps(r['settings']))"; }
# State and detail the device last reported for the app setting of package $1.
app_state() { latest_report | python -c "
import sys,json
for s in json.load(sys.stdin):
    if s['type'].startswith('android.applications') and '$1' in json.dumps(s):
        print(s['state'] + ': ' + (s.get('detail') or ''))" | head -1; }
merged() { api "$API/devices/$dev/reports" | py "r=d[0] if isinstance(d,list) else d['items'][0]; print(r.get('merged_policy_sha256') or '')"; }
# Waits until the device reports a merged policy other than $1 (it applied a newer version).
applied() { until_ 120 '[ "$(merged)" != "$1" ]'; }
rules_state() { latest_report | py "print(' | '.join(s['state']+': '+(s.get('detail') or '') for s in d if s['type'].startswith('mdm.download_rules')))"; }
downloads_section() { api "$API/devices/$dev/inventory" | py "print(json.dumps((((d.get('sections') or {}).get('downloads') or {}).get('data')) or {}))"; }
held_filter() { api "$API/devices?downloads_held=true&device_group_id=$gid" | py "i=d['items'] if isinstance(d,dict) else d; print(' '.join(x['id'] for x in i))"; }
timeline() { api "$API/devices/$dev/timeline?limit=200"; }

# ---- policy ----
upload() { # $1 = apk file: prints the android.applications@1 value
  up=$(curl -fsS -H "Authorization: Bearer $ADMIN" -H "Content-Type: application/vnd.android.package-archive" --data-binary "@$TESTAPPS/$1" "$API/apps/android")
  printf '%s' "$up" | tr -d '\n' | sed -n 's/.*"setting":\({.*}\)}$/\1/p'
}
item() { # $1 = package, $2 = uploaded value, $3 = extra mdm fields as python dict text (optional)
  x=${3:-}; [ -n "$x" ] || x='{}'
  printf '%s' "$2" | python -c "
import sys,json
v=json.load(sys.stdin); v.setdefault('mdm',{}).update($x)
print(json.dumps({'type':'android.applications@1','id':'$1','value':v}))"
}
RULES='{"roaming":"pause","metered":"limit","metered_limit_mb":1,"user_pause":{"allowed":true,"max_days":7,"per_month":0,"in_kiosk":false},"critical_overrides_pause":true}'
# Publishes the settings (a JSON list) as the next version and assigns it; prints the HTTP status.
publish() {
  code=$(curl -s -o "$PUB" -w '%{http_code}' -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
    -d "{\"settings\":$1}" "$API/policies/$pid/versions")
  if [ "$code" = 201 ] || [ "$code" = 200 ]; then
    ver=$(py "print(d['version'])" < "$PUB")
    api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":$ver,\"priority\":10}]}" "$API/device-groups/$gid/policies" >/dev/null
  fi
  echo "$code"
}
rules() { # $1 = python dict text merged into RULES
  x=${1:-}; [ -n "$x" ] || x='{}'
  printf '%s' "$RULES" | python -c "import sys,json; r=json.load(sys.stdin); u=$x; p=u.pop('user_pause',{}); r.update(u); r['user_pause'].update(p); print(json.dumps({'type':'mdm.download_rules@1','value':r}))"
}

# ---- networks: the emulator's only working one is Wi-Fi (no mobile data on this image), metered
# or not by its policy, as Settings' "Network usage: Treat as metered" makes it ----
net_state() { adb_ shell dumpsys connectivity 2>/dev/null | tr -d '\r' | grep -m1 -o "Capabilities: [A-Z_&]*" ; }
wifi() { adb_ shell svc wifi enable; adb_ shell cmd netpolicy set metered-network '"AndroidWifi"' false; sleep 10; }
metered() { adb_ shell svc wifi enable; adb_ shell cmd netpolicy set metered-network '"AndroidWifi"' true; sleep 10; }
seen_network() { downloads_section | py "print(json.dumps(d.get('network')))"; }

# ---- the clock (root) ----
dev_epoch() { adb_ shell date +%s | tr -d '\r'; }
set_clock() {
  t=$(python -c "import datetime; print(datetime.datetime.fromtimestamp($1, datetime.timezone.utc).strftime('%m%d%H%M%Y.%S'))")
  adb_ shell "TZ=UTC date $t" >/dev/null
}
# The end of the running pause on the device (epoch seconds), from the inventory section.
pause_end() { downloads_section | py "import datetime; u=d.get('pause_until'); print(int(datetime.datetime.fromisoformat(u.replace('Z','+00:00')).timestamp()) if u else '')"; }
reminder_shown() { adb_ shell dumpsys notification --noredact 2>/dev/null | tr -d '\r' | grep -q "Downloads resume soon"; }
# Moves the clock to 59 minutes before the running pause ends; false without a pause.
near_end() {
  e=$(pause_end)
  [ -n "$e" ] || return 1
  set_clock $((e - 3540))
  echo "   device clock: $(adb_ shell date -u | tr -d '\r') (pause ends $(python -c "import datetime;print(datetime.datetime.fromtimestamp($e,datetime.timezone.utc))"))"
}
# Opens the notification shade and taps the reminder.
tap_reminder() {
  adb_ shell cmd statusbar expand-notifications; sleep 2
  tap "Downloads resume soon" 0 || { adb_ shell cmd statusbar collapse; return 1; }
}
open_status() { adb_ shell am start -n "$PKG/.ui.StatusActivity" >/dev/null; sleep 3; }
# Pause for one day from the status screen ($1: from the store menu instead).
pause_day() {
  if [ "${1:-}" = store ]; then
    tap "More options" 0 && tap "Pause downloads" 0 && tap "1 day" 0
  else
    open_status && tap "Pause downloads" 6 && tap "1 day" 0
  fi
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
adb_ root >/dev/null 2>&1; sleep 3; adb_ wait-for-device
for i in 1 2 3 4 5; do adb_ shell true 2>/dev/null && break; sleep 2; done
adb_ shell settings put global auto_time 0
owner=""
for i in 1 2 3 4 5 6; do  # just after boot Android may still count a setup account: retry
  adb_ install -r "$APK" >/dev/null 2>&1 && adb_ shell dpm set-device-owner "$PKG/.AdminReceiver" >/dev/null 2>&1 && { owner=1; break; }
  sleep 5
done
[ -n "$owner" ] && ok "agent installed as device owner" || { bad "device owner"; adb_ emu kill; exit 1; }
adb_ shell pm grant "$PKG" android.permission.POST_NOTIFICATIONS 2>/dev/null
awake
wifi

echo "== enrolled on Wi-Fi: the first install goes"
run=$(date +%s)
gid=$(api -d "{\"name\":\"dlrules-android-$run\"}" "$API/device-groups" | py "print(d['id'])")
pid=$(api -d "{\"name\":\"Download rules $run\"}" "$API/policies" | py "print(d['id'])")
A1=$(upload testapp-1.apk); A2=$(upload testapp-2.apk); A3=$(upload testapp-3.apk); A4=$(upload testapp-4.apk)
B1=$(upload bigapp-1.apk); C1=$(upload critapp-1.apk); C2=$(upload critapp-2.apk)
for v in "$A1" "$A2" "$A3" "$A4" "$B1" "$C1" "$C2"; do [ -n "$v" ] || bad "an upload gave no setting"; done
printf '%s' "$B1" | grep -q '"size"' && note "bigapp carries mdm.size: $(printf '%s' "$B1" | python -c "import sys,json;print(json.load(sys.stdin)['mdm'].get('size'))") bytes" \
  || note "the uploaded value has no mdm.size: the server stamps it at publish"
[ "$(publish "[$(item $APP "$A1"),$(rules)]")" = 201 ] || bad "publish v1"
tok=$(api -d "{\"platform\":\"android\",\"device_group_id\":\"$gid\"}" "$API/enrollment-tokens" | py "print(d['token'])")
adb_ shell am start -n "$PKG/.provisioning.AdbEnrollActivity" --es server_url "$DEVICE_URL" --es enroll_token "$tok" >/dev/null
dev=""
for i in $(seq 1 60); do
  dev=$(api "$API/devices?device_group_id=$gid" | py "i=d['items'] if isinstance(d,dict) else d; print(i[0]['id'] if i else '')" 2>/dev/null)
  [ -n "$dev" ] && break
  sleep 3
done
[ -n "$dev" ] && ok "enrolled ($dev)" || { bad "did not enroll"; adb_ emu kill; exit 1; }
until_ 180 '[ "$(vc $APP)" = 1 ]' && ok "Wi-Fi: versionCode 1 installed" || bad "not installed on Wi-Fi (vc=$(vc $APP)): $(app_state $APP)"
until_ 60 'rules_state | grep -q compliant' && ok "the setting reports compliant: $(rules_state)" || bad "setting: $(rules_state)"
until_ 60 'seen_network | grep -q "\"roaming\": false"' && ok "inventory section downloads: $(downloads_section)" || bad "no downloads section: $(downloads_section)"

echo "== 1. roaming"
note "roaming not run: the emulator has no mobile data to roam on (see the top of this script)"

echo "== 2. metered: under the limit goes, over it waits; policy still syncs"
metered
echo "   $(net_state)"
printf '%s' "$(net_state)" | grep -q NOT_METERED && bad "Wi-Fi still unmetered" || ok "Wi-Fi marked metered"
[ "$(publish "[$(item $APP "$A2"),$(item $BIG "$B1"),$(rules)]")" = 201 ] || bad "publish v2 and bigapp"
until_ 180 '[ "$(vc $APP)" = 2 ]' && ok "metered: versionCode 2 (under 1 MB) installed" || bad "small update on metered (vc=$(vc $APP)): $(app_state $APP)"
until_ 120 'app_state $BIG | grep -q "pending: held_metered"' && ok "2 MB app over the 1 MB limit held, policy synced: $(app_state $BIG)" || bad "big app: $(app_state $BIG) / installed vc=$(vc $BIG)"
app_state $BIG | grep -q "^failed" && bad "big app reported failed" || ok "held app not reported failed"
[ -z "$(vc $BIG)" ] && ok "big app not installed on the metered network" || bad "big app installed on metered"
until_ 60 'seen_network | grep -q "\"metered\": true"' && ok "the server sees a metered network: $(downloads_section)" || bad "metered not in the section: $(downloads_section)"
until_ 60 'rules_state | grep -q "holding back 1 download"' && ok "setting: $(rules_state)" || bad "setting detail: $(rules_state)"
until_ 60 'held_filter | grep -q "$dev"' && ok "--downloads-held lists the device" || bad "downloads_held filter: '$(held_filter)'"
shot metered-status
[ "$(publish "[$(item $APP "$A3"),$(item $BIG "$B1"),$(rules "{'metered':'pause'}")]")" = 201 ] || bad "publish metered pause"
until_ 120 'app_state $APP | grep -q "pending: held_metered"' && ok "metered pause: a small update waits too: $(app_state $APP)" || bad "metered pause: $(app_state $APP)"
[ "$(vc $APP)" = 2 ] && ok "versionCode 2 still installed" || bad "updated on metered with metered pause (vc=$(vc $APP))"
wifi
echo "   $(net_state)"
until_ 240 '[ "$(vc $BIG)" = 1 ] && [ "$(vc $APP)" = 3 ]' && ok "unmetered: the big app and versionCode 3 installed" || bad "not released when unmetered (big=$(vc $BIG) app=$(vc $APP)): $(app_state $BIG) / $(app_state $APP)"
until_ 60 '[ -z "$(held_filter)" ]' && ok "--downloads-held no longer lists it" || bad "still listed: '$(held_filter)'"
[ "$(publish "[$(item $APP "$A3"),$(item $BIG "$B1"),$(rules)]")" = 201 ] || bad "publish back"

echo "== 3. the person's pause"
code=$(publish "[$(item $APP "$A3"),$(rules "{'user_pause':{'max_days':8}}")]")
[ "$code" = 400 ] || [ "$code" = 422 ] && ok "a pause longer than 7 days is refused ($code)" || bad "max_days 8 accepted ($code)"
[ "$(publish "[$(item $APP "$A3"),$(item $BIG "$B1"),$(rules "{'user_pause':{'max_days':3}}")]")" = 201 ] || bad "publish max_days 3"
until_ 60 'rules_state | grep -q compliant' >/dev/null
sync_now; sleep 8
open_status
if tap "Pause downloads" 6; then
  x=$(ui)
  printf '%s' "$x" | grep -q 'text="3 days"' && ! printf '%s' "$x" | grep -q 'text="7 days"' \
    && ok "max_days 3: the picker offers up to 3 days" || bad "picker with max_days 3: $(printf '%s' "$x" | grep -o 'text="[0-9] [a-z]*"' | tr '\n' ' ')"
  shot pause-picker
  adb_ shell input keyevent KEYCODE_BACK; sleep 1
else
  bad "no Pause downloads on the status screen"
fi
[ "$(publish "[$(item $APP "$A3"),$(item $BIG "$B1"),$(rules)]")" = 201 ] || bad "publish max_days 7"
sync_now; sleep 8
open_status
if tap "Pause downloads" 6; then
  ui | grep -q 'text="7 days"' && ok "max_days 7: 7 days offered" || bad "7 days not offered"
  tap "1 day" 0 && ok "paused for a day from the status screen" || bad "could not pick 1 day"
else
  bad "no Pause downloads on the status screen"
fi
open_status
shows "Paused until" 6 && ok "status screen: Paused until …" || bad "status screen doesn't say paused"
shows "Resume downloads" 6 && ok "status screen offers Resume downloads" || bad "no Resume downloads"
shot paused-status
until_ 90 '[ -n "$(pause_end)" ]' && ok "pause_until reaches the server: $(downloads_section)" || bad "no pause_until: $(downloads_section)"
until_ 60 'timeline | grep -q download_pause_started' && ok "timeline: download_pause_started" || bad "no pause start in the timeline"
held_filter | grep -q "$dev" && ok "--downloads-held lists the paused device" || bad "filter while paused: '$(held_filter)'"
[ "$(publish "[$(item $APP "$A4"),$(item $BIG "$B1"),$(rules)]")" = 201 ] || bad "publish v4"
until_ 120 'app_state $APP | grep -q "pending: held_user_pause until"' && ok "update held by the pause: $(app_state $APP)" || bad "not held by the pause: $(app_state $APP)"
[ "$(vc $APP)" = 3 ] && ok "versionCode 3 still installed during the pause" || bad "updated during the pause (vc=$(vc $APP))"
[ "$(publish "[$(item $APP "$A4"),$(item $BIG "$B1"),$(item $CRIT "$C1" "{'critical':True}"),$(rules)]")" = 201 ] || bad "publish critical"
until_ 180 '[ "$(vc $CRIT)" = 1 ]' && ok "critical app installs during the pause" || bad "critical app not installed: $(app_state $CRIT)"
[ "$(publish "[$(item $APP "$A4"),$(item $BIG "$B1"),$(item $CRIT "$C2" "{'critical':True}"),$(rules "{'critical_overrides_pause':False}")]")" = 201 ] || bad "publish critical v2"
until_ 120 'app_state $CRIT | grep -q "pending: held_user_pause"' && ok "critical_overrides_pause off: the critical update waits: $(app_state $CRIT)" || bad "critical with overrides off: $(app_state $CRIT) vc=$(vc $CRIT)"
[ "$(publish "[$(item $APP "$A4"),$(item $BIG "$B1"),$(item $CRIT "$C2" "{'critical':True}"),$(rules)]")" = 201 ] || bad "publish overrides on"
until_ 120 '[ "$(vc $CRIT)" = 2 ]' && ok "overrides on again: the critical update installs" || bad "critical v2: $(app_state $CRIT)"
# Force now from the console (contract §45.2): the server marks the policy's item critical.
app_id=$(api "$API/apps?limit=200" | py "i=d['items'] if isinstance(d,dict) else d; print([a['id'] for a in i if a.get('identifier')=='$APP'][0])" 2>/dev/null)
if [ -n "$app_id" ]; then
  fr=$(curl -s -w ' %{http_code}' -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' -d "{\"group_ids\":[\"$gid\"],\"reason\":\"lab: download rules\"}" "$API/apps/$app_id/force-install")
  echo "   force-install: $fr"
  until_ 180 '[ "$(vc $APP)" = 4 ]' && ok "force now installs versionCode 4 during the pause" || bad "force now: $(app_state $APP) vc=$(vc $APP)"
else
  bad "no catalog app for $APP: force now not tried"
fi
shot paused-after-force

echo "== 4. the reminder an hour before the end"
until_ 30 'reminder_shown' && bad "reminder shown a day early" || ok "no reminder with a day left"
near_end && ok "clock moved" || bad "no pause end to move to"
sync_now; sleep 10
until_ 60 'reminder_shown' && ok "reminder shown 59 minutes before the end" || bad "no reminder"
n=$(adb_ shell dumpsys notification --noredact 2>/dev/null | tr -d '\r' | grep -c "android.title=String (Downloads resume soon)")
[ "$n" = 1 ] && ok "one reminder notification" || bad "$n reminder notifications"
shot reminder
if tap_reminder; then
  sleep 2
  resumed | grep -q StatusActivity && ok "tapping it opens the status screen" || bad "tap opened: $(resumed)"
else
  bad "reminder not found in the shade"
fi
reminder_shown && bad "the reminder stayed after the tap" || ok "the tapped reminder is gone"
sync_now; sleep 10; sync_now; sleep 10
reminder_shown && bad "the reminder came again" || ok "two more rounds: the reminder doesn't come again"
e=$(pause_end); set_clock $((e + 60)); sync_now
until_ 90 'timeline | grep -q "\"who\": *\"expired\""' && ok "a pause that ran out ends (who expired)" || bad "no expired end in the timeline"
until_ 60 'app_state $APP | grep -qv held_user_pause' >/dev/null
resumed | grep -q StatusActivity && { shows "Pause downloads" 6 && ok "the status screen left open offers Pause again once the pause ended" || bad "the open status screen still shows the ended pause"; }
# A second pause: its reminder goes away when the person resumes.
pause_day && ok "second 1-day pause" || bad "second pause not started"
sync_now; until_ 90 '[ -n "$(pause_end)" ]' >/dev/null
near_end >/dev/null; sync_now
until_ 60 'reminder_shown' && ok "second pause: reminder shown" || bad "second pause: no reminder"
open_status
tap "Resume downloads" 6 && ok "Resume downloads tapped" || bad "no Resume downloads"
sleep 3
reminder_shown && bad "the reminder stayed after Resume" || ok "Resume removes the reminder"
until_ 90 'timeline | grep -q "\"who\": *\"user\""' && ok "timeline: pause ended by the user" || bad "no user end in the timeline"
until_ 90 '[ -z "$(pause_end)" ]' && ok "pause_until gone from the section" || bad "pause_until still there: $(downloads_section)"

echo "== 5. multi-app kiosk"
KIOSK="{\"type\":\"android.kiosk@1\",\"value\":{\"mode\":\"multi_app\",\"apps\":[\"$APP\"],\"kioskCustomization\":{\"statusBar\":\"NOTIFICATIONS_AND_SYSTEM_INFO_ENABLED\",\"systemNavigation\":\"NAVIGATION_ENABLED\"}}}"
SINGLE="{\"type\":\"android.kiosk@1\",\"value\":{\"mode\":\"single_app\",\"apps\":[\"$APP\"],\"kioskCustomization\":{\"statusBar\":\"NOTIFICATIONS_AND_SYSTEM_INFO_ENABLED\"}}}"
UI='{"type":"mdm.agent_ui@1","value":{"show_settings":"basic","show_app_store":true}}'
base="$(item $APP "$A4"),$(item $BIG "$B1"),$(item $CRIT "$C2" "{'critical':True}"),$UI"
[ "$(publish "[$base,$KIOSK,$(rules)]")" = 201 ] || bad "publish kiosk"
adb_ shell input keyevent KEYCODE_HOME
until_ 120 'locked' && ok "kiosk in lock task: $(resumed)" || bad "no lock task: $(resumed)"
resumed | grep -q "launcher3" && ok "the Launcher3 fork is home" || note "home is $(resumed)"
# in_kiosk off: no pause in the store's menu nor on Device settings.
adb_ shell input keyevent KEYCODE_HOME; sleep 2
tap "App store" 0 && { tap "More options" 0; ui | grep -q 'text="Pause downloads"' && bad "store menu offers a pause with in_kiosk off" || ok "in_kiosk off: no pause in the store menu"; adb_ shell input keyevent KEYCODE_BACK; } || bad "no App store button"
adb_ shell input keyevent KEYCODE_HOME; sleep 2
tap "Device settings" 0 && { shows "Pause downloads" 6 && bad "Device settings offers a pause with in_kiosk off" || ok "in_kiosk off: no pause on Device settings"; } || bad "no Device settings button"
shot kiosk-off-settings
# in_kiosk on: both offer it.
[ "$(publish "[$base,$KIOSK,$(rules "{'user_pause':{'in_kiosk':True}}")]")" = 201 ] || bad "publish in_kiosk"
sync_now; sleep 12
adb_ shell input keyevent KEYCODE_HOME; sleep 2
tap "Device settings" 0 && { shows "Pause downloads" 6 && ok "in_kiosk on: Device settings offers the pause" || bad "in_kiosk on: no pause on Device settings"; } || bad "no Device settings button"
adb_ shell input keyevent KEYCODE_HOME; sleep 2
if tap "App store" 0; then
  tap "More options" 0
  ui | grep -q 'text="Pause downloads"' && ok "in_kiosk on: the store menu offers the pause" || bad "in_kiosk on: no pause in the store menu"
  shot kiosk-store-menu
  tap "Pause downloads" 0 && tap "1 day" 0 && ok "paused from the kiosk store" || bad "pause from the kiosk store"
else
  bad "no App store button"
fi
# reminder_in_kiosk <label> <screen expected after the tap, or "none">
reminder_in_kiosk() {
  sync_now; until_ 90 '[ -n "$(pause_end)" ]' >/dev/null
  adb_ shell input keyevent KEYCODE_HOME; sleep 2
  near_end >/dev/null; sync_now
  if until_ 60 'reminder_shown'; then
    before=$(resumed)
    if tap_reminder; then
      sleep 3
      after=$(resumed)
      locked && ok "$1: still in lock task after the tap" || bad "$1: lock task left after the tap"
      case "$2" in
        none) [ "$after" = "$before" ] && ok "$1: nothing opens, the kiosk stays in front" || bad "$1: the tap opened $after (was $before)" ;;
        *) printf '%s' "$after" | grep -q "$2" && ok "$1: the tap opens $2" || bad "$1: the tap opened $after, not $2" ;;
      esac
      shot "kiosk-reminder-$(printf '%s' "$1" | tr ' ' '-')"
      adb_ shell input keyevent KEYCODE_BACK; sleep 2
      locked && ok "$1: Back stays in the kiosk ($(resumed | sed 's/.* //'))" || bad "$1: Back left the kiosk"
    else
      bad "$1: reminder not found in the shade (status bar in lock task)"
    fi
  else
    bad "$1: no reminder"
  fi
  # End this pause so the next one can start.
  e=$(pause_end); [ -n "$e" ] && set_clock $((e + 60)); sync_now; sleep 8
}
reminder_in_kiosk "fork, in_kiosk on" StoreActivity
# Fork with in_kiosk off: a pause started while it was on; the reminder opens Device settings.
adb_ shell input keyevent KEYCODE_HOME; sleep 2
tap "App store" 0 && pause_day store && ok "pause for the in_kiosk off case" || bad "pause for the in_kiosk off case"
m=$(merged)
[ "$(publish "[$base,$KIOSK,$(rules)]")" = 201 ] || bad "publish in_kiosk off"
# The reminder's tap target is chosen when it is shown: the device must hold in_kiosk off first.
applied "$m" && ok "in_kiosk off applied" || bad "in_kiosk off not applied"
reminder_in_kiosk "fork, in_kiosk off" StatusActivity
# The basic grid: three crashes of the fork.
[ "$(publish "[$base,$KIOSK,$(rules "{'user_pause':{'in_kiosk':True}}")]")" = 201 ] || bad "publish in_kiosk on"
sync_now; sleep 10
for i in 1 2 3; do  # each crash with the fork in front again (as kiosk-launcher3-emulator-test.sh)
  adb_ shell input keyevent KEYCODE_HOME
  until_ 30 'resumed | grep -q launcher3.Launcher' >/dev/null
  adb_ shell am broadcast -n "$PKG/.lab.KioskCrashReceiver" >/dev/null 2>&1
  sleep 6
done
until_ 60 'resumed | grep -q KioskActivity' && ok "the basic grid took over" || bad "no basic grid: $(resumed)"
tap "App store" 0 && pause_day store && ok "paused from the basic grid's store" || bad "pause from the basic grid's store"
reminder_in_kiosk "basic grid" StoreActivity
# Single app: the reminder only tells.
adb_ shell input keyevent KEYCODE_HOME; sleep 2
tap "App store" 0 && pause_day store || bad "pause before the single-app kiosk"
[ "$(publish "[$base,$SINGLE,$(rules "{'user_pause':{'in_kiosk':True}}")]")" = 201 ] || bad "publish single app"
until_ 120 'resumed | grep -q "$APP"' && ok "single-app kiosk shows the test app" || bad "single app: $(resumed)"
reminder_in_kiosk "single app" none
[ "$(publish "[$base,$(rules)]")" = 201 ] || bad "publish without kiosk"
until_ 120 '! locked' && ok "kiosk ended" || bad "still in lock task"

adb_ emu kill >/dev/null 2>&1 || true
echo "== mdm.download_rules@1 on the emulator: $pass passed, $fail failed"
[ "$fail" = 0 ]
