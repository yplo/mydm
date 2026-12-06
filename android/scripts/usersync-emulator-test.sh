#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: the Android My settings screen (android.user_sync@1; docs/design/user-settings-sync.md,
# "Android") on a wiped emulator against the branch test server of server/deploy/lab-usersync-run.sh.
#
#   sh server/deploy/lab-usersync-run.sh up
#   SEED=<target>/debug/examples/lab_seed.exe sh android/scripts/usersync-emulator-test.sh
#
# A second "computer" (the lab_seed example: a Linux device enrolled over the device API) links the
# person's account, creates the vault and uploads a git login and an environment variable. Then the
# phone: My settings on the status screen, link with the MyDM account, a wrong sync password
# refused, the right one opens the list, Copy. Finally the server's whole database is searched for
# the secrets. The screen is FLAG_SECURE, so it is checked through the accessibility tree, not
# screenshots. Wipes the emulator first (-wipe-data) and kills it at the end. SHOTS=docs/images
# saves the status screen with its My settings entry (the only part that can be captured).
set -eu
AVD=${AVD:-mdm35}
LAB=${LAB:-.lab-usersync}
API=${API:-http://127.0.0.1:19080}
DEV_HTTP=${DEV_HTTP:-http://127.0.0.1:19081}
DEVICE_URL=${DEVICE_URL:-https://10.0.2.2:19043}
SEED=${SEED:?path of the lab_seed example}
SDK=${ANDROID_SDK:-$HOME/AppData/Local/Android/Sdk}
ADB=${ADB:-$SDK/platform-tools/adb.exe}
EMU=${EMU:-$SDK/emulator/emulator.exe}
SERIAL=${SERIAL:-emulator-5554}
APK=${APK:-android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk}
PKG=net.yplo.mydm.agent
DB=mdm_usersync_lab
ADMIN=$(cat "$LAB/admin.txt")
CA=$(cat "$LAB/ca_sha256.txt")
H="Authorization: Bearer $ADMIN"
J="Content-Type: application/json"
adb_() { "$ADB" -s "$SERIAL" "$@"; }
api() { curl -fsS -H "$H" -H "$J" "$@"; }
jget() { printf '%s' "$1" | tr -d '\n' | sed -n "s/.*\"$2\": *\"\([^\"]*\)\".*/\1/p" | head -n1; }
pass=0; fail=0
ok() { if eval "$1"; then pass=$((pass+1)); echo "PASS: $2"; else fail=$((fail+1)); echo "FAIL: $2"; fi; }
ui() { MSYS_NO_PATHCONV=1 adb_ shell uiautomator dump /sdcard/u.xml >/dev/null 2>&1; MSYS_NO_PATHCONV=1 adb_ shell cat /sdcard/u.xml | tr -d '\r'; }
# Centre of the first node whose text (or the n-th EditText) matches.
centre() { sed -n 's/.*\[\([0-9]*\),\([0-9]*\)\]\[\([0-9]*\),\([0-9]*\)\].*/\1 \2 \3 \4/p' | head -n1 | { read -r a b c d; echo $(((a+c)/2)) $(((b+d)/2)); }; }
tap_text() { xy=$(ui | tr '>' '\n' | grep "text=\"$1\"" | sed 's/.*bounds="//' | centre); [ -n "$xy" ] && adb_ shell input tap $xy; }
tap_edit() { xy=$(ui | tr '>' '\n' | grep 'class="android.widget.EditText"' | sed -n "${1}p" | sed 's/.*bounds="//' | centre); adb_ shell input tap $xy; }
has() { ui | grep -q "$1"; }
wait_for() { for _ in $(seq 1 "${2:-40}"); do has "$1" && return 0; sleep 3; done; return 1; }

run=$(date +%s)
user="ana.sync$run"
pw="Lab-$(head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n')"
syncpw="Sync-$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')"
gitpw="glpat-LAB$(head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n')"
envv="envLAB$(head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n')"
mkdir -p "$LAB/run"
printf '%s' "$pw" > "$LAB/run/pw"; printf '%s' "$syncpw" > "$LAB/run/syncpw"

# Server side: group, policy with both sync settings, a device user with a password.
gid=$(jget "$(api -d "{\"name\":\"Sync $run\"}" "$API/api/v1/device-groups")" id)
pid=$(jget "$(api -d "{\"name\":\"Settings sync $run\"}" "$API/api/v1/policies")" id)
api -d '{"settings":[{"type":"android.user_sync@1","value":{}},{"type":"desktop.user_sync@1","value":{}}]}' "$API/api/v1/policies/$pid/versions" >/dev/null
api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":1}]}" "$API/api/v1/device-groups/$gid/policies" >/dev/null
uid=$(jget "$(api -d "{\"username\":\"$user\",\"display_name\":\"Ana Sync\"}" "$API/api/v1/end-users")" id)
api -d "{\"password\":\"$pw\",\"must_change\":false}" "$API/api/v1/end-users/$uid/password" >/dev/null

# The "computer": enrolled over the device API, then the real sync engine seals and uploads.
ltok=$(jget "$(api -d "{\"platform\":\"linux\",\"device_group_id\":\"$gid\"}" "$API/api/v1/enrollment-tokens")" token)
cred=$(jget "$(curl -fsS -H "$J" -d "{\"token\":\"$ltok\",\"platform\":\"linux\",\"hostname\":\"lab-pc-$run\"}" "$DEV_HTTP/device/v1/enroll")" device_credential)
printf '%s' "$cred" > "$LAB/run/cred"
ok '"$SEED" "$DEV_HTTP" "$LAB/run/cred" lab-ana "$user" "$LAB/run/pw" "$LAB/run/syncpw" "$gitpw" "$envv" | grep -q "uploaded 2"' "the computer uploaded a git login and a variable"

# The phone.
adb_ emu kill >/dev/null 2>&1 || true
sleep 3
"$EMU" -avd "$AVD" -no-window -no-audio -no-snapshot -no-boot-anim -gpu swiftshader_indirect -wipe-data >"$LAB/emulator.log" 2>&1 &
sleep 10
adb_ wait-for-device
for _ in $(seq 1 150); do
  [ "$(adb_ shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ] && break
  sleep 3
done
adb_ install -r "$APK" >/dev/null
# Right after boot Android sometimes still counts a setup account; try again for a minute.
for _ in $(seq 1 12); do adb_ shell dpm set-device-owner "$PKG/.AdminReceiver" >/dev/null 2>&1 && break; sleep 5; done
atok=$(jget "$(api -d "{\"platform\":\"android\",\"device_group_id\":\"$gid\"}" "$API/api/v1/enrollment-tokens")" token)
adb_ shell am start -n "$PKG/.provisioning.AdbEnrollActivity" --es server_url "$DEVICE_URL" --es enroll_token "$atok" --es ca_sha256 "$CA" >/dev/null
sleep 40
adb_ shell am start -n "$PKG/.ui.StatusActivity" >/dev/null
ok 'wait_for "text=\"My settings\"" 40' "My settings is offered on the status screen"
if [ -n "${SHOTS:-}" ]; then
  xy=$(ui | tr '>' '
' | grep 'text="My settings"' | sed 's/.*bounds="//' | centre)
  # Bring the entry to the middle of the screen, then capture it.
  y=${xy#* }; [ "$y" -gt 1500 ] && adb_ shell input swipe 540 1800 540 $((1800 - y + 1100)) 600 && sleep 2
  adb_ exec-out screencap -p > "$SHOTS/android-status-my-settings.png"
fi
tap_text "My settings"
ok 'wait_for "Link this phone" 20' "asks to link the phone"
tap_edit 1; adb_ shell input text "$user"
tap_edit 2; adb_ shell input text "$pw"
tap_text "Link this phone"
ok 'wait_for "Sync password" 30' "linked: asks for the sync password"
tap_edit 1; adb_ shell input text "Wrong-$syncpw"
tap_text "Open"
ok 'wait_for "doesn.t open your settings" 60' "a wrong sync password is refused"
tap_edit 1; adb_ shell input keyevent KEYCODE_MOVE_END
for _ in $(seq 1 40); do adb_ shell input keyevent KEYCODE_DEL; done
adb_ shell input text "$syncpw"
tap_text "Open"
ok 'wait_for "https://gitlab.example" 60' "the git login is listed"
ok 'has "GITLAB_TOKEN"' "the variable is listed"
ok '! has "$gitpw" && ! has "$envv"' "no secret is shown on screen"
tap_text "Copy"
ok 'wait_for "Copied" 10' "Copy puts the secret on the clipboard"
ok 'adb_ shell dumpsys window windows | tr -d "\r" | grep -A30 "SyncActivity" | grep -q "FLAG_SECURE\|SECURE"' "the screen is kept out of screenshots"

# The server holds only ciphertext.
dump() { podman exec mdm-db pg_dump -U mdm "$DB" 2>/dev/null || wsl -d podman-machine-default -u root -- podman exec mdm-db pg_dump -U mdm "$DB"; }
d=$(dump)
ok '[ -n "$d" ] && ! printf %s "$d" | grep -q -e "$gitpw" -e "$envv" -e "$syncpw"' "the database holds none of the secrets or the sync password"

adb_ emu kill >/dev/null 2>&1 || true
rm -rf "$LAB/run"
echo "== Android My settings: $pass passed, $fail failed"
[ "$fail" = 0 ]
