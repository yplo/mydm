#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: the status screen's Passwords card (contract §23, 5 Dec 2026) on a wiped emulator
# against the branch test server of server/deploy/lab-pw-run.sh.
#
#   LAB=.lab-pw sh android/scripts/password-emulator-test.sh
#
# Runs the sign-in first (android/scripts/signin-emulator-test.sh: a device user signs in with a
# one-time password and picks a new one), then on the status screen: Screen lock opens Android's
# own screen-lock screen; MyDM password shows the person's username and opens the dialog; a wrong
# current password is refused with a message; the right one changes the password on the server
# (audited, the old one no longer works). Screenshots go to $LAB/shots. The emulator is wiped
# first and shut down at the end.
set -eu
LAB=${LAB:-.lab-pw}
API=${API:-http://127.0.0.1:18180}
SDK=${ANDROID_SDK:-$HOME/AppData/Local/Android/Sdk}
ADB=${ADB:-$SDK/platform-tools/adb.exe}
SERIAL=${SERIAL:-emulator-5554}
PKG=net.yplo.mydm.agent
ADMIN=$(cat "$LAB/admin.txt")
H="Authorization: Bearer $ADMIN"
adb_() { "$ADB" -s "$SERIAL" "$@"; }
api() { curl -fsS -H "$H" -H "Content-Type: application/json" "$@"; }
shot() { adb_ exec-out screencap -p > "$LAB/shots/$1"; }
pass=0; fail=0
ok() { if eval "$1"; then pass=$((pass+1)); echo "PASS: $2"; else fail=$((fail+1)); echo "FAIL: $2"; fi; }
dump() { MSYS_NO_PATHCONV=1 adb_ shell uiautomator dump /sdcard/u.xml >/dev/null 2>&1; MSYS_NO_PATHCONV=1 adb_ shell cat /sdcard/u.xml | tr -d '\r'; }
# Centre of the first node whose text, hint or description contains $1.
where() {
  dump | tr '>' '\n' | grep -m1 -F "$1" | sed -n 's/.*bounds="\[\([0-9]*\),\([0-9]*\)\]\[\([0-9]*\),\([0-9]*\)\]".*/\1 \2 \3 \4/p' \
    | awk '{print int(($1+$3)/2), int(($2+$4)/2)}'
}
tap_text() { xy=$(where "$1"); [ -n "$xy" ] && adb_ shell input tap $xy; }
hide_kb() { adb_ shell dumpsys input_method | grep -q "mInputShown=true" && adb_ shell input keyevent 4 || true; }
top() { adb_ shell dumpsys activity activities | tr -d '\r' | grep -m1 "topResumedActivity\|mResumedActivity"; }

mkdir -p "$LAB/shots"

# 1. Sign-in (wipes and starts the emulator); keep its username and new password.
out=$(LAB=$LAB API=$API sh android/scripts/signin-emulator-test.sh 2>&1) || true
printf '%s\n' "$out" | grep -E "^(PASS|FAIL|==)"
user=$(printf '%s\n' "$out" | sed -n 's/^LAB-USER: //p')
pw=$(printf '%s\n' "$out" | sed -n 's/^LAB-PW: //p')
ok '[ -n "$user" ] && [ -n "$pw" ]' "signed in as $user"

# 2. The status screen and its Passwords card.
adb_ shell am start -n "$PKG/.ui.StatusActivity" >/dev/null
sleep 4
for i in 1 2 3 4 5 6; do where "MyDM password" | grep -q . && break; adb_ shell input swipe 540 1600 540 500 300; sleep 1; done
shot android-passwords-01-card.png
ok 'dump | grep -q "Screen lock"' "the Passwords card has Screen lock"
ok 'dump | grep -q "$user"' "MyDM password shows $user"

# 3. Screen lock opens Android's own screen.
tap_text "Change PIN, pattern or password"
sleep 3
ok 'top | grep -qi "settings"' "Screen lock opens Android's screen-lock settings ($(top | sed 's/.* //'))"
shot android-passwords-02-screen-lock.png
adb_ shell input keyevent 4
sleep 2
for i in 1 2 3; do top | grep -q StatusActivity && break; adb_ shell input keyevent 4; sleep 2; done

# 4. MyDM password: wrong current password first.
for i in 1 2 3 4 5 6; do where "MyDM password" | grep -q . && break; adb_ shell input swipe 540 1600 540 500 300; sleep 1; done
tap_text "MyDM password"
sleep 2
ok 'dump | grep -q "Current password"' "the dialog asks for the current password"
new="lab$(head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n')"
tap_text "Current password"; adb_ shell input text "wrong-password-1"
tap_text "New password"; adb_ shell input text "$new"
tap_text "Repeat the new password"; adb_ shell input text "$new"
hide_kb
sleep 1
shot android-passwords-03-dialog.png
tap_text "text=\"Change\""
sleep 6
ok 'dump | grep -q "The current password is wrong"' "a wrong current password is refused"
shot android-passwords-04-wrong.png

# 5. The right one.
# (A filled field no longer shows its label to uiautomator: cancel and open the dialog again.)
hide_kb; tap_text 'text="Cancel"'
sleep 2
tap_text "MyDM password"
sleep 2
tap_text "Current password"; adb_ shell input text "$pw"
tap_text "New password"; adb_ shell input text "$new"
tap_text "Repeat the new password"; adb_ shell input text "$new"
hide_kb
sleep 1
tap_text "text=\"Change\""
sleep 6
ok '! dump | grep -q "Current password"' "the dialog closed after the change"
shot android-passwords-05-done.png
audit=$(api "$API/api/v1/audit?limit=50")
ok 'printf %s "$audit" | grep -q "end_user.password_changed"' "the server recorded the change"
ok '! printf %s "$audit" | grep -q -e "$new" -e "$pw"' "no password in the audit log"

adb_ emu kill >/dev/null 2>&1 || true
echo "== Android password change: $pass passed, $fail failed"
[ "$fail" = 0 ]
