#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab check on an enrolled emulator: an app installed or removed shows in the device's inventory on the
# server within about two minutes, long before the next 15-minute sync.
#   SERIAL=emulator-5554 API=http://127.0.0.1:8080 DEV=<device id> TOKEN_FILE=<file> \
#     sh android/scripts/app-changes-emulator-test.sh
# Never point it at a real phone.
set -eu
SERIAL=${SERIAL:?set SERIAL to the emulator serial, e.g. emulator-5554}
case "$SERIAL" in emulator-*) ;; *) echo "SERIAL must be an emulator" >&2; exit 2 ;; esac
API=${API:-http://127.0.0.1:8080}
ADB=${ADB:-"$LOCALAPPDATA/Android/Sdk/platform-tools/adb.exe"}
TESTAPP=${TESTAPP:-android/testapp/build/outputs/apk/debug/testapp-debug.apk}
NAME=net.yplo.mydm.testapp
# The token goes to curl through its configuration, never on a command line.
listed() {
  printf 'header = "Authorization: Bearer %s"\n' "$(tr -d '\r\n' < "${TOKEN_FILE:?}")" |
    curl -fsS -K - "$API/api/v1/devices/${DEV:?}/inventory" | grep -q "$NAME"
}
# Wait until the server lists the app ($1 = yes) or no longer does (no).
expect() {
  start=$(date +%s)
  while now=no; listed && now=yes; [ "$now" != "$1" ]; do
    [ $(($(date +%s) - start)) -lt 150 ] || { echo "FAIL: listed $now after 150 s, expected $1" >&2; exit 1; }
    sleep 3
  done
  echo "PASS: listed $1 after $(($(date +%s) - start)) s"
}
expect no
MSYS_NO_PATHCONV=1 "$ADB" -s "$SERIAL" install -r "$TESTAPP" >/dev/null
expect yes
MSYS_NO_PATHCONV=1 "$ADB" -s "$SERIAL" uninstall "$NAME" >/dev/null
expect no
