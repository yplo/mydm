#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Wipe and boot the lab AVD headless, then run emulator-e2e.sh against it.
# Needs the lab server running (server/deploy/lab-container.sh) with signing set up (lab-setup.sh).
#
#   AVD=mdm35 LAB=.lab sh android/scripts/fresh-emulator-e2e.sh
set -eu
AVD=${AVD:-mdm35}
LAB=${LAB:-.lab}
SDK=${ANDROID_SDK:-$HOME/AppData/Local/Android/Sdk}
ADB=${ADB:-$SDK/platform-tools/adb.exe}
EMU=${EMU:-$SDK/emulator/emulator.exe}
SERIAL=${SERIAL:-emulator-5554}
"$ADB" -s "$SERIAL" emu kill >/dev/null 2>&1 || true
sleep 3
"$EMU" -avd "$AVD" -no-window -no-audio -no-snapshot -no-boot-anim -gpu swiftshader_indirect -wipe-data >"$LAB/emulator.log" 2>&1 &
sleep 10
"$ADB" -s "$SERIAL" wait-for-device
for i in $(seq 1 150); do
  [ "$("$ADB" -s "$SERIAL" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ] && break
  sleep 3
done
# With the lab PKI (lab-setup.sh), enroll over HTTPS with the pinned root and a device certificate.
if [ -s "$LAB/ca_sha256.txt" ] && [ -z "${PLAIN_HTTP:-}" ]; then
  export CA_SHA256="$(cat "$LAB/ca_sha256.txt")"
  export DEVICE_URL_FROM_EMULATOR=${DEVICE_URL_FROM_EMULATOR:-https://10.0.2.2:8443}
fi
SERIAL=$SERIAL ADB="$ADB" ADMIN="$(cat "$LAB/admin.txt")" CA_DER="${CA_DER:-$LAB/labca.der}" sh android/scripts/emulator-e2e.sh
