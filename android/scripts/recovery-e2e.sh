#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab check of the recovery path on an enrolled emulator (PLAN.md, Expired certificates and
# reconnecting): mark the device's certificate expired in the database, trigger a sync, and expect a
# new certificate issued through /device/v1/recover/renew.
#   SERIAL=emulator-5554 sh android/scripts/recovery-e2e.sh
# BEYOND=1 marks it expired longer ago than the grace window instead, expects the status screen to say
# "Re-enrollment needed" and the notification, then puts the date back and expects both gone.
# DEV= names the device (default: the newest Android one with a certificate).
# DB= names the server's database (default mdm; the demo server on 8080 has mdm_demo).
# Needs the lab server (server/deploy/lab-container.sh, HTTPS with client certificates) and the mdm-db
# container. Never point it at a real phone.
set -eu
SERIAL=${SERIAL:?set SERIAL to the emulator serial, e.g. emulator-5554}
case "$SERIAL" in emulator-*) ;; *) echo "SERIAL must be an emulator" >&2; exit 2 ;; esac
ADB=${ADB:-"$LOCALAPPDATA/Android/Sdk/platform-tools/adb.exe"}
PKG=net.yplo.mydm.agent
psql() { MSYS_NO_PATHCONV=1 wsl.exe -d podman-machine-default -u root -- podman exec mdm-db psql -U mdm -d "${DB:-mdm}" -tAc "$1"; }

dev=${DEV:-$(psql "SELECT device_id FROM issued_certs ic JOIN devices d ON d.id = ic.device_id
             WHERE ic.revoked_at IS NULL AND d.platform = 'android' ORDER BY ic.created_at DESC LIMIT 1" | tr -d '\r')}
[ -n "$dev" ] || { echo "no Android device with a certificate" >&2; exit 1; }
before=$(psql "SELECT count(*) FROM issued_certs WHERE device_id = '$dev'" | tr -d '\r')

sync_now() { MSYS_NO_PATHCONV=1 "$ADB" -s "$SERIAL" shell am broadcast -n "$PKG/.sync.SyncNowReceiver" >/dev/null; }
# Wait until the status screen shows ($1 = yes) or no longer shows (no) the notice, and the notification alike.
notice() {
  for i in $(seq 1 30); do
    [ $((i % 5)) -eq 1 ] && sync_now
    MSYS_NO_PATHCONV=1 "$ADB" -s "$SERIAL" shell am start -n "$PKG/.ui.StatusActivity" >/dev/null
    MSYS_NO_PATHCONV=1 "$ADB" -s "$SERIAL" shell uiautomator dump /sdcard/ui.xml >/dev/null 2>&1 || true
    screen=no; MSYS_NO_PATHCONV=1 "$ADB" -s "$SERIAL" shell cat /sdcard/ui.xml | grep -q "Re-enrollment needed" && screen=yes
    tray=no; MSYS_NO_PATHCONV=1 "$ADB" -s "$SERIAL" shell dumpsys notification --noredact | grep -q "Re-enrollment needed" && tray=yes
    if [ "$screen$tray" = "$1$1" ]; then echo "PASS: notice shown: $1"; return 0; fi
    sleep 2
  done
  echo "FAIL: screen $screen, notification $tray, expected $1" >&2
  exit 1
}
if [ "${BEYOND:-}" = 1 ]; then
  psql "UPDATE issued_certs SET not_after = not_after - interval '3 years' WHERE device_id = '$dev' AND revoked_at IS NULL" >/dev/null
  trap 'psql "UPDATE issued_certs SET not_after = not_after + interval '"'3 years'"' WHERE device_id = '"'$dev'"' AND revoked_at IS NULL AND not_after < now()" >/dev/null' EXIT
  notice yes
  [ -z "${SHOT:-}" ] || MSYS_NO_PATHCONV=1 "$ADB" -s "$SERIAL" exec-out screencap -p > "$SHOT"
  psql "UPDATE issued_certs SET not_after = not_after + interval '3 years' WHERE device_id = '$dev' AND revoked_at IS NULL" >/dev/null
  trap - EXIT
  notice no
  exit 0
fi
psql "UPDATE issued_certs SET not_after = now() - interval '1 day' WHERE device_id = '$dev' AND not_after > now()" >/dev/null
echo "device $dev: certificate marked expired ($before issued so far)"
for i in $(seq 1 30); do
  [ $((i % 5)) -eq 1 ] && MSYS_NO_PATHCONV=1 "$ADB" -s "$SERIAL" shell am broadcast -n "$PKG/.sync.SyncNowReceiver" >/dev/null
  after=$(psql "SELECT count(*) FROM issued_certs WHERE device_id = '$dev' AND not_after > now()" | tr -d '\r')
  if [ "$after" -ge 1 ]; then
    audit=$(psql "SELECT count(*) FROM audit_log WHERE action = 'device.certificate.recover' AND target = 'device:$dev'" | tr -d '\r')
    echo "PASS: new certificate through the recovery path (audit entries: $audit)"
    exit 0
  fi
  sleep 2
done
echo "FAIL: no new certificate after 60 s" >&2
exit 1
