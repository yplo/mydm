#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: a branch test server for the full-screen settings sync (docs/design/user-settings-sync.md):
# mdm-api and mdm-device with their own database and ports, for
# the settings sync lab runs (android/scripts/usersync-emulator-test.sh).
#
#   sh server/deploy/lab-usersync-run.sh up     # start (background), sign keys, print the token
#   sh server/deploy/lab-usersync-run.sh down   # stop and drop the database
#
# Ports: API 127.0.0.1:19080, device API 127.0.0.1:19081 (the VM reaches it through an SSH
# reverse tunnel the test opens). Database mdm_usersync_lab in the mdm-db container. Secrets and
# content in .lab-usersync/ of this folder. CONSOLE=console/dist serves the built web console on
# the API port (for screenshots).
set -eu
cd "$(dirname "$0")/../.."
LAB=${LAB:-.lab-usersync}
BIN=${BIN:-${CARGO_TARGET_DIR:-server/target}/debug}
DB=mdm_usersync_lab
URL=postgres://mdm:mdm@127.0.0.1:5432/$DB
psql_c() { podman exec mdm-db psql -U mdm -d mdm -tAc "$1" 2>/dev/null || wsl -d podman-machine-default -u root -- podman exec mdm-db psql -U mdm -d mdm -tAc "$1"; }

case "${1:-}" in
up)
  mkdir -p "$LAB/content"
  [ "$(psql_c "SELECT 1 FROM pg_database WHERE datname = '$DB'")" = 1 ] || psql_c "CREATE DATABASE $DB OWNER mdm"
  [ -f "$LAB/kek.txt" ] || echo "kek-1:$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=')" > "$LAB/kek.txt"
  [ -f "$LAB/admin.txt" ] || head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$LAB/admin.txt"
  [ -z "${CONSOLE:-}" ] || export MDM_CONSOLE_DIR="$CONSOLE"
  export MDM_DATABASE_URL=$URL MDM_KEK="$(cat "$LAB/kek.txt")" MDM_CONTENT_DIR="$LAB/content" RUST_LOG=${RUST_LOG:-info}
  MDM_API_LISTEN=127.0.0.1:19080 MDM_ADMIN_TOKENS="$(cat "$LAB/admin.txt")" MDM_APP_UPDATES_TICK_SECS=0 \
    MDM_PUBLIC_URL=http://127.0.0.1:19081 "$BIN/mdm-api" > "$LAB/api.log" 2>&1 &
  echo $! > "$LAB/api.pid"
  MDM_DEVICE_LISTEN=127.0.0.1:19081 "$BIN/mdm-device" > "$LAB/device.log" 2>&1 &
  echo $! > "$LAB/device.pid"
  for _ in $(seq 240); do curl -fsS -o /dev/null http://127.0.0.1:19080/api/versions && break; sleep 1; done
  API=http://127.0.0.1:19080 ADMIN="$(cat "$LAB/admin.txt")" LAB=$LAB KEYTOOL="$BIN/mdm-keytool" sh server/deploy/lab-setup.sh >/dev/null 2>&1 || true
  # With the PKI lab-setup.sh made: the device API also over HTTPS on 19043 for the Android
  # emulator (it reaches this host as 10.0.2.2).
  if [ -s "$LAB/ca_sha256.txt" ]; then
    kill "$(cat "$LAB/device.pid")" 2>/dev/null || true
    sleep 1
    MDM_DEVICE_LISTEN=127.0.0.1:19081 MDM_DEVICE_TLS_LISTEN=127.0.0.1:19043 MDM_TLS_NAMES=10.0.2.2,localhost,127.0.0.1       MDM_CA_SHA256="$(cat "$LAB/ca_sha256.txt")" "$BIN/mdm-device" > "$LAB/device.log" 2>&1 &
    echo $! > "$LAB/device.pid"
    sleep 3
  fi
  echo "up: API http://127.0.0.1:19080, device http://127.0.0.1:19081 and https://127.0.0.1:19043, token in $LAB/admin.txt"
  ;;
down)
  for p in api device; do [ -f "$LAB/$p.pid" ] && kill "$(cat "$LAB/$p.pid")" 2>/dev/null || true; rm -f "$LAB/$p.pid"; done
  # Native exes may outlive the shell's kill: stop only those started from this build's folder.
  powershell.exe -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { \$_.ExecutablePath -like '$(cygpath -w "$BIN" 2>/dev/null || echo "$BIN")*' -and \$_.Name -match '^mdm-(api|device)\.exe\$' } | ForEach-Object { Stop-Process -Id \$_.ProcessId -Force }" 2>/dev/null || true
  sleep 2
  psql_c "DROP DATABASE IF EXISTS $DB WITH (FORCE)" >/dev/null || true
  echo "down"
  ;;
*) echo "usage: $0 up|down" >&2; exit 2 ;;
esac
