#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: a branch test server for the Windows 7 lab VM (PLAN.md "Windows 7, 8 and 8.1 agent"),
# with its own database and ports, for server/deploy/lab-win7-test.py.
#
#   sh server/deploy/lab-win7-run.sh up     # start (background), sign keys, PKI, print the token
#   sh server/deploy/lab-win7-run.sh down   # stop and drop the database
#
# The Windows 7 VM has no SSH (no reverse tunnel), so the device API listens on the VMware NAT host
# address (HOST_IP, default 192.168.243.1): HTTP 18981 (bootstrap scripts and packages) and HTTPS
# 18943 (enrollment and sync, certificate for HOST_IP). API on 127.0.0.1:18980. Windows Firewall
# keys its rules on the exe's path: BIN must be a folder whose mdm-device.exe is allowed inbound
# (FW_DIR: the binaries are copied there). Database mdm_win7_lab in mdm-db; secrets in .lab-win7/.
set -eu
cd "$(dirname "$0")/../.."
LAB=${LAB:-.lab-win7}
SRC=${SRC:-${CARGO_TARGET_DIR:-server/target}/debug}
BIN=${FW_DIR:-/c/Users/yplo/.cache/mydm-bitlocker-target/debug}
HOST_IP=${HOST_IP:-192.168.243.1}
DB=mdm_win7_lab
URL=postgres://mdm:mdm@127.0.0.1:5432/$DB
# Native exes don't stop on the shell's kill: stop only those started from BIN.
stop_ours() {
  powershell.exe -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { \$_.ExecutablePath -like '$(cygpath -w "$BIN")*' -and \$_.Name -match '^mdm-(api|device)\.exe\$' } | ForEach-Object { Stop-Process -Id \$_.ProcessId -Force }" 2>/dev/null || true
}
psql_c() { podman exec mdm-db psql -U mdm -d mdm -tAc "$1" 2>/dev/null || wsl -d podman-machine-default -u root -- podman exec mdm-db psql -U mdm -d mdm -tAc "$1"; }

case "${1:-}" in
up)
  mkdir -p "$LAB/content" "$BIN"
  for e in mdm-api mdm-device mdm-keytool mdmctl; do cp "$SRC/$e.exe" "$BIN/"; done
  [ "$(psql_c "SELECT 1 FROM pg_database WHERE datname = '$DB'")" = 1 ] || psql_c "CREATE DATABASE $DB OWNER mdm"
  [ -f "$LAB/kek.txt" ] || echo "kek-1:$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=')" > "$LAB/kek.txt"
  [ -f "$LAB/admin.txt" ] || head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$LAB/admin.txt"
  export MDM_DATABASE_URL=$URL MDM_KEK="$(cat "$LAB/kek.txt")" MDM_CONTENT_DIR="$LAB/content" RUST_LOG=${RUST_LOG:-info}
  start_api() {
    MDM_API_LISTEN=127.0.0.1:18980 MDM_ADMIN_TOKENS="$(cat "$LAB/admin.txt")" MDM_APP_UPDATES_TICK_SECS=0 \
      MDM_PUBLIC_URL=https://$HOST_IP:18943 MDM_BOOTSTRAP_URL=http://$HOST_IP:18981 "$@" "$BIN/mdm-api" > "$LAB/api.log" 2>&1 &
    echo $! > "$LAB/api.pid"
  }
  start_api env
  MDM_DEVICE_LISTEN=$HOST_IP:18981 "$BIN/mdm-device" > "$LAB/device.log" 2>&1 &
  echo $! > "$LAB/device.pid"
  for _ in $(seq 60); do curl -fsS -o /dev/null http://127.0.0.1:18980/api/versions && break; sleep 1; done
  API=http://127.0.0.1:18980 ADMIN="$(cat "$LAB/admin.txt")" LAB=$LAB KEYTOOL="$BIN/mdm-keytool" sh server/deploy/lab-setup.sh >/dev/null 2>&1 || true
  if [ -s "$LAB/ca_sha256.txt" ]; then
    ca=$(cat "$LAB/ca_sha256.txt")
    stop_ours
    sleep 1
    start_api env MDM_CA_SHA256="$ca"
    MDM_DEVICE_LISTEN=$HOST_IP:18981 MDM_DEVICE_TLS_LISTEN=$HOST_IP:18943 MDM_TLS_NAMES=$HOST_IP \
      MDM_CA_SHA256="$ca" MDM_PUBLIC_URL=https://$HOST_IP:18943 MDM_BOOTSTRAP_URL=http://$HOST_IP:18981 \
      "$BIN/mdm-device" > "$LAB/device.log" 2>&1 &
    echo $! > "$LAB/device.pid"
    sleep 3
  fi
  echo "up: API http://127.0.0.1:18980, device http://$HOST_IP:18981 and https://$HOST_IP:18943, token in $LAB/admin.txt"
  ;;
down)
  stop_ours
  rm -f "$LAB/api.pid" "$LAB/device.pid"
  sleep 2
  psql_c "DROP DATABASE IF EXISTS $DB WITH (FORCE)" >/dev/null || true
  echo "down"
  ;;
*) echo "usage: $0 up|down" >&2; exit 2 ;;
esac
