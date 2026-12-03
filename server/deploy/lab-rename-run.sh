#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: a branch test server for the mdm -> mydm agent rename (AGENTS.md "Names on devices"):
# mdm-api and mdm-device with their own database and ports, an offline release key, for
# server/deploy/lab-rename-upgrade-test.sh.
#
#   sh server/deploy/lab-rename-run.sh up     # start (background), keys, print the token
#   sh server/deploy/lab-rename-run.sh down   # stop and drop the database
#
# Ports: API 127.0.0.1:19180, device API 127.0.0.1:19181 (VMs reach it through an SSH reverse
# tunnel the test opens). Database mdm_rename_lab in the mdm-db container. Secrets and content in
# .lab-rename/ of this folder; the branch build of mdm-api, mdm-device and mdm-keytool goes in
# .lab-rename/bin (copied, so another build of a shared target dir cannot swap them).
set -eu
cd "$(dirname "$0")/../.."
LAB=${LAB:-.lab-rename}
BIN=${BIN:-$LAB/bin}
DB=mdm_rename_lab
URL=postgres://mdm:mdm@127.0.0.1:5432/$DB
API=http://127.0.0.1:19180
psql_c() { podman exec mdm-db psql -U mdm -d mdm -tAc "$1" 2>/dev/null || wsl -d podman-machine-default -u root -- podman exec mdm-db psql -U mdm -d mdm -tAc "$1"; }

case "${1:-}" in
up)
  mkdir -p "$LAB/content"
  [ "$(psql_c "SELECT 1 FROM pg_database WHERE datname = '$DB'")" = 1 ] || psql_c "CREATE DATABASE $DB OWNER mdm"
  [ -f "$LAB/kek.txt" ] || echo "kek-1:$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=')" > "$LAB/kek.txt"
  [ -f "$LAB/admin.txt" ] || head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$LAB/admin.txt"
  export MDM_DATABASE_URL=$URL MDM_KEK="$(cat "$LAB/kek.txt")" MDM_CONTENT_DIR="$LAB/content" RUST_LOG=${RUST_LOG:-info}
  MDM_API_LISTEN=127.0.0.1:19180 MDM_ADMIN_TOKENS="$(cat "$LAB/admin.txt")" MDM_APP_UPDATES_TICK_SECS=0 \
    MDM_PUBLIC_URL=http://127.0.0.1:19181 "$BIN/mdm-api" > "$LAB/api.log" 2>&1 &
  echo $! > "$LAB/api.pid"
  MDM_DEVICE_LISTEN=127.0.0.1:19181 "$BIN/mdm-device" > "$LAB/device.log" 2>&1 &
  echo $! > "$LAB/device.pid"
  for _ in $(seq 60); do curl -fsS -o /dev/null $API/api/versions && break; sleep 1; done
  ADMIN="$(cat "$LAB/admin.txt")"
  API=$API ADMIN="$ADMIN" LAB=$LAB KEYTOOL="$BIN/mdm-keytool" sh server/deploy/lab-setup.sh >/dev/null 2>&1 || true
  # The offline release key (agent self-update), listed in a new manifest and activated.
  H="Authorization: Bearer $ADMIN"
  if [ ! -f "$LAB/release-1.json" ]; then
    "$BIN/mdm-keytool" release-key-new --version 1 --out "$LAB/release-1.json" >/dev/null
    kid=$(tr -d '\n' < "$LAB/release-1.json" | sed -n 's/.*"kid": *"\([^"]*\)".*/\1/p')
    pk=$(tr -d '\n' < "$LAB/release-1.json" | sed -n 's/.*"public_key": *"\([^"]*\)".*/\1/p')
    curl -fsS -H "$H" -H 'Content-Type: application/json' -d "{\"role\":\"release\",\"public_key\":\"$pk\",\"kid\":\"$kid\"}" \
      "$API/api/v1/key-manifests/offline-keys" >/dev/null
    curl -fsS -H "$H" "$API/api/v1/key-manifests/draft" > "$LAB/draft.json"
    "$BIN/mdm-keytool" manifest-sign --key "$LAB/root-1.json" --in "$LAB/draft.json" --out "$LAB/signed.json" 2>/dev/null
    printf '{"envelope":%s}' "$(cat "$LAB/signed.json")" | curl -fsS -H "$H" -H 'Content-Type: application/json' -d @- "$API/api/v1/key-manifests" >/dev/null
    curl -fsS -X POST -H "$H" "$API/api/v1/keys/$kid/activate" >/dev/null && echo "release key $kid active"
  fi
  echo "up: API $API, device http://127.0.0.1:19181, token in $LAB/admin.txt"
  ;;
down)
  for p in api device; do [ -f "$LAB/$p.pid" ] && kill "$(cat "$LAB/$p.pid")" 2>/dev/null || true; rm -f "$LAB/$p.pid"; done
  powershell.exe -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { \$_.ExecutablePath -like '$(cygpath -w "$BIN" 2>/dev/null || echo "$BIN")*' -and \$_.Name -match '^mdm-(api|device)\.exe\$' } | ForEach-Object { Stop-Process -Id \$_.ProcessId -Force }" 2>/dev/null || true
  sleep 2
  psql_c "DROP DATABASE IF EXISTS $DB WITH (FORCE)" >/dev/null || true
  echo "down"
  ;;
*) echo "usage: $0 up|down" >&2; exit 2 ;;
esac
