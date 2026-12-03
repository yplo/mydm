#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Run mdm-api (:8080) and mdm-device (:8081) for the lab, with secrets from $LAB
# (kek.txt, admin.txt; created on first run) and content in $LAB/content.
# Foreground; Ctrl-C stops both. PostgreSQL must be up (deploy/dev-db.sh).
#
#   LAB=.lab sh server/deploy/lab-run.sh
#
# MDM_PUBLIC_URL / MDM_BOOTSTRAP_URL default to the emulator's view of this host (10.0.2.2), so
# QR codes generated here work on the Android emulator.
set -eu
LAB=${LAB:-.lab}
BIN=${BIN:-server/target/debug}
mkdir -p "$LAB/content"
[ -f "$LAB/kek.txt" ] || echo "kek-1:$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=')" > "$LAB/kek.txt"
[ -f "$LAB/admin.txt" ] || head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$LAB/admin.txt"
export MDM_DATABASE_URL=${MDM_DATABASE_URL:-postgres://mdm:mdm@127.0.0.1:5432/mdm}
export MDM_KEK="$(cat "$LAB/kek.txt")"
export MDM_CONTENT_DIR="$LAB/content"
export MDM_CONSOLE_DIR=${MDM_CONSOLE_DIR:-console/dist}
# Security keys need a host name: open the console at http://localhost:8080 for WebAuthn.
export MDM_CONSOLE_URL=${MDM_CONSOLE_URL:-http://localhost:8080}
export MDM_PUBLIC_URL=${MDM_PUBLIC_URL:-http://10.0.2.2:8081}
export MDM_BOOTSTRAP_URL=${MDM_BOOTSTRAP_URL:-http://10.0.2.2:8081}
export RUST_LOG=${RUST_LOG:-info}
# Lab VMs fetch /mdm/install.* and packages over plain HTTP from this PC's VMnet8 address.
export MDM_DEVICE_LISTEN=${MDM_DEVICE_LISTEN:-0.0.0.0:8081}
# Once lab-setup.sh has made the PKI: HTTPS with client certificates on 8443 for the emulator, and
# the root pin for QR codes and one-liners.
if [ -s "$LAB/ca_sha256.txt" ]; then
  export MDM_CA_SHA256="$(cat "$LAB/ca_sha256.txt")"
  export MDM_DEVICE_TLS_LISTEN=${MDM_DEVICE_TLS_LISTEN:-0.0.0.0:8443}
  export MDM_TLS_NAMES=${MDM_TLS_NAMES:-10.0.2.2,localhost,127.0.0.1}
fi
MDM_ADMIN_TOKENS="$(cat "$LAB/admin.txt")" "$BIN/mdm-api" &
api=$!
"$BIN/mdm-device" &
dev=$!
broker=""
if [ -n "${MDM_TLS_NAMES:-}" ]; then
  # MQTT push over TLS on 8883 (needs the server TLS CA from lab-setup.sh).
  MDM_BROKER_LISTEN=${MDM_BROKER_LISTEN:-0.0.0.0:8883} "$BIN/mdm-broker" &
  broker=$!
fi
trap 'kill $api $dev $broker 2>/dev/null' INT TERM EXIT
wait
