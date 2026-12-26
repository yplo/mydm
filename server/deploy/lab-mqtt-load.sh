#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: the phase 0 MQTT broker load spike (docs/design/messaging-and-push-mqtt.md, "Load spike").
# Builds mdm-api, mdm-broker, mdm-keytool and the load tool (release) in a rust container inside
# Podman's WSL machine, starts mdm-api on its own database, bootstraps the lab PKI, starts mdm-broker
# with a server certificate and runs `cargo run --example load` against it with certificate logins.
#
#   sh server/deploy/lab-mqtt-load.sh [devices] [groups]    # default 20000 devices in 20 groups
#   sh server/deploy/lab-mqtt-load.sh clean                 # drop the database, volume and secrets
#
# A heavy job (AGENTS.md "Build limits"): one at a time. The build uses ${MDM_BUILD_JOBS:-4} jobs.
# Database mdm_mqtt_lab in the mdm-db container; secrets in .lab-mqtt/ of this folder; build output in
# the podman volume mydm-mqtt-target. Ports: API 127.0.0.1:18960, broker 127.0.0.1:18963.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
pm() { MSYS_NO_PATHCONV=1 wsl -d podman-machine-default -u root -- "$@"; }

if [ "${1:-}" = clean ]; then
  pm podman exec mdm-db psql -U mdm -d postgres -c "DROP DATABASE IF EXISTS mdm_mqtt_lab WITH (FORCE)"
  pm podman volume rm -f mydm-mqtt-target
  rm -rf "$ROOT/.lab-mqtt"
  exit 0
fi

if [ "${1:-}" != inside ]; then
  devices=${1:-20000} groups=${2:-20}
  win=$(cd "$ROOT" && pwd -W 2>/dev/null || pwd)
  drive=$(printf '%s' "$win" | cut -c1 | tr 'A-Z' 'a-z')
  in_root="/mnt/$drive$(printf '%s' "$win" | cut -c3- | tr '\\' '/')"
  pm podman exec mdm-db psql -U mdm -d postgres -tc "SELECT 1 FROM pg_database WHERE datname = 'mdm_mqtt_lab'" | grep -q 1 ||
    pm podman exec mdm-db psql -U mdm -d postgres -c "CREATE DATABASE mdm_mqtt_lab"
  mkdir -p "$ROOT/.lab-mqtt"
  # Host networking (the database and loopback ports), and room for every connection on both ends.
  pm nice -n 10 podman run --rm --network host --ulimit nofile=1048576:1048576 \
    -e DEVICES="$devices" -e NGROUPS="$groups" -e CARGO_BUILD_JOBS="${MDM_BUILD_JOBS:-4}" \
    -v "$in_root:/src" -v mydm-cargo:/usr/local/cargo/registry -v mydm-mqtt-target:/target \
    -w /src docker.io/library/rust:1-bookworm sh server/deploy/lab-mqtt-load.sh inside
  exit 0
fi

# ---- inside the container
export CARGO_TARGET_DIR=/target
LAB=/src/.lab-mqtt
cd /src/server
cargo build --release -p mdm-api -p mdm-broker -p mdm-keytool --bins --example load > "$LAB/build.log" 2>&1 ||
  { tail -30 "$LAB/build.log"; exit 1; }
BIN=/target/release
DB=postgres://mdm:mdm@127.0.0.1:5432/mdm_mqtt_lab
[ -f "$LAB/admin.txt" ] || head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$LAB/admin.txt"
[ -f "$LAB/kek.txt" ] || printf 'k1:%s' "$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=')" > "$LAB/kek.txt"
ADMIN=$(cat "$LAB/admin.txt")
MDM_DATABASE_URL=$DB MDM_API_LISTEN=127.0.0.1:18960 MDM_ADMIN_TOKENS="$ADMIN" MDM_KEK="$(cat "$LAB/kek.txt")" \
  MDM_APP_UPDATES_TICK_SECS=0 MDM_DEFAULT_FEEDS=none "$BIN/mdm-api" > "$LAB/api.log" 2>&1 &
API_PID=$!
# Inside the container, so `kill` ends only these two Linux processes.
trap 'kill $API_PID ${BROKER_PID:-} 2>/dev/null || true' EXIT
for _ in $(seq 120); do curl -fsS -o /dev/null http://127.0.0.1:18960/api/versions 2>/dev/null && break; sleep 1; done
cd /src
API=http://127.0.0.1:18960 ADMIN="$ADMIN" LAB="$LAB" KEYTOOL="$BIN/mdm-keytool" sh server/deploy/lab-setup.sh

# Several client source addresses, so the test isn't limited by one address's ephemeral ports.
ulimit -n 1048576
MDM_DATABASE_URL=$DB MDM_BROKER_LISTEN=127.0.0.1:18963 MDM_TLS_NAMES=localhost,127.0.0.1 \
  MDM_KEK="$(cat "$LAB/kek.txt")" "$BIN/mdm-broker" > "$LAB/broker.log" 2>&1 &
BROKER_PID=$!
for _ in $(seq 60); do grep -q "listening" "$LAB/broker.log" 2>/dev/null && break; sleep 1; done
sleep 2
echo "devices=$DEVICES groups=$NGROUPS cpus=$(nproc) memory=$(free -m | awk '/Mem:/{print $2}') MB"
"$BIN/examples/load" --db "$DB" --broker 127.0.0.1:18963 --devices "$DEVICES" --groups "$NGROUPS" \
  --broker-pid "$BROKER_PID" --sources 127.0.0.1,127.0.0.2,127.0.0.3,127.0.0.4 --hold 120 --commands 1000 \
  | tee "$LAB/result-$DEVICES.txt"
echo "broker log (warnings and errors):"
grep -v "device connected\|device disconnected" "$LAB/broker.log" | tail -20 || true
