#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: load test of the device API with simulated devices
# (docs/design/scalability-device-side-decisions-queues-and-server-pools.md, "Build spec: load test
# with simulated devices"). In Podman's WSL machine it builds mdm-api, mdm-device, mdm-keytool and the
# load tool (release), starts a PostgreSQL of its own and the two services in containers with limited
# CPU and memory, bootstraps the lab keys and PKI, and runs `device_load` against them from a third
# container without limits.
#
#   sh server/deploy/lab-device-load.sh [devices] [groups]  # default 20000 devices in 20 groups
#   sh server/deploy/lab-device-load.sh clean               # containers, database, volumes, secrets
#
# The size of the server it tests: SERVER_CPUS=2 SERVER_MEMORY=2g DB_CPUS=1.5 DB_MEMORY=2g
# (one node). More options for the tool: LOAD_ARGS="--phases reconnect --outage-rounds 1".
# SPEED=2.5 makes 20,000 devices as busy as 50,000. KEEP=1 leaves the server running afterwards.
#
# The devices stay enrolled: a second run uses them again (.lab-device-load/devices.json). Exit code as
# the tool's: 0 limits met, 1 missed, 2 not set up right, 3 the client was the bottleneck.
#
# A heavy job (AGENTS.md "Build limits"): one at a time, through scripts/with-build-lock.ps1. Ports, all
# on 127.0.0.1: API 18950, device API 18951 (HTTP) and 18953 (TLS), PostgreSQL 18954. Containers
# mydm-load-db, mydm-load-server, mydm-load-client; volumes mydm-load-pgdata, mydm-load-target.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
pm() { MSYS_NO_PATHCONV=1 wsl -d podman-machine-default -u root -- "$@"; }
IMAGE=docker.io/library/rust:1-bookworm
SELF=server/deploy/lab-device-load.sh

down() { pm podman rm -f -i mydm-load-client mydm-load-server mydm-load-db >/dev/null; }

case "${1:-}" in
clean)
  down
  pm podman volume rm -f mydm-load-pgdata mydm-load-target
  rm -rf "$ROOT/.lab-device-load"
  exit 0
  ;;
in-build | in-server | in-client) ;;
*)
  devices=${1:-20000} groups=${2:-20}
  win=$(cd "$ROOT" && pwd -W 2>/dev/null || pwd)
  drive=$(printf '%s' "$win" | cut -c1 | tr 'A-Z' 'a-z')
  src="/mnt/$drive$(printf '%s' "$win" | cut -c3- | tr '\\' '/')"
  mkdir -p "$ROOT/.lab-device-load"
  rm -f "$ROOT/.lab-device-load/ready"
  down
  pm nice -n 10 podman run --rm --network host -e CARGO_BUILD_JOBS="${MDM_BUILD_JOBS:-4}" \
    -v "$src:/src" -v mydm-cargo:/usr/local/cargo/registry -v mydm-load-target:/target \
    -w /src "$IMAGE" sh "$SELF" in-build
  if [ "${KEEP:-}" != 1 ]; then trap down EXIT; fi
  # Host networking: loopback ports, and the client's own ports aren't translated.
  pm podman run -d --name mydm-load-db --network host \
    --cpus "${DB_CPUS:-1.5}" --memory "${DB_MEMORY:-2g}" --memory-swap "${DB_MEMORY:-2g}" \
    -e POSTGRES_USER=mdm -e POSTGRES_PASSWORD=mdm -e POSTGRES_DB=mdm -e PGPORT=18954 \
    -v mydm-load-pgdata:/var/lib/postgresql/data docker.io/library/postgres:17 \
    -c listen_addresses=127.0.0.1 >/dev/null
  # Over TCP: while it makes the database it answers only on its Unix socket.
  for _ in $(seq 60); do
    pm podman exec mydm-load-db pg_isready -q -h 127.0.0.1 -p 18954 -U mdm && break
    sleep 1
  done
  pm podman run -d --name mydm-load-server --network host --ulimit nofile=1048576:1048576 \
    --cpus "${SERVER_CPUS:-2}" --memory "${SERVER_MEMORY:-2g}" --memory-swap "${SERVER_MEMORY:-2g}" \
    -v "$src:/src" -v mydm-load-target:/target -w /src "$IMAGE" sh "$SELF" in-server >/dev/null
  echo "server: ${SERVER_CPUS:-2} CPUs, ${SERVER_MEMORY:-2g}; PostgreSQL: ${DB_CPUS:-1.5} CPUs, ${DB_MEMORY:-2g}"
  rc=0
  pm podman run --rm --name mydm-load-client --network host --ulimit nofile=1048576:1048576 \
    -e DEVICES="$devices" -e NGROUPS="$groups" -e SPEED="${SPEED:-2.5}" -e LOAD_ARGS="${LOAD_ARGS:-}" \
    -v "$src:/src" -v mydm-load-target:/target -w /src "$IMAGE" sh "$SELF" in-client || rc=$?
  for c in mydm-load-server mydm-load-db; do
    peak=$(pm podman exec "$c" cat /sys/fs/cgroup/memory.peak 2>/dev/null || echo 0)
    cpu=$(pm podman exec "$c" cat /sys/fs/cgroup/cpu.stat 2>/dev/null | sed -n 's/^usage_usec //p')
    echo "$c: at most $((peak / 1048576)) MB of memory (file cache included), $((${cpu:-0} / 1000000)) s of CPU"
  done
  echo "server log (warnings and errors):"
  grep -hE "WARN|ERROR" "$ROOT/.lab-device-load/api.log" "$ROOT/.lab-device-load/device.log" | tail -20 || true
  exit "$rc"
  ;;
esac

# ---- inside the containers
LAB=/src/.lab-device-load
BIN=/target/release
umask 077

if [ "$1" = in-build ]; then
  export CARGO_TARGET_DIR=/target
  cd /src/server
  for part in "-p mdm-api -p mdm-device -p mdm-keytool --bins" "-p mdm-device --example device_load"; do
    # shellcheck disable=SC2086
    cargo build --release $part >"$LAB/build.log" 2>&1 || { tail -30 "$LAB/build.log"; exit 1; }
  done
  exit 0
fi

if [ "$1" = in-server ]; then
  [ -f "$LAB/admin.txt" ] || head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$LAB/admin.txt"
  [ -f "$LAB/kek.txt" ] || printf 'k1:%s' "$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=')" >"$LAB/kek.txt"
  ADMIN=$(cat "$LAB/admin.txt")
  MDM_KEK=$(cat "$LAB/kek.txt")
  export MDM_KEK MDM_DATABASE_URL=postgres://mdm:mdm@127.0.0.1:18954/mdm MDM_CONTENT_DIR=/tmp/content
  MDM_API_LISTEN=127.0.0.1:18950 MDM_ADMIN_TOKENS="$ADMIN" MDM_APP_UPDATES_TICK_SECS=0 \
    MDM_DEFAULT_FEEDS=none "$BIN/mdm-api" >"$LAB/api.log" 2>&1 &
  for _ in $(seq 120); do curl -fsS -o /dev/null http://127.0.0.1:18950/api/versions 2>/dev/null && break; sleep 1; done
  API=http://127.0.0.1:18950 ADMIN="$ADMIN" LAB="$LAB" KEYTOOL="$BIN/mdm-keytool" sh server/deploy/lab-setup.sh >"$LAB/setup.log" 2>&1
  tr -d '\n' <"$LAB/root-ca.json" | sed -n 's/.*"certificate_pem": *"\([^"]*\)".*/\1/p' | sed 's/\\n/\n/g' >"$LAB/root-ca.pem"
  MDM_DEVICE_LISTEN=127.0.0.1:18951 MDM_DEVICE_TLS_LISTEN=127.0.0.1:18953 MDM_TLS_NAMES=localhost,127.0.0.1 \
    "$BIN/mdm-device" >"$LAB/device.log" 2>&1 &
  for _ in $(seq 60); do
    curl -fsS -o /dev/null --cacert "$LAB/root-ca.pem" https://127.0.0.1:18953/device/discovery 2>/dev/null && break
    sleep 1
  done
  touch "$LAB/ready"
  wait
  exit 1
fi

# ---- the client
for _ in $(seq 300); do [ -f "$LAB/ready" ] && break; sleep 1; done
[ -f "$LAB/ready" ] || { echo "the server didn't start:"; tail -20 "$LAB/setup.log" "$LAB/api.log" "$LAB/device.log"; exit 2; }
API=http://127.0.0.1:18950
# From a file, so the token is not on a command line.
printf 'Authorization: Bearer %s' "$(cat "$LAB/admin.txt")" >"$LAB/auth.txt"
post() { curl -fsS -H "@$LAB/auth.txt" -H "Content-Type: application/json" -d "$2" "$API/api/v1/$1"; }
field() { tr -d '\n' | sed -n "s/.*\"$1\": *\"\([^\"]*\)\".*/\1/p"; echo; }

touch "$LAB/groups.txt"
have=$(wc -l <"$LAB/groups.txt")
while [ "$have" -lt "$NGROUPS" ]; do
  have=$((have + 1))
  post device-groups "{\"name\":\"Load $have\"}" | field id >>"$LAB/groups.txt"
done
: >"$LAB/tokens.txt"
uses=$((DEVICES / NGROUPS + 1))
head -n "$NGROUPS" "$LAB/groups.txt" | while read -r g; do
  post enrollment-tokens "{\"device_group_id\":\"$g\",\"max_uses\":$uses,\"ttl_hours\":24}" | field token >>"$LAB/tokens.txt"
done
[ "$(grep -c . "$LAB/tokens.txt")" = "$NGROUPS" ] || { echo "no enrollment token for every group"; exit 2; }

echo "devices=$DEVICES groups=$NGROUPS cpus=$(nproc) memory=$(free -m | awk '/Mem:/{print $2}') MB"
out="$LAB/result-$DEVICES-$(date +%Y%m%d-%H%M%S)"
# Several addresses to connect from: one has only about 28,000 ports.
# shellcheck disable=SC2086
{
  rc=0
  "$BIN/examples/device_load" --server https://127.0.0.1:18953 --ca "$LAB/root-ca.pem" \
    --state "$LAB/devices.json" --token-file "$LAB/tokens.txt" --api "$API" --admin-token-file "$LAB/admin.txt" \
    --devices "$DEVICES" --speed "$SPEED" --sources 127.0.0.1,127.0.0.2,127.0.0.3,127.0.0.4 \
    --json "$out.json" $LOAD_ARGS 2>&1 || rc=$?
  echo "$rc" >"$LAB/exit"
} | tee "$out.txt"
exit "$(cat "$LAB/exit")"
