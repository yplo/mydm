#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: a branch test server in its own container (owner, 8 Dec 2026: lab servers run in a
# container or a VM, never as programs on the Windows host). Use the shared server mydm-lab
# (lab-container.sh, port 8080) unless the branch changes the server itself.
#
#   sh server/deploy/lab.sh build <topic>   # build this worktree's server for the container
#   sh server/deploy/lab.sh up <topic>      # start mydm-lab-<topic>, sign keys, print the addresses
#   sh server/deploy/lab.sh down <topic>    # remove the container; database and secrets stay
#   sh server/deploy/lab.sh drop <topic>    # down, and delete the lab's database
#   sh server/deploy/lab.sh restart <topic> # restart it (its periodic rounds run at once at a start)
#   sh server/deploy/lab.sh logs <topic>    # everything the container logged
#   sh server/deploy/lab.sh apps <topic>    # real apps with their real icons (lab_real_apps.py)
#   sh server/deploy/lab.sh list            # every lab container, with the worktree it belongs to
#
# labs/<topic>.env holds the lab's ports and options (no secrets). Secrets and content are in
# LAB (default .lab-<topic> of this worktree, git-ignored). A container started from another
# worktree is never touched: the script refuses and names its owner.
#
# The container uses the host network of the WSL distribution, so requests from this PC arrive
# from the loopback address as they did with the host programs (loopback is never banned or rate
# limited). WSL forwards the ports to this PC's 127.0.0.1. Each lab therefore needs its own ports:
# the API port from labs/<topic>.env, the device API one above it, and four internal ones at
# INTERNAL_PORT (API port + 10000) to + 3.
#
# Labs whose devices can't open an SSH tunnel (network boot, Windows 7) set WHERE=vm: their
# container runs in the Linux VM mdm-labhost (lab-host-vm.sh) on VMware's NAT network, at
# LABHOST_IP, because WSL's ports are not reachable from VMs and Windows can't forward UDP (TFTP).
# They always run a ready image, copied from the Podman machine when it changed.
#
# up, down and drop note the lab's server in ../mydm-lab/labs/<topic>/server.txt (worktree, branch,
# commit, container, ports), next to STATUS.md, where the lab's thread writes what it is doing
# (F:\Development\mydm-lab\AGENTS.md). Never secrets.
#
# MYDM_WSL: the WSL distribution with Podman and mdm-db (default podman-machine-default). MYDM_DB_PORT: its
# PostgreSQL port (5432). MDM_BUILD_JOBS: rustc processes at once (4). IMAGE: run this ready
# mdm image instead of the worktree's own build (WHERE=vm: default localhost/mydm/mdm:lab). KEYS=none:
# make no signing keys or CAs, so the server starts like a new installation (console Key setup), with
# the HTTPS listener waiting for its CA.
set -eu
cd "$(dirname "$0")/../.."
MYDM_WSL=${MYDM_WSL:-podman-machine-default}
MYDM_DB_PORT=${MYDM_DB_PORT:-5432}
MYDM_DB_CONTAINER=${MYDM_DB_CONTAINER:-mdm-db}
RUST_IMAGE=docker.io/library/rust:1-bookworm

usage() { sed -n '9,16s/^#   //p' "$0" >&2; exit 2; }
die() { echo "lab.sh: $*" >&2; exit 1; }
LABHOST_IP=${LABHOST_IP:-192.168.243.10}
LABHOST_KEY=${LABHOST_KEY:-$([ -f .lab/vm_ed25519 ] && echo .lab/vm_ed25519 || echo ../mydm/.lab/vm_ed25519)}
WHERE=wsl
in_machine() { MSYS_NO_PATHCONV=1 wsl.exe -d "$MYDM_WSL" -u root --exec podman "$@"; }
vm() {
  ssh -i "$LABHOST_KEY" -o BatchMode=yes -o ConnectTimeout=10 -o LogLevel=ERROR -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null "lab@$LABHOST_IP" "$@"
}
# Each argument in single quotes, for the VM's shell.
quoted() { for a; do printf " '%s'" "$(printf '%s' "$a" | sed "s/'/'\\\\''/g")"; done; }
pod() { if [ "$WHERE" = vm ]; then vm "sudo podman$(quoted "$@")"; else in_machine "$@"; fi; }
psql_c() { pod exec "$MYDM_DB_CONTAINER" psql -U mdm -d mdm -tAc "$1" | tr -d '\r'; }
# F:/Development/mydm -> /mnt/f/Development/mydm
in_wsl() { (cd "$1" && { pwd -W 2>/dev/null || pwd; }) | sed -E 's#^([A-Za-z]):#/mnt/\L\1#'; }
answers() { curl -s -o /dev/null --max-time 5 "http://$ADDR:$1/"; case $? in 7 | 28) return 1 ;; esac; }

cmd=${1:-}
if [ "$cmd" = list ]; then
  pod ps -a --filter label=mydm.lab --format '{{.Names}}  {{.Status}}  {{.Label "mydm.worktree"}}'
  WHERE=vm
  pod ps -a --filter label=mydm.lab --format '{{.Names}}  {{.Status}}  {{.Label "mydm.worktree"}}  (VM mdm-labhost)' 2>/dev/null || true
  exit 0
fi
topic=${2:-}
[ -n "$topic" ] || usage
case "$topic" in *[!a-z0-9-]*) die "bad topic '$topic'" ;; esac
conf=server/deploy/labs/$topic.env
[ -f "$conf" ] || die "no $conf: copy another lab's file and give it ports of its own"
# Options of a lab, with their defaults; the file may override each.
API_PORT= DEVICE_PORT= TLS_PORT= INTERNAL_PORT= STAGING=${STAGING:-} TLS_NAMES=10.0.2.2,localhost,127.0.0.1 PUBLIC_URL= EXTRA_ENV= EXTRA_MOUNTS= EXTRA_ROLES=
. "./$conf"
[ -n "$API_PORT" ] || die "$conf sets no API_PORT"
DEVICE_PORT=${DEVICE_PORT:-$((API_PORT + 1))}
INTERNAL_PORT=${INTERNAL_PORT:-$((API_PORT + 10000))}
ADDR=127.0.0.1 LISTEN=127.0.0.1
if [ "$WHERE" = vm ]; then
  ADDR=$LABHOST_IP LISTEN=0.0.0.0 MYDM_DB_PORT=5432 IMAGE=${IMAGE:-localhost/mydm/mdm:lab}
  [ "$cmd" = build ] || vm true || die "the VM mdm-labhost ($LABHOST_IP) does not answer: start it with sh server/deploy/lab-host-vm.sh start"
fi
PUBLIC_URL=${PUBLIC_URL:-http://$ADDR:$DEVICE_PORT}
NAME=mydm-lab-$topic
VOLUME=mydm-target-$topic
DB=mdm_$(printf '%s' "$topic" | tr - _)_lab
LAB=${LAB:-.lab-$topic}
src=$(in_wsl .)
mnt=$src
[ "$WHERE" != vm ] || mnt=/srv/lab/$topic/src

# WHERE=vm: the lab's secrets go to the VM and back as small files; the content store stays there.
push() {
  [ "$WHERE" = vm ] || return 0
  vm "sudo mkdir -p /srv/lab/$topic/content $mnt/server/deploy && sudo chown -R lab: /srv/lab/$topic && chmod 700 /srv/lab/$topic"
  tar -C "$LAB" --exclude=./content --exclude=./feed-cache -cf - . | vm "tar -C /srv/lab/$topic -xf -"
  tar -cf - server/deploy/lab-setup.sh | vm "tar -C $mnt -xf -"
}
pull() {
  [ "$WHERE" = vm ] || return 0
  vm "cd /srv/lab/$topic && sudo tar --exclude=./content --exclude=./feed-cache --exclude=./src --exclude=./netboot -cf - ." | tar -C "$LAB" -xf -
}
# WHERE=vm: copy the image from the Podman machine when the VM has another one or none.
send_image() {
  [ "$WHERE" = vm ] || return 0
  want=$(in_machine image inspect --format '{{.Id}}' "$IMAGE" | tr -d '\r') || die "no image $IMAGE in $MYDM_WSL (lab-container.sh build)"
  have=$(pod image inspect --format '{{.Id}}' "$IMAGE" 2>/dev/null || true)
  [ "$want" = "$have" ] || { echo "copying $IMAGE to the VM"; in_machine save "$IMAGE" | vm "sudo podman load -q" >/dev/null; }
}

# WSL distributions share one network, and Podman gives the first container of each the same address:
# with two of them running, 127.0.0.1:<port> can end at the other one's PostgreSQL. Compare the
# database server behind the port with the one in mdm-db before anything is written.
right_db() {
  q="SELECT system_identifier FROM pg_control_system()"
  want=$(psql_c "$q")
  got=$(pod run --rm --network host docker.io/library/postgres:17 psql "postgres://mdm:mdm@127.0.0.1:$MYDM_DB_PORT/mdm" -tAc "$q" 2>/dev/null | tr -d '\r' || true)
  [ -n "$want" ] && [ "$want" = "$got" ] ||
    die "127.0.0.1:$MYDM_DB_PORT does not lead to $MYDM_DB_CONTAINER of $MYDM_WSL: another WSL distribution with Podman is probably running (wsl -l -v); ask its thread before stopping it"
}

note() {
  [ -d ../mydm-lab ] || return 0
  dir=../mydm-lab/labs/$topic
  mkdir -p "$dir"
  {
    echo "Written by lab.sh, $(date '+%Y-%m-%d %H:%M'): $1"
    echo "Worktree: $src"
    echo "Branch and commit: $(git rev-parse --abbrev-ref HEAD) $(git rev-parse --short HEAD)"
    echo "Container: $NAME in $([ "$WHERE" = vm ] && echo "the VM mdm-labhost ($LABHOST_IP)" || echo "the WSL distribution $MYDM_WSL"), ${IMAGE:-the build of this worktree (volume $VOLUME)}"
    echo "Addresses: API http://$ADDR:$API_PORT, device http://$ADDR:$DEVICE_PORT${TLS_PORT:+, https://$ADDR:$TLS_PORT}"
    echo "Database: $DB in $MYDM_DB_CONTAINER"
    echo "Secrets and content: $LAB of the worktree (admin token: $LAB/admin.txt)"
  } > "$dir/server.txt"
  [ -f "$dir/STATUS.md" ] || [ ! -f ../mydm-lab/STATUS-template.md ] || sed "s/<topic>/$topic/" ../mydm-lab/STATUS-template.md > "$dir/STATUS.md"
}

# Refuse to touch a container another worktree started.
own() {
  pod container exists "$NAME" || return 0
  owner=$(pod inspect --format '{{index .Config.Labels "mydm.worktree"}}' "$NAME" | tr -d '\r')
  [ "$owner" = "$src" ] || die "$NAME belongs to $owner, not to this worktree; leave it alone or ask its thread"
}

start() {
  umask 077
  {
    echo "MDM_DATABASE_URL=postgres://mdm:mdm@127.0.0.1:$MYDM_DB_PORT/$DB"
    echo "MDM_KEK=$(cat "$LAB/kek.txt")"
    echo "MDM_ADMIN_TOKENS=$(cat "$LAB/admin.txt")"
    echo "MDM_CONTENT_DIR=/lab/content"
    echo "MDM_PUBLIC_LISTEN=$LISTEN:$API_PORT"
    echo "MDM_API_INTERNAL_LISTEN=127.0.0.1:$INTERNAL_PORT"
    echo "MDM_SUPERVISOR_LISTEN=127.0.0.1:$((INTERNAL_PORT + 1))"
    echo "MDM_STAGING_FETCH_LISTEN=127.0.0.1:$((INTERNAL_PORT + 2))"
    echo "MDM_BROKER_LISTEN=127.0.0.1:$((INTERNAL_PORT + 3))"
    echo "MDM_DEVICE_LISTEN=$LISTEN:$DEVICE_PORT"
    echo "MDM_PUBLIC_URL=$PUBLIC_URL"
    echo "MDM_CONSOLE_URL=http://localhost:$API_PORT"
    echo "MDM_APP_UPDATES_TICK_SECS=0"
    echo "RUST_LOG=${RUST_LOG:-info}"
    # Staging signs in as the owner role here: the restricted role mdm_staging is one per database
    # server, so labs sharing mdm-db would keep changing each other's password.
    [ -z "$STAGING" ] || printf 'MDM_STAGING=connected\nMDM_STAGING_MIGRATE=1\nMDM_STAGING_TICK_SECS=20\n'
    if [ "${KEYS:-lab}" = none ]; then
      [ -z "$TLS_PORT" ] || printf 'MDM_DEVICE_TLS_LISTEN=%s:%s\nMDM_TLS_NAMES=%s\n' "$LISTEN" "$TLS_PORT" "$TLS_NAMES"
    elif [ -s "$LAB/ca_sha256.txt" ]; then
      echo "MDM_CA_SHA256=$(cat "$LAB/ca_sha256.txt")"
      [ -z "$TLS_PORT" ] || printf 'MDM_DEVICE_TLS_LISTEN=%s:%s\nMDM_TLS_NAMES=%s\n' "$LISTEN" "$TLS_PORT" "$TLS_NAMES"
    fi
    [ -z "${IMAGE:-}" ] && echo "MDM_BIN_DIR=/target/debug"
    [ -z "${IMAGE:-}" ] && [ -f console/dist/index.html ] && echo "MDM_CONSOLE_DIR=/src/console/dist"
    # Last, so that a lab's own values win.
    for e in $EXTRA_ENV; do echo "$e"; done
  } > "$LAB/container.env"
  push
  set -- -d --name "$NAME" --network host --user root --label "mydm.lab=$topic" --label "mydm.worktree=$src" \
    --env-file "$lab/container.env" -v "$lab:/lab" -v "$mnt:/src:ro"
  # One more volume a lab asks for, e.g. a folder of ISOs (path in the Podman machine or the VM).
  [ -z "$EXTRA_MOUNTS" ] || set -- "$@" -v "$EXTRA_MOUNTS"
  if [ -n "${IMAGE:-}" ]; then
    pod run "$@" "$IMAGE" >/dev/null
  else
    pod run "$@" -v "$VOLUME:/target:ro" --entrypoint /target/debug/mdm-supervisor "$RUST_IMAGE" >/dev/null
  fi
  ready
}

ready() {
  for _ in $(seq 90); do
    # Not `-o /dev/null`: with MSYS_NO_PATHCONV=1 set by a caller, Windows' curl can't write there
    # and fails although the server answered.
    curl -fsS "http://$ADDR:$API_PORT/api/versions" >/dev/null 2>&1 && return 0
    sleep 1
  done
  if pod exec "$NAME" curl -fsS -o /dev/null "http://127.0.0.1:$API_PORT/api/versions" 2>/dev/null; then
    die "$NAME runs, but port $API_PORT does not reach it from this PC: $(curl -sS --max-time 5 "http://$ADDR:$API_PORT/api/versions" 2>&1 >/dev/null || true)"
  fi
  pod logs --tail 40 "$NAME" >&2 || true
  die "$NAME did not answer on port $API_PORT (its last log lines are above)"
}

case "$cmd" in
build)
  [ "$WHERE" != vm ] || die "$topic runs a ready image: IMAGE=localhost/mydm/mdm:$topic sh server/deploy/lab-container.sh build, then up with the same IMAGE"
  # The target folder is a volume per topic: worktrees never share one (stale crates are reused
  # silently), and it stays off the slow Windows mounts. Downloaded crates are shared.
  # The version the server reports: a worktree's git folder isn't reachable in the container.
  version=$(sh scripts/server-version.sh)
  pod run --rm --name "mydm-build-$topic" -e "MDM_AGENT_VERSION=${MDM_AGENT_VERSION:-$version}" -v "$src:/src:ro" -v "$VOLUME:/target" -v mydm-cargo:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target -e "CARGO_BUILD_JOBS=${MDM_BUILD_JOBS:-4}" -w /src/server "$RUST_IMAGE" \
    nice -n 10 cargo build --locked -p mdm-api -p mdm-device -p mdm-broker -p mdm-staging -p mdm-edge -p mdm-supervisor -p mdm-keytool
  ;;
up)
  own
  [ -n "${IMAGE:-}" ] || pod volume exists "$VOLUME" || die "not built yet: sh server/deploy/lab.sh build $topic"
  mkdir -p "$LAB/content"
  lab=$(in_wsl "$LAB")
  [ "$WHERE" != vm ] || lab=/srv/lab/$topic
  [ -f "$LAB/kek.txt" ] || echo "kek-1:$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=')" > "$LAB/kek.txt"
  [ -f "$LAB/admin.txt" ] || head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$LAB/admin.txt"
  pod rm -f "$NAME" >/dev/null 2>&1 || true
  send_image
  right_db
  for p in $API_PORT $DEVICE_PORT $TLS_PORT; do
    if answers "$p"; then die "port $p is taken by something else on this PC"; fi
  done
  [ "$(psql_c "SELECT 1 FROM pg_database WHERE datname = '$DB'")" = 1 ] || psql_c "CREATE DATABASE $DB OWNER mdm" >/dev/null
  start
  if [ "${KEYS:-lab}" = none ]; then
    note "server started without keys"
    echo "up: $NAME without keys, API http://$ADDR:$API_PORT, device http://$ADDR:$DEVICE_PORT, token in $LAB/admin.txt"
    exit 0
  fi
  # Signing keys and PKI, made inside the container (idempotent). The token stays off the command line.
  keytool=/target/debug/mdm-keytool
  [ -z "${IMAGE:-}" ] || keytool=/usr/local/bin/mdm-keytool
  pod exec -e "API=http://127.0.0.1:$API_PORT" -e LAB=/lab -e "KEYTOOL=$keytool" -e "EXTRA_ROLES=$EXTRA_ROLES" "$NAME" \
    sh -c 'ADMIN=$(cat /lab/admin.txt) sh /src/server/deploy/lab-setup.sh' > "$LAB/setup.log" 2>&1 ||
    die "signing setup failed, see $LAB/setup.log"
  pull
  # The first time, start again with the root's pin and the HTTPS listener.
  if ! grep -q '^MDM_CA_SHA256=' "$LAB/container.env"; then
    pod rm -f "$NAME" >/dev/null
    start
  fi
  note "server started"
  echo "up: $NAME, API http://$ADDR:$API_PORT, device http://$ADDR:$DEVICE_PORT${TLS_PORT:+ and https://$ADDR:$TLS_PORT}, token in $LAB/admin.txt"
  ;;
down)
  own
  pod rm -f "$NAME" >/dev/null 2>&1 || true
  note "server removed, database and secrets kept"
  echo "down: $NAME (database $DB and $LAB kept)"
  ;;
drop)
  own
  pod rm -f "$NAME" >/dev/null 2>&1 || true
  psql_c "DROP DATABASE IF EXISTS $DB WITH (FORCE)" >/dev/null
  # The vault test account (lab-vault-view.py) lived in that database.
  rm -f "$LAB/vault-user.json"
  note "server and database removed"
  echo "dropped: $NAME and database $DB"
  ;;
apps)
  # Real apps with their real icons (lab_real_apps.py; docs/LAB-SETUP.md "Pictures for the guides").
  own
  shift 2
  python=python3
  "$python" -c '' 2>/dev/null || python=python
  "$python" server/deploy/lab_real_apps.py --api "http://$ADDR:$API_PORT/api/v1" --token-file "$LAB/admin.txt" "$@"
  ;;
restart)
  own
  pod restart -t 3 "$NAME" >/dev/null
  ready
  ;;
logs) pod logs "$NAME" ;;
*) usage ;;
esac
