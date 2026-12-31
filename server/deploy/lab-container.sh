#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab: run the one mdm image on this PC as the shared lab server (console and
# /api/v1 on 8080, device API 8081, device HTTPS 8443, MQTT 8883), with the lab database (`mdm` in
# the mdm-db container from dev-db.sh) and the lab secrets and content store in $LAB, so enrolled
# VMs, the emulator, policies and keys carry over. Runs in Podman's WSL machine with host
# networking; WSL forwards the ports to this PC's 127.0.0.1. Lab VMs on VMnet8 reach them through
# lab-container-portproxy.ps1 (run once as administrator).
#
#   sh server/deploy/lab-container.sh build    # podman build the image from this checkout
#   sh server/deploy/lab-container.sh up       # (re)start the container
#   sh server/deploy/lab-container.sh down | logs | status
#
# IMAGE (default localhost/mydm/mdm:lab), NAME (mydm-lab), LAB (.lab), MDM_DATABASE_URL,
# MDM_PUBLIC_URL / MDM_BOOTSTRAP_URL (default the emulator's view, http://10.0.2.2:8081) and
# MDM_TLS_NAMES can be overridden. MDM_DEMO=1 on a new database runs demo mode (its keys land in
# $LAB/demo-offline-keys; MDM_DEMO_TLS_NAMES, MDM_DEMO_BOOT_IMAGES). Secrets go through an env file in $LAB (git-ignored), never on
# a command line.
set -eu
LAB=${LAB:-.lab}
IMAGE=${IMAGE:-localhost/mydm/mdm:lab}
NAME=${NAME:-mydm-lab}
MACHINE=${MACHINE:-podman-machine-default}

# E:/Development/mydm/.lab -> /mnt/e/Development/mydm/.lab
wslpath_of() {
  p=$(cd "$1" && pwd -W 2>/dev/null || pwd)
  printf '%s' "$p" | sed -E 's#^([A-Za-z]):#/mnt/\L\1#'
}
pod() { MSYS_NO_PATHCONV=1 wsl -d "$MACHINE" -u root -- podman "$@"; }

case "${1:-up}" in
build)
  src=$(wslpath_of .)
  # Build limits (AGENTS.md): at most MDM_BUILD_JOBS rustc at once (default 4), at low priority.
  jobs=${MDM_BUILD_JOBS:-4}
  version=$(sh scripts/server-version.sh)
  MSYS_NO_PATHCONV=1 wsl -d "$MACHINE" -u root -- sh -c "cd '$src' && nice -n 10 podman build --build-arg CARGO_BUILD_JOBS='$jobs' --build-arg MDM_AGENT_VERSION='$version' -f deploy/Containerfile -t '$IMAGE' ."
  ;;
up)
  [ -s "$LAB/kek.txt" ] && [ -s "$LAB/admin.txt" ] || { echo "no $LAB/kek.txt or admin.txt (the server's key and admin token)" >&2; exit 1; }
  env="$LAB/container.env"
  umask 077
  {
    echo "MDM_DATABASE_URL=${MDM_DATABASE_URL:-postgres://mdm:mdm@127.0.0.1:5432/mdm}"
    echo "MDM_KEK=$(cat "$LAB/kek.txt")"
    echo "MDM_ADMIN_TOKENS=$(cat "$LAB/admin.txt")"
    echo "MDM_PUBLIC_URL=${MDM_PUBLIC_URL:-http://10.0.2.2:8081}"
    echo "MDM_BOOTSTRAP_URL=${MDM_BOOTSTRAP_URL:-http://10.0.2.2:8081}"
    echo "MDM_CONSOLE_URL=${MDM_CONSOLE_URL:-http://localhost:8080}"
    echo "RUST_LOG=${RUST_LOG:-info}"
    # Staging beside the services (interim one-host mode), so feeds and the demo's sample apps
    # arrive; feed indexes are kept in the main checkout's .lab/feed-cache (git-ignored), so a new
    # database or a rebuilt image doesn't fetch them all again. MDM_STAGING=off leaves staging out.
    if [ "${MDM_STAGING:-connected}" != off ]; then
      echo "MDM_STAGING=${MDM_STAGING:-connected}"
      # Staging's restricted database login (mdm-api creates the role): a random password made
      # once and kept with the other lab secrets.
      [ -s "$LAB/staging-db.txt" ] || head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$LAB/staging-db.txt"
      echo "MDM_STAGING_DB_PASSWORD=$(cat "$LAB/staging-db.txt")"
    fi
    echo "MDM_FEED_CACHE_DIR=/var/lib/mdm/feed-cache"
    # Demo mode makes its own keys (mdm-supervisor demo.rs): pass the names devices use for the
    # device TLS certificate, and the extra boot images (or none).
    if [ -n "${MDM_DEMO:-}" ]; then
      echo "MDM_DEMO=$MDM_DEMO"
      echo "MDM_DEMO_TLS_NAMES=${MDM_DEMO_TLS_NAMES:-10.0.2.2,localhost,127.0.0.1,192.168.243.1}"
      [ -n "${MDM_DEMO_BOOT_IMAGES:-}" ] && echo "MDM_DEMO_BOOT_IMAGES=$MDM_DEMO_BOOT_IMAGES"
    fi
    # A branch test container beside the lab one: its own ports (and MDM_DATABASE_URL, LAB, NAME).
    # Images with the status page take MDM_PUBLIC_LISTEN (console port) and a distinct
    # MDM_API_INTERNAL_LISTEN (host networking: every container needs its own); older images
    # take MDM_API_LISTEN.
    for v in MDM_PUBLIC_LISTEN MDM_API_INTERNAL_LISTEN MDM_API_LISTEN MDM_DEVICE_LISTEN MDM_BROKER_LISTEN MDM_SUPERVISOR_LISTEN; do
      eval "val=\${$v:-}"; [ -n "$val" ] && echo "$v=$val"
    done
    if [ -s "$LAB/ca_sha256.txt" ]; then
      echo "MDM_CA_SHA256=$(cat "$LAB/ca_sha256.txt")"
      echo "MDM_DEVICE_TLS_LISTEN=${MDM_DEVICE_TLS_LISTEN:-0.0.0.0:8443}"
      echo "MDM_TLS_NAMES=${MDM_TLS_NAMES:-10.0.2.2,localhost,127.0.0.1,192.168.243.1}"
    fi
  } > "$env"
  lab=$(wslpath_of "$LAB")
  pod rm -f "$NAME" >/dev/null 2>&1 || true
  mkdir -p "$LAB/feed-cache"
  # Demo mode keeps its offline keys and enrollment commands in $LAB/demo-offline-keys.
  demo_keys=""
  if [ -n "${MDM_DEMO:-}" ]; then
    mkdir -p "$LAB/demo-offline-keys"
    demo_keys="-v $lab/demo-offline-keys:/var/lib/mdm/demo-offline-keys"
  fi
  # The image runs as user mdm; the content store and the feed cache are Windows folders (drvfs),
  # so run as root to write them.
  pod run -d --name "$NAME" --network host --user root --restart unless-stopped \
    --env-file "$lab/container.env" -v "$lab/content:/var/lib/mdm/content" \
    -v "$lab/feed-cache:/var/lib/mdm/feed-cache" $demo_keys "$IMAGE"
  for i in $(seq 1 30); do
    api=${MDM_PUBLIC_LISTEN:-${MDM_API_LISTEN:-0.0.0.0:8080}}; if curl -fsS -o /dev/null "http://127.0.0.1:${api##*:}/api/versions" 2>/dev/null; then echo "mdm up on http://localhost:${api##*:}"; exit 0; fi
    sleep 2
  done
  echo "mdm did not answer on ${api##*:}; logs:" >&2
  pod logs --tail 40 "$NAME" >&2
  exit 1
  ;;
down) pod rm -f "$NAME" ;;
logs) pod logs --tail "${TAIL:-80}" "$NAME" ;;
status) pod ps --filter "name=$NAME" --format '{{.Names}} {{.Status}} {{.Image}}' ;;
*) echo "usage: $0 build|up|down|logs|status" >&2; exit 2 ;;
esac
