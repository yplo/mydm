#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: a branch test server and a Keycloak for a personal phone link that needs a sign-in
# (docs/design/android-work-profile-follow-ups.md part 5, contract §34), used by
# android/scripts/byod-signin-emulator-test.py.
#
#   sh server/deploy/lab-byod-signin-run.sh up     # mdm-api, mdm-device, signing keys, Keycloak
#   sh server/deploy/lab-byod-signin-run.sh down   # remove both containers (drop: the database too)
#
# Ports: API and the sign-in broker's page http://localhost:22640 (MDM_CONSOLE_URL), device API
# 127.0.0.1:22641 and HTTPS 127.0.0.1:22643, Keycloak http://localhost:22680 (plain HTTP on the
# loopback, which the OIDC client allows). The emulator reaches all three as localhost through
# `adb reverse`, which the test sets up, so the issuer and the page have one address for the
# server and the phone. Database mdm_byodsignin_lab in the mdm-db container; secrets and content
# in .lab-byodsignin/.
set -eu
cd "$(dirname "$0")/../.."
LAB=${LAB:-.lab-byodsignin}
KC=mydm-byodsignin-kc
CONSOLE=http://localhost:22640
pod() { MSYS_NO_PATHCONV=1 wsl.exe -d "${MYDM_WSL:-podman-machine-default}" -u root -- podman "$@"; }

case "${1:-}" in
build|logs) exec sh server/deploy/lab.sh "$1" byodsignin ;;
up)
  mkdir -p "$LAB/content"
  [ -f "$LAB/kc-admin.txt" ] || head -c 18 /dev/urandom | base64 | tr '+/' 'xy' > "$LAB/kc-admin.txt"
  pod rm -f "$KC" >/dev/null 2>&1 || true
  pod run -d --name "$KC" -p 22680:8080 -e KC_BOOTSTRAP_ADMIN_USERNAME=admin \
    -e "KC_BOOTSTRAP_ADMIN_PASSWORD=$(cat "$LAB/kc-admin.txt")" quay.io/keycloak/keycloak:26.4 start-dev \
    --hostname=http://localhost:22680 >/dev/null
  LAB=$LAB sh server/deploy/lab.sh up byodsignin
  for _ in $(seq 90); do curl -fsS -o /dev/null http://localhost:22680/realms/master && break; sleep 2; done
  echo "up: API $CONSOLE, device https://127.0.0.1:22643, Keycloak http://localhost:22680"
  ;;
down|drop)
  LAB=$LAB sh server/deploy/lab.sh "$1" byodsignin
  pod rm -f "$KC" >/dev/null 2>&1 || true
  echo "down"
  ;;
*) echo "usage: $0 build|up|down|drop" >&2; exit 2 ;;
esac
