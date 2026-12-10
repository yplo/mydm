#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: a branch test server and a Keycloak for the work account on the Windows sign-in tile
# (desktop.user_signin@1 work_account, contract §23.8), used by lab-win-workaccount-test.py.
#
#   sh server/deploy/lab-workaccount-run.sh up     # mdm-api, mdm-device, signing keys, Keycloak
#   sh server/deploy/lab-workaccount-run.sh down   # remove both containers (drop: the database too)
#
# Ports: API and the sign-in broker's page http://localhost:19680 (MDM_CONSOLE_URL), device API
# 127.0.0.1:19681 and HTTPS with client certificates 127.0.0.1:19643 (user sign-in needs the device's
# certificate; the VM reaches it through an SSH reverse tunnel the test opens),
# Keycloak http://localhost:18080 (plain HTTP on the loopback, which the OIDC client allows).
# Database mdm_workaccount_lab in the mdm-db container; secrets and content in .lab-workaccount/.
set -eu
cd "$(dirname "$0")/../.."
LAB=${LAB:-.lab-workaccount}
KC=mydm-workaccount-kc
CONSOLE=http://localhost:19680
pod() { MSYS_NO_PATHCONV=1 wsl.exe -d "${MYDM_WSL:-podman-machine-default}" -u root -- podman "$@"; }

case "${1:-}" in
build|logs) exec sh server/deploy/lab.sh "$1" workaccount ;;
up)
  mkdir -p "$LAB/content"
  [ -f "$LAB/kc-admin.txt" ] || head -c 18 /dev/urandom | base64 | tr '+/' 'xy' > "$LAB/kc-admin.txt"
  pod rm -f "$KC" >/dev/null 2>&1 || true
  pod run -d --name "$KC" -p 18080:8080 -e KC_BOOTSTRAP_ADMIN_USERNAME=admin \
    -e "KC_BOOTSTRAP_ADMIN_PASSWORD=$(cat "$LAB/kc-admin.txt")" quay.io/keycloak/keycloak:26.4 start-dev \
    --hostname=http://localhost:18080 >/dev/null
  LAB=$LAB sh server/deploy/lab.sh up workaccount
  for _ in $(seq 90); do curl -fsS -o /dev/null http://localhost:18080/realms/master && break; sleep 2; done
  echo "up: API $CONSOLE, device https://127.0.0.1:19643, Keycloak http://localhost:18080"
  ;;
down|drop)
  LAB=$LAB sh server/deploy/lab.sh "$1" workaccount
  pod rm -f "$KC" >/dev/null 2>&1 || true
  echo "down"
  ;;
*) echo "usage: $0 build|up|down|drop" >&2; exit 2 ;;
esac
