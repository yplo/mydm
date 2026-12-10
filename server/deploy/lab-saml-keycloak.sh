#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
#
# SAML 2.0 sign-in against a real Keycloak in a container (docs/design/identity-sso-and-sign-in-security.md,
# "SAML 2.0"): starts Keycloak in the rootful Podman machine on 127.0.0.1:18480, runs the ignored
# test mdm-device/tests/saml_keycloak.rs against it and removes the container again.
#
#   sh server/deploy/lab-saml-keycloak.sh          # up, test, down
#   sh server/deploy/lab-saml-keycloak.sh up|test|down
#   KEEP_IMAGE=1 ...                                # keep the Keycloak image afterwards
#
# Needs the dev database (server/deploy/dev-db.sh) and DATABASE_URL, like the other sqlx tests.
set -eu
NAME=mydm-saml-keycloak
IMAGE=${KEYCLOAK_IMAGE:-quay.io/keycloak/keycloak:26.4}
PORT=${KEYCLOAK_PORT:-18480}
HERE=$(cd "$(dirname "$0")/.." && pwd)
SECRET_FILE="$HERE/../.lab/saml-keycloak-admin"

pm() { MSYS_NO_PATHCONV=1 wsl.exe -d podman-machine-default -u root -- "$@"; }

up() {
  mkdir -p "$(dirname "$SECRET_FILE")"
  [ -s "$SECRET_FILE" ] || head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$SECRET_FILE"
  KC_BOOTSTRAP_ADMIN_PASSWORD=$(cat "$SECRET_FILE")
  export KC_BOOTSTRAP_ADMIN_PASSWORD
  pm podman rm -f "$NAME" >/dev/null 2>&1 || true
  # The password reaches podman through the environment (WSLENV), never as an argument.
  WSLENV="KC_BOOTSTRAP_ADMIN_PASSWORD/u${WSLENV:+:$WSLENV}" pm nice -n 10 podman run -d --name "$NAME" \
    -p "127.0.0.1:$PORT:8080" -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD \
    "$IMAGE" start-dev >/dev/null
  i=0
  until curl -sf "http://127.0.0.1:$PORT/realms/master" >/dev/null 2>&1; do
    i=$((i + 1))
    [ "$i" -lt 90 ] || { pm podman logs --tail 40 "$NAME"; echo "Keycloak did not start" >&2; exit 1; }
    sleep 2
  done
  echo "Keycloak on http://127.0.0.1:$PORT"
}

test_run() {
  MDM_TEST_KEYCLOAK="http://127.0.0.1:$PORT"
  MDM_TEST_KEYCLOAK_ADMIN_PASSWORD=$(cat "$SECRET_FILE")
  export MDM_TEST_KEYCLOAK MDM_TEST_KEYCLOAK_ADMIN_PASSWORD
  cd "$HERE"
  nice -n 10 cargo test -j6 -p mdm-device --test saml_keycloak -- --ignored --nocapture
}

down() {
  pm podman rm -f "$NAME" >/dev/null 2>&1 || true
  [ -n "${KEEP_IMAGE:-}" ] || pm podman rmi "$IMAGE" >/dev/null 2>&1 || true
  rm -f "$SECRET_FILE"
}

case "${1:-all}" in
  up) up ;;
  test) test_run ;;
  down) down ;;
  all) up; trap down EXIT; test_run ;;
  *) echo "usage: $0 [up|test|down]" >&2; exit 2 ;;
esac
