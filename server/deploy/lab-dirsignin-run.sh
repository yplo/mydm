#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: a branch test server and a Keycloak for Linux sign-in with directory accounts
# (linux.directory_signin@1, contract §39; docs/LINUX-DIRECTORY-SIGNIN.md), used by
# lab-linux-dirsignin-test.py.
#
#   sh server/deploy/lab-dirsignin-run.sh up     # mdm-api, mdm-device, signing keys, Keycloak
#   sh server/deploy/lab-dirsignin-run.sh down   # remove both containers (drop: the database too)
#   sh server/deploy/lab-dirsignin-run.sh fedora-up | fedora-down   # a Fedora 45 device (SSH 127.0.0.1:2224)
#
# Ports: API 127.0.0.1:19380, device API 127.0.0.1:19381 (plain HTTP), Keycloak 127.0.0.1:18473
# (HTTPS as keycloak.lab, certificate from the lab CA in .lab-dirsignin/ca.pem). The VM reaches
# both through SSH reverse tunnels the test opens. Database mdm_dirsignin_lab in the mdm-db
# container; secrets, certificates and content in .lab-dirsignin/ of this folder.
set -eu
cd "$(dirname "$0")/../.."
LAB=${LAB:-.lab-dirsignin}
KC=mydm-dirsignin-kc
pod() { MSYS_NO_PATHCONV=1 wsl.exe -d "${MYDM_WSL:-podman-machine-default}" -u root -- podman "$@"; }

certs() (  # a subshell: its exports (MSYS_NO_PATHCONV) must not reach the curl checks
  # A throwaway CA and a certificate for keycloak.lab (30 days); Git's openssl needs its own config.
  [ -f "$LAB/kc.pem" ] && return 0
  printf '[req]\ndistinguished_name=dn\n[dn]\n' > "$LAB/min.cnf"
  printf 'subjectAltName=DNS:keycloak.lab\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' > "$LAB/ext.cnf"
  OPENSSL_CONF="$(cygpath -m "$PWD/$LAB/min.cnf" 2>/dev/null || echo "$PWD/$LAB/min.cnf")"
  export OPENSSL_CONF MSYS_NO_PATHCONV=1
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj "/CN=MyDM lab Keycloak CA" \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=keyCertSign,cRLSign -keyout "$LAB/ca.key" -out "$LAB/ca.pem"
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=keycloak.lab" -keyout "$LAB/kc.key" -out "$LAB/kc.csr"
  openssl x509 -req -in "$LAB/kc.csr" -CA "$LAB/ca.pem" -CAkey "$LAB/ca.key" -CAcreateserial -days 30 \
    -extfile "$LAB/ext.cnf" -out "$LAB/kc.pem"
  chmod 644 "$LAB/kc.key"
)

case "${1:-}" in
build|logs) exec sh server/deploy/lab.sh "$1" dirsignin ;;
up)
  mkdir -p "$LAB/content"
  certs
  [ -f "$LAB/kc-admin.txt" ] || head -c 18 /dev/urandom | base64 | tr '+/' 'xy' > "$LAB/kc-admin.txt"
  WIN_LAB=$(cd "$LAB" && pwd -W 2>/dev/null || pwd)
  MNT=$(printf '%s' "$WIN_LAB" | sed -E 's#^([A-Za-z]):#/mnt/\L\1#')
  pod rm -f "$KC" >/dev/null 2>&1 || true
  pod run -d --name "$KC" -p 18473:8443 -v "$MNT:/certs:ro,z" -e KC_BOOTSTRAP_ADMIN_USERNAME=admin \
    -e "KC_BOOTSTRAP_ADMIN_PASSWORD=$(cat "$LAB/kc-admin.txt")" quay.io/keycloak/keycloak:26.4 start-dev \
    --https-port=8443 --https-certificate-file=/certs/kc.pem --https-certificate-key-file=/certs/kc.key \
    --hostname=https://keycloak.lab:18473 --http-enabled=false >/dev/null
  LAB=$LAB sh server/deploy/lab.sh up dirsignin
  for _ in $(seq 90); do curl -fsSk -o /dev/null https://127.0.0.1:18473/realms/master && break; sleep 2; done
  echo "up: API http://127.0.0.1:19380, device http://127.0.0.1:19381, Keycloak https://keycloak.lab:18473"
  ;;
fedora-up)
  # A Fedora device with systemd and sshd (lab-dirsignin-fedora.Containerfile), SSH on 127.0.0.1:2224.
  mkdir -p "$LAB/fedora"
  cp server/deploy/lab-dirsignin-fedora.Containerfile "$LAB/fedora/Containerfile"
  cp ../mydm/.lab/vm_ed25519.pub "$LAB/fedora/vm_ed25519.pub"
  CTX=$(cd "$LAB/fedora" && pwd -W 2>/dev/null || pwd)
  CTX=$(printf '%s' "$CTX" | sed -E 's#^([A-Za-z]):#/mnt/\L\1#')
  pod build -q -t mydm-dirsignin-fedora "$CTX" >/dev/null
  pod rm -f mydm-dirsignin-fedora >/dev/null 2>&1 || true
  # Privileged: Himmelblau's units use mount namespaces (BindPaths, TemporaryFileSystem), which an
  # unprivileged container refuses (226/NAMESPACE); a real machine has them.
  pod run -d --name mydm-dirsignin-fedora --systemd=always --privileged --hostname fedora-lab -p 2224:22 mydm-dirsignin-fedora >/dev/null
  for _ in $(seq 30); do ssh -p 2224 -i ../mydm/.lab/vm_ed25519 -o BatchMode=yes -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR lab@127.0.0.1 true 2>/dev/null && break; sleep 2; done
  echo "fedora: ssh -p 2224 lab@127.0.0.1"
  ;;
fedora-down)
  pod rm -f mydm-dirsignin-fedora >/dev/null 2>&1 || true
  pod rmi -f mydm-dirsignin-fedora registry.fedoraproject.org/fedora:45 >/dev/null 2>&1 || true
  echo "fedora down"
  ;;
down|drop)
  LAB=$LAB sh server/deploy/lab.sh "$1" dirsignin
  pod rm -f "$KC" >/dev/null 2>&1 || true
  echo "down"
  ;;
*) echo "usage: $0 build|up|down|drop|fedora-up|fedora-down" >&2; exit 2 ;;
esac
