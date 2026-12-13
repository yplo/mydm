#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab run: a real agent enrolls and syncs on port 443 through Nginx Proxy Manager
# (docs/REVERSE-PROXY.md). Everything runs in containers on the Podman machine's host network.
#
#   sh server/deploy/lab.sh build device443      # the server, once
#   sh server/deploy/lab-proxy443-test.sh build  # the agent, into the same target volume
#   sh server/deploy/lab-proxy443-test.sh        # lab server, proxy, agent; then the checks
#   sh server/deploy/lab-proxy443-test.sh clean  # remove the proxy, the server and its database
set -eu
cd "$(dirname "$0")/../.."
WSL=${MYDM_WSL:-podman-machine-default}
LAB=.lab-device443
src=$( (pwd -W 2>/dev/null || pwd) | sed -E 's#^([A-Za-z]):#/mnt/\L\1#')
pod() { MSYS_NO_PATHCONV=1 wsl.exe -d "$WSL" -u root --exec podman "$@"; }
RUST=docker.io/library/rust:1-bookworm
NPM=${NPM_IMAGE:-docker.io/jc21/nginx-proxy-manager:latest}
case "${1:-run}" in
build)
  pod run --rm -v "$src:/src:ro" -v mydm-target-device443:/target -v mydm-cargo:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target -e "CARGO_BUILD_JOBS=${MDM_BUILD_JOBS:-4}" -w /src/server "$RUST" \
    nice -n 10 cargo build --locked -p mdm-agent
  exit ;;
clean)
  pod rm -f mydm-443-proxy >/dev/null 2>&1 || true
  sh server/deploy/lab.sh drop device443
  exit ;;
esac

failed=0
check() { if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "FAIL  $1: got '$2', expected '$3'"; failed=1; fi; }

mkdir -p "$LAB/proxy/certs" "$LAB/npm/data/nginx/proxy_host" "$LAB/npm/le"
[ -s "$LAB/proxy-key.txt" ] || head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$LAB/proxy-key.txt"
key=$(cat "$LAB/proxy-key.txt")
sh server/deploy/lab.sh up device443
sed 's/set \$server MyDM;/set $server 127.0.0.1;/; s/set \$port 8081;/set $port 19881;/' \
  deploy/nginx-proxy-manager/device.conf > "$LAB/proxy/device.conf"
printf 'proxy_set_header Mdm-Proxy-Key "%s";\nproxy_set_header Mdm-Client-Cert $ssl_client_escaped_cert;\n' "$key" > "$LAB/proxy/key.conf"
cat > "$LAB/npm/data/nginx/proxy_host/1.conf" <<'N'
server {
  set $forward_scheme http; set $server "127.0.0.1"; set $port 19881;
  listen 80; listen [::]:80;
  server_name dev.test mydm-device.dev.test;
  include /data/mydm/device.conf;
  location / { include conf.d/include/proxy.conf; }
}
N
# The server writes the certificate once its CA exists.
n=0; until [ -s "$LAB/proxy/certs/dev.test.crt" ]; do n=$((n + 1)); [ $n -lt 90 ] || break; sleep 1; done
check "MyDM wrote the proxy's certificate" "$([ -s "$LAB/proxy/certs/dev.test.key" ] && echo yes)" yes
pod rm -f mydm-443-proxy >/dev/null 2>&1 || true
pod run -d --name mydm-443-proxy --network host -v "$src/$LAB/npm/data:/data" -v "$src/$LAB/npm/le:/etc/letsencrypt" \
  -v "$src/$LAB/proxy:/data/mydm" "$NPM" >/dev/null
n=0; until pod exec mydm-443-proxy curl -sk -o /dev/null --resolve dev.test:443:127.0.0.1 https://dev.test/device/discovery; do
  n=$((n + 1)); [ $n -lt 60 ] || break; sleep 2
done

token() { curl -fsS -X POST -H "Authorization: Bearer $(cat "$LAB/admin.txt")" -H 'Content-Type: application/json' \
  -d '{"platform":"linux"}' http://127.0.0.1:19880/api/v1/enrollment-tokens | sed -n 's/.*"token":"\([^"]*\)".*/\1/p'; }
token > "$LAB/proxy-token.txt"
token > "$LAB/proxy-token2.txt"
cat > "$LAB/agent-run.sh" <<'A'
A=/target/debug/mdm-agent; D="--dir /tmp/agent"
$A $D enroll --server https://dev.test --token-file /lab/proxy-token.txt --ca-sha256 "$(cat /lab/ca_sha256.txt)" && echo RESULT enroll
$A $D sync && echo RESULT sync
$A $D sync && echo RESULT again
# One DNS name: only dev.test resolves, the address is mydm-device.dev.test.
getent hosts mydm-device.dev.test. || echo RESULT nodns
D="--dir /tmp/agent2"
$A $D enroll --server https://mydm-device.dev.test --token-file /lab/proxy-token2.txt --ca-sha256 "$(cat /lab/ca_sha256.txt)" && echo RESULT oneenroll
$A $D sync && echo RESULT onesync
c="curl -sk -o /dev/null -w %{http_code} --resolve dev.test:443:127.0.0.1"
echo "RESULT nocert $($c https://dev.test/device/v1/sync)"
echo "RESULT console $($c https://dev.test/api/v1/me)"
# A certificate this server never issued.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /tmp/k.pem -out /tmp/c.pem -subj /CN=x -days 2 2>/dev/null
echo "RESULT foreign $($c --cert /tmp/c.pem --key /tmp/k.pem https://dev.test/device/v1/sync)"
A
out=$(pod run --rm --network host --add-host dev.test:127.0.0.1 -v "$src/$LAB:/lab:ro" \
  -v mydm-target-device443:/target:ro "$RUST" sh /lab/agent-run.sh 2>&1 || true)
rm -f "$LAB/proxy-token.txt" "$LAB/proxy-token2.txt"
echo "$out" | grep -v '^RESULT' | tail -15
has() { echo "$out" | tr -d '\r' | sed -n "s/^RESULT $1 *//p" | head -1; }
got() { echo "$out" | grep -q "^RESULT $1" && echo yes || echo no; }
check "agent enrolls on 443 with the pinned root" "$(got enroll)" yes
check "agent syncs" "$(got sync)" yes
check "agent syncs again" "$(got again)" yes
check "the devices' name has no DNS record" "$(got nodns)" yes
check "agent enrolls with only the console's name in DNS" "$(got oneenroll)" yes
check "agent syncs with only the console's name in DNS" "$(got onesync)" yes
check "no certificate: quiet answer through the proxy" "$(has nocert)" 502
check "the console isn't on the devices' name" "$(has console)" 404
check "a certificate MyDM didn't issue" "$(has foreign)" 401
certs=$(pod exec mdm-db psql -U mdm -d mdm_device443_lab -tAc "SELECT count(*) FROM issued_certs WHERE device_id IS NOT NULL" | tr -d '\r')
check "the devices have certificates" "$([ "$certs" -ge 1 ] && echo yes)" yes
exit $failed
