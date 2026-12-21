#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Deploy the MDM as containers and test it end to end (PLAN.md, "Server deployment (Docker)"):
#
#   sh deploy/container-test.sh            build, deploy, bootstrap, test with agent containers
#   sh deploy/container-test.sh down       remove the test deployment (keeps nothing)
#
# Production-like: the one mdm image (supervisor, api, device, broker, console) and PostgreSQL 17 on
# their own network, TLS with client certificates on 8443 and MQTT on 8883, signing keys under a KEK,
# an offline trust root and root CA kept outside (in .lab/container, git-ignored). Linux agents run
# as systemd containers (Debian 12 and Rocky 9) on the same network and enroll by the console's
# one-liner. Only the admin API is published, on 127.0.0.1:18080.
# One heavy workload at a time (AGENTS.md): stop lab VMs and the emulator first.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
C="$ROOT/.lab/container"
NET=mdmtest
API=http://127.0.0.1:18080
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*)
    drive=$(printf %s "$ROOT" | cut -c2 | tr 'A-Z' 'a-z'); ROOT_IN="/mnt/$drive$(printf %s "$ROOT" | cut -c3-)"
    pm() { MSYS_NO_PATHCONV=1 wsl.exe -d podman-machine-default -u root -- podman "$@"; } ;;
  *) ROOT_IN=$ROOT; pm() { podman "$@"; } ;;
esac

down() {
  pm rm -f mdmtest-deb mdmtest-rocky mdmtest-mdm mdmtest-db >/dev/null 2>&1
  pm volume rm -f mdmtest-pgdata mdmtest-data >/dev/null 2>&1
  pm network rm -f "$NET" >/dev/null 2>&1
}
if [ "${1:-}" = down ]; then down; rm -rf "$C"; echo "removed"; exit 0; fi

echo "== build the mdm image and the agent test images"
pm build -q -f "$ROOT_IN/deploy/Containerfile" -t mydm/mdm:dev "$ROOT_IN" >/dev/null || { echo "image build failed"; exit 1; }
pm build -q -f "$ROOT_IN/agent/packaging/systemd-test.Containerfile" -t mydm/systemd-debian "$ROOT_IN/agent/packaging" >/dev/null
pm build -q -f "$ROOT_IN/agent/packaging/systemd-rocky.Containerfile" -t mydm/systemd-rocky "$ROOT_IN/agent/packaging" >/dev/null

echo "== deploy (fresh)"
down
mkdir -p "$C"
rand() { head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n'; }
printf 'kek-1:%s' "$(rand)" > "$C/kek.txt"
rand > "$C/admin.txt"
rand > "$C/dbpass.txt"
ADMIN=$(cat "$C/admin.txt")
pm network create "$NET" >/dev/null
pm run -d --name mdmtest-db --network "$NET" --network-alias db -v mdmtest-pgdata:/var/lib/postgresql/data \
  -e POSTGRES_USER=mdm -e POSTGRES_PASSWORD="$(cat "$C/dbpass.txt")" -e POSTGRES_DB=mdm docker.io/library/postgres:17 >/dev/null
for i in $(seq 1 30); do pm exec mdmtest-db pg_isready -U mdm >/dev/null 2>&1 && break; sleep 2; done
run_mdm() {
  pm rm -f mdmtest-mdm >/dev/null 2>&1
  pm run -d --name mdmtest-mdm --network "$NET" --network-alias mdm -p 127.0.0.1:18080:8080 -v mdmtest-data:/var/lib/mdm \
    -e MDM_DATABASE_URL="postgres://mdm:$(cat "$C/dbpass.txt")@db:5432/mdm" -e MDM_KEK="$(cat "$C/kek.txt")" \
    -e MDM_ADMIN_TOKENS="$ADMIN" -e MDM_PUBLIC_URL=https://mdm:8443 -e MDM_BOOTSTRAP_URL=http://mdm:8081 \
    -e MDM_TLS_NAMES=mdm,localhost -e MDM_DEVICE_TLS_LISTEN=0.0.0.0:8443 "$@" mydm/mdm:dev >/dev/null
  for i in $(seq 1 60); do curl -fs "$API/api/versions" >/dev/null 2>&1 && return 0; sleep 2; done
  return 1
}
run_mdm || { bad "mdm container did not come up"; pm logs --tail 30 mdmtest-mdm; exit 1; }
ok "mdm container up (supervisor, api, device, broker)"

echo "== bootstrap signing and PKI (offline keys stay in .lab/container)"
API="$API" ADMIN="$ADMIN" LAB="$C" KEYTOOL="$ROOT/server/target/debug/mdm-keytool" sh "$ROOT/server/deploy/lab-setup.sh" >/dev/null &&
  ok "trust root, key manifest, policy/command keys, root CA and intermediates" || bad "bootstrap"
# The server TLS certificate is issued at start from the server TLS CA, and one-liners carry the root pin.
run_mdm -e MDM_CA_SHA256="$(cat "$C/ca_sha256.txt")" || { bad "restart"; exit 1; }
pm exec mdmtest-mdm curl -fs http://127.0.0.1:8090/healthz >/dev/null && ok "supervisor healthy after restart" || bad "supervisor health"
pm logs mdmtest-mdm 2>&1 | grep -q "MQTT over TLS" && ok "broker listening with TLS" || bad "broker not listening"

api() { curl -s -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' "$@"; }
json() { python3 -c "import sys,json; d=json.load(sys.stdin); print($1)"; }
for f in "deb mydm-agent-0.1.0-linux-x86_64.deb" "rpm mydm-agent-0.1.0-linux-x86_64.rpm"; do
  set -- $f
  curl -s -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/octet-stream' --data-binary "@$ROOT/agent/dist/$2" \
    "$API/api/v1/agent-releases/desktop?package=$1&arch=x86_64&version=0.1.0" | grep -q '"is_current":true' && ok "uploaded $1 package" || bad "upload $1"
done
gid=$(api -d '{"name":"Container lab"}' "$API/api/v1/device-groups" | json "d['id']")
pid=$(api -d '{"name":"Container baseline"}' "$API/api/v1/policies" | json "d['id']")
api -d '{"settings":[{"type":"desktop.password@1","value":{"min_length":12,"complexity":true}},{"type":"mdm.agent_config@1","value":{"poll_interval_secs":300}}]}' "$API/api/v1/policies/$pid/versions" >/dev/null
api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":1,\"priority\":10}]}" "$API/api/v1/device-groups/$gid/policies" | grep -q revision &&
  ok "policy published and assigned (signed group manifest)" || bad "policy assignment"

for agent in deb rocky; do
  ctr="mdmtest-$agent"
  image=mydm/systemd-debian; [ "$agent" = rocky ] && image=mydm/systemd-rocky
  echo "== agent container $ctr"
  pm run -d --name "$ctr" --hostname "$ctr" --network "$NET" --systemd=always "$image" >/dev/null
  sleep 3
  cmd=$(api -d "{\"platform\":\"linux\",\"device_group_id\":\"$gid\"}" "$API/api/v1/enrollment/one-liners" | json "d['commands']['linux_bash']" | sed 's/sudo //')
  if pm exec "$ctr" sh -c "$cmd" 2>&1 | tee "/tmp/mdmtest-$agent.log" | grep -q "mydm: enrolled"; then
    ok "$agent: one-line install ($(grep -o 'package [a-z]*-x86_64 verified' "/tmp/mdmtest-$agent.log"))"
  else
    bad "$agent: one-line install"; tail -5 "/tmp/mdmtest-$agent.log"; continue
  fi
  [ "$(pm exec "$ctr" systemctl is-active mydm-agent)" = active ] && ok "$agent: service running" || bad "$agent: service"
  dev=$(pm exec "$ctr" mydm-agent status | sed -n 's/^device: *//p' | tr -d '\r')
  pm exec "$ctr" mydm-agent status | grep -q "login:        certificate" && ok "$agent: certificate login" || bad "$agent: no certificate"
  pm exec "$ctr" mydm-agent sync >/dev/null 2>&1
  pm exec "$ctr" grep -q "minlen = 12" /etc/security/pwquality.conf.d/90-mydm.conf && ok "$agent: policy applied" || bad "$agent: policy"
  # Push: a command reaches the running service over MQTT within seconds (give the service a
  # moment to pick up the new enrollment and connect).
  sleep 10
  cid=$(api -d '{"type":"sync"}' "$API/api/v1/devices/$dev/commands" | json "d['id']")
  st=""
  for i in $(seq 1 20); do
    st=$(api "$API/api/v1/devices/$dev/commands" | json "next((c['status'] for c in (d['items'] if isinstance(d, dict) else d) if c['id']=='$cid'), '')")
    [ "$st" = done ] && break; sleep 0.5
  done
  [ "$st" = done ] && ok "$agent: command pushed and acknowledged in under $((i / 2 + 1)) s" || bad "$agent: command not acknowledged ($st)"
  api -d '{"type":"unenroll"}' "$API/api/v1/devices/$dev/commands" >/dev/null
  for i in $(seq 1 20); do pm exec "$ctr" test -e /var/lib/mdm/state.json || break; sleep 1; done
  pm exec "$ctr" sh -c 'test ! -e /var/lib/mdm/state.json && test ! -e /etc/security/pwquality.conf.d/90-mydm.conf' &&
    ok "$agent: unenrolled by push; settings undone" || bad "$agent: unenroll"
  pm rm -f "$ctr" >/dev/null
done

api "$API/api/v1/audit?limit=5" | json "d['chain_ok']" | grep -q True && ok "audit hash chain verifies" || bad "audit chain"
echo "== $pass passed, $fail failed. The deployment stays up: console at $API (token in .lab/container/admin.txt); remove it with: sh deploy/container-test.sh down"
[ "$fail" -eq 0 ]
