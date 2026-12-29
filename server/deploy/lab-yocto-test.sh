#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Yocto Project lab run (yocto/README.md): the agent built into a poky image, booted in QEMU,
# against the lab server (the mydm-lab container on 8080/8443).
#   sh server/deploy/lab-yocto-test.sh build   static agent + mydm-image-minimal (kas, in podman)
#   sh server/deploy/lab-yocto-test.sh test    boot in QEMU, provision, policy, drift, commands,
#                                              reboot, unenroll; stops QEMU at the end
#   sh server/deploy/lab-yocto-test.sh clean   remove the build volume, caches and containers
# Everything runs in podman inside the Podman WSL machine (AGENTS.md dev machine notes). The
# build directory is the podman volume mydm-yocto; downloads and shared state go to
# $YOCTO_CACHE (default F:\Development\mydm-yocto-cache). One heavy job at a time: the build
# uses 4 threads (yocto/kas/lab.yml) at nice 10. QEMU's guest reaches the host's 8443 as
# 10.0.2.2, which the lab server's certificate names.
set -u
what=${1:-test}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
API=${API:-http://127.0.0.1:8080/api/v1}
LAB=${LAB:-/f/Development/mydm/.lab}
KAS_IMAGE=${KAS_IMAGE:-ghcr.io/siemens/kas/kas:latest}
VOLUME=mydm-yocto
QEMU=mydm-yocto-qemu
SSH_PORT=${SSH_PORT:-2222}
VERSION=${MDM_AGENT_VERSION:-$(cd "$ROOT" && sh scripts/server-version.sh)}
VERSION=${VERSION%%+*} # devices show the date alone

to_wsl() { d=$(printf %s "$1" | cut -c2 | tr 'A-Z' 'a-z'); echo "/mnt/$d$(printf %s "$1" | cut -c3-)"; }
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*)
    w() { MSYS_NO_PATHCONV=1 wsl.exe -d podman-machine-default -u root -- "$@"; }
    ROOT_IN=$(to_wsl "$ROOT")
    CACHE=${YOCTO_CACHE:-/f/Development/mydm-yocto-cache}
    CACHE_IN=$(to_wsl "$CACHE") ;;
  *) w() { "$@"; }; ROOT_IN=$ROOT; CACHE=${YOCTO_CACHE:-$ROOT/../mydm-yocto-cache}; CACHE_IN=$CACHE ;;
esac
BIN="mydm-agent-$VERSION-linux-x86_64"
# kas runs bitbake as the user builder; 1000 owns the WSL mounts of the Windows drives.
kas() {
  w nice -n 10 podman run --rm --user root --network host -v "$VOLUME:/work" -v "$CACHE_IN:/cache" \
    -e USER_ID=1000 -e GROUP_ID=1000 -e KAS_WORK_DIR=/work -e KAS_BUILD_DIR=/work/build \
    -e DL_DIR=/cache/downloads -e SSTATE_DIR=/cache/sstate \
    -e MDM_AGENT_VERSION="$VERSION" -e MDM_AGENT_SHA256="${SHA:-}" "$@"
}
KASFILES=/work/mydm/yocto/kas/mydm-qemux86-64.yml:/work/mydm/yocto/kas/lab.yml

build() {
  if [ ! -f "$ROOT/agent/dist/$BIN" ] || [ -n "${REBUILD_AGENT:-}" ]; then
    MDM_AGENT_TARGET_VOLUME=${MDM_AGENT_TARGET_VOLUME:-mydm-yocto-agent-target} MDM_AGENT_VERSION=$VERSION sh "$ROOT/agent/packaging/build.sh" linux || exit 1
  fi
  SHA=$(sha256sum "$ROOT/agent/dist/$BIN" | cut -d' ' -f1)
  echo "agent $BIN sha256 $SHA"
  mkdir -p "$CACHE"
  w podman volume exists "$VOLUME" || w podman volume create "$VOLUME" >/dev/null
  # The layer as a small git repository of its own in the volume (the worktree's .git points
  # at a Windows path that git in the container can't follow), with the agent binary beside it.
  w podman run --rm --user root -v "$VOLUME:/work" -v "$ROOT_IN:/src:ro" --entrypoint sh "$KAS_IMAGE" -c "
    set -e
    rm -rf /work/mydm && mkdir -p /work/mydm/agent/dist
    cp -r /src/yocto /work/mydm/ && cp /src/agent/dist/$BIN /work/mydm/agent/dist/
    cd /work/mydm && git init -q && git add yocto && git -c user.name=lab -c user.email=lab@localhost commit -qm 'meta-mydm lab copy'
    chown -R 1000:1000 /work" || exit 1
  SHA=$SHA kas "$KAS_IMAGE" build "$KASFILES"
}

pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
dev_sh() { ssh -p "$SSH_PORT" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 root@127.0.0.1 "$@"; }
api() { curl -s -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' "$@"; }
json() { python3 -c "import sys,json; d=json.load(sys.stdin); print($1)"; }
wait_ssh() { for i in $(seq 1 ${1:-90}); do dev_sh true 2>/dev/null && return 0; sleep 4; done; return 1; }
cmd_status() { api "$API/devices/$dev/commands" | python3 -c "import sys,json; d=json.load(sys.stdin); d=d.get('items',d) if isinstance(d,dict) else d; c=[x for x in d if x['type']=='$1']; print(c[0]['status'] if c else 'none')"; }

# Sync until the command is acknowledged (a sync run by hand may meet the service's round).
cmd_show() { api "$API/devices/$dev/commands" | python3 -c "import sys,json; d=json.load(sys.stdin); d=d.get('items',d) if isinstance(d,dict) else d; print([x for x in d if x['type']=='$1'][:1])"; }
cmd_wait() {
  for i in $(seq 1 20); do
    dev_sh 'mydm-agent sync' >/dev/null 2>&1
    st=$(cmd_status "$1")
    [ "$st" = done ] && return 0
    [ "$st" = failed ] && return 1
    sleep 3
  done
  return 1
}

stop_qemu() { w podman rm -f "$QEMU" >/dev/null 2>&1; }

test_run() {
  ADMIN=$(cat "$LAB/admin.txt")
  PIN=$(tr -d '\r\n ' < "$LAB/ca_sha256.txt")
  stop_qemu
  kvm=; w test -w /dev/kvm && kvm="--device /dev/kvm"
  # `snapshot`: every run starts from the built image (writes are dropped when QEMU exits,
  # not at a guest reboot). runqemu still parses the layers (`bitbake -e`), so it needs the agent version the image was
  # built with (otherwise the recipe's binary isn't found); it forwards the host's 2222 to the guest's SSH (slirp, the guest sees the host as 10.0.2.2).
  w podman run -d -t --user root --name "$QEMU" --network host $kvm -v "$VOLUME:/work" -e USER_ID=1000 -e GROUP_ID=1000 \
    -e KAS_WORK_DIR=/work -e KAS_BUILD_DIR=/work/build -e MDM_AGENT_VERSION="$VERSION" "$KAS_IMAGE" \
    shell "$KASFILES" -c "runqemu /work/build/tmp/deploy/images/qemux86-64/mydm-image-minimal-qemux86-64.rootfs.qemuboot.conf nographic slirp snapshot ${kvm:+kvm} qemuparams='-m 512'" >/dev/null || { echo "FAIL: QEMU did not start"; exit 1; }
  wait_ssh 120 || { echo "FAIL: no SSH into the guest"; w podman logs --tail 40 "$QEMU"; stop_qemu; exit 1; }
  echo "== guest: $(dev_sh '. /etc/os-release; echo $PRETTY_NAME; uname -m')"
  # A factory-fresh state (images booted by earlier runs without `snapshot` kept theirs).
  dev_sh '/etc/init.d/mydm-agent stop >/dev/null; rm -rf /var/lib/mdm/* /etc/sysctl.d/90-mydm-* /var/log/mydm-agent.log; /etc/init.d/mydm-agent start >/dev/null; sleep 3'

  dev_sh 'cat /usr/lib/mdm/built-in' | grep -q build_system=yocto && ok "agent built into the image (marker)" || bad "no built-in marker"
  dev_sh '/etc/init.d/mydm-agent status' | grep -q "is running" && ok "SysV init service running" || bad "service not running"
  dev_sh 'grep -q "no enrollment file" /var/log/mydm-agent.log' && ok "provisioning waits without an enrollment file" || bad "provisioning log missing"

  # Group, policy, one-time token for this run.
  gid=$(api "$API/device-groups" | json "next((g['id'] for g in d if g['name']=='Yocto lab'), '')")
  [ -n "$gid" ] || gid=$(api -d '{"name":"Yocto lab"}' "$API/device-groups" | json "d['id']")
  pid=$(api "$API/policies" | json "next((p['id'] for p in d if p['name']=='Yocto lab baseline'), '')")
  [ -n "$pid" ] || pid=$(api -d '{"name":"Yocto lab baseline"}' "$API/policies" | json "d['id']")
  ver=$(api -d '{"settings":[{"type":"linux.sysctl@1","id":"hardening","value":{"values":{"kernel.kptr_restrict":2,"net.ipv4.conf.all.log_martians":1}}},{"type":"mdm.agent_config@1","value":{"poll_interval_secs":60}}]}' "$API/policies/$pid/versions" | json "d['version']")
  api -X PUT -d "{\"assignments\":[{\"policy_id\":\"$pid\",\"version\":$ver,\"priority\":10}]}" "$API/device-groups/$gid/policies" | grep -q revision || bad "policy assignment"
  tok=$(api -d "{\"platform\":\"linux\",\"device_group_id\":\"$gid\",\"max_uses\":1,\"ttl_hours\":2,\"description\":\"Yocto lab run\"}" "$API/enrollment-tokens")
  token=$(echo "$tok" | json "d['token']")
  tok_id=$(echo "$tok" | json "d['enrollment_token']['id']")

  # Provisioning file in the state directory, then a service restart (starts mydm-provision).
  printf 'server=https://10.0.2.2:8443\ntoken=%s\nca_sha256=%s\n' "$token" "$PIN" | dev_sh 'umask 077; cat > /var/lib/mdm/enroll.conf'
  dev_sh '/etc/init.d/mydm-agent restart' >/dev/null
  for i in $(seq 1 30); do dev_sh 'test -e /var/lib/mdm/provisioned' && break; sleep 3; done
  dev_sh 'test -e /var/lib/mdm/provisioned && test -e /var/lib/mdm/state.json' && ok "enrolled from the provisioning file" || { bad "provisioning did not enroll"; dev_sh 'tail -20 /var/log/mydm-agent.log'; }
  dev_sh 'test ! -e /var/lib/mdm/enroll.conf' && ok "enrollment file (token) deleted" || bad "enrollment file left behind"
  dev=$(dev_sh 'mydm-agent status' | sed -n 's/^device: *//p' | tr -d '\r')
  dev_sh 'mydm-agent status' | grep -q "login:        certificate" && ok "certificate login ($dev)" || bad "no device certificate"

  dev_sh 'mydm-agent sync' >/dev/null 2>&1
  [ "$(dev_sh 'cat /proc/sys/kernel/kptr_restrict' | tr -d '\r')" = 2 ] && ok "linux.sysctl@1 applied" || bad "sysctl not applied"
  api "$API/devices/$dev/reports" | grep -q "linux.sysctl@1" && ok "compliance report received" || bad "no compliance report"
  dev_sh 'echo 0 > /proc/sys/kernel/kptr_restrict; mydm-agent sync' >/dev/null 2>&1
  [ "$(dev_sh 'cat /proc/sys/kernel/kptr_restrict' | tr -d '\r')" = 2 ] && ok "drift put back" || bad "drift not corrected"

  inv=$(api "$API/devices/$dev/inventory")
  echo "$inv" | python3 -c "import sys,json; s=json.load(sys.stdin)['sections']; sys.exit(0 if s['os']['data'].get('distribution')=='poky' else 1)" && ok "inventory: distribution poky" || bad "os inventory"
  if echo "$inv" | python3 -c "import sys,json; s=json.load(sys.stdin)['sections']; sys.exit(0 if 'image' in s else 1)"; then
    echo "$inv" | python3 -c "import sys,json; d=json.load(sys.stdin)['sections']['image']['data']; sys.exit(0 if d['agent_built_in'] and d['build_system']=='yocto' and d['distro']=='poky' and any(l['name']=='meta-mydm' for l in d['layers']) else 1)" && ok "inventory: image section (build, layers)" || bad "image section incomplete"
  else
    ok "older server: image section ignored, agent unaffected"
  fi
  dev_sh 'mydm-agent update' 2>&1 | grep -qi "error" && bad "update check failed" || ok "no self-update on an image (flavour image-x86_64)"

  api -d '{"type":"message","params":{"title":"Lab","body":"Hello from the Yocto lab run"}}' "$API/devices/$dev/commands" >/dev/null
  cmd_wait message && ok "message command" || bad "message command: $(cmd_status message)"

  # Reboot: acknowledged, restarts a minute later; the service and enrollment come back.
  api -d '{"type":"reboot"}' "$API/devices/$dev/commands" >/dev/null
  cmd_wait reboot && ok "reboot acknowledged" || { bad "reboot command: $(cmd_show reboot)"; }
  for i in $(seq 1 45); do dev_sh true 2>/dev/null || break; sleep 4; done
  if wait_ssh 120; then
    dev_sh '/etc/init.d/mydm-agent status' | grep -q "is running" && dev_sh 'mydm-agent sync' >/dev/null 2>&1 &&
      ok "rebooted; service back and syncing" || bad "service not back after the reboot"
  else
    bad "guest did not come back after the reboot"
  fi

  # Unenroll: the agent stays in the image, idle, and doesn't enroll itself again.
  api -d '{"type":"unenroll"}' "$API/devices/$dev/commands" >/dev/null
  cmd_wait unenroll || bad "unenroll command: $(cmd_status unenroll)"
  sleep 3
  dev_sh 'test ! -e /var/lib/mdm/state.json && test -x /usr/bin/mydm-agent && test -e /var/lib/mdm/provisioned' &&
    ok "unenrolled; agent kept in the image" || bad "unenroll state"
  [ "$(dev_sh 'cat /proc/sys/kernel/kptr_restrict' | tr -d '\r')" != 2 ] && ok "sysctl undone on unenroll" || bad "sysctl left after unenroll"
  dev_sh '/etc/init.d/mydm-agent restart >/dev/null; sleep 5; grep -c "already provisioned" /var/log/mydm-agent.log' | grep -q '^[1-9]' &&
    dev_sh 'mydm-agent status' | grep -q "not enrolled" && ok "no automatic re-enrollment after unenroll" || bad "re-enrollment check"

  api -X DELETE "$API/enrollment-tokens/$tok_id" >/dev/null
  dev_sh 'poweroff' >/dev/null 2>&1
  sleep 5
  stop_qemu
  echo "== $pass passed, $fail failed"
  [ "$fail" -eq 0 ]
}

case "$what" in
  build) build ;;
  test) test_run ;;
  clean)
    stop_qemu
    w podman volume rm -f "$VOLUME"
    rm -rf "$CACHE" ;;
  *) echo "usage: lab-yocto-test.sh build | test | clean" >&2; exit 2 ;;
esac
