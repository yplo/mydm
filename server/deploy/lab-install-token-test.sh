#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab: check that the Linux one-liner keeps the enrollment token out of every argument list and out
# of sudo's log. Runs /mdm/install.sh (from this checkout) in a Debian container with a stand-in
# agent that records how it was started, the way the console's one-liner runs it:
#   printf '%s\n' <token> | sudo sh /tmp/mdm-install.sh ... --token-stdin
#
#   sh server/deploy/lab-install-token-test.sh        (Podman; Git Bash on Windows uses the WSL machine)
set -eu
if [ "${1:-}" = --inside ]; then
apt-get update -qq >/dev/null && apt-get install -y -qq curl sudo procps >/dev/null 2>&1
mkdir -p /run/systemd/system /srv/mdm/agent
echo "Defaults logfile=/var/log/sudo.log" > /etc/sudoers.d/log
# Stand-in agent: records its arguments, the token file it was given and the process list.
cat > /tmp/agent <<"A"
#!/bin/sh
case "$1" in
  --help|help) echo "enroll --token-file"; exit 0 ;;
  install-service) exit 0 ;;
  enroll)
    [ "${2:-}" = --help ] && { echo "  --token-file <TOKEN_FILE>"; exit 0; }
    echo "$*" > /tmp/agent-args
    while [ $# -gt 0 ]; do [ "$1" = --token-file ] && { cat "$2" > /tmp/agent-token; stat -c %a "$2" > /tmp/agent-token-mode; }; shift; done
    ps -eo args > /tmp/ps-during ;;
esac
A
sha=$(sha256sum /tmp/agent | cut -d" " -f1)
cp /tmp/agent /srv/mdm/agent/$sha
sed "s|^MDM_PACKAGES=\"\"|MDM_PACKAGES=\"static-x86_64=$sha\"|" /src/server/crates/mdm-core/scripts/install.sh > /tmp/mdm-install.sh
TOKEN=mdmenr_secret0123456789abcdef
printf "%s\n" $TOKEN | sudo sh /tmp/mdm-install.sh --from file:///srv --server https://mdm.example --token-stdin --desktop no
fail=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }
check "agent got --token-file"          "grep -q -- --token-file /tmp/agent-args"
check "token not in the agent arguments" "! grep -q $TOKEN /tmp/agent-args"
check "token file holds the token"      "[ \"\$(cat /tmp/agent-token)\" = $TOKEN ]"
check "token file is root-only (600)"   "[ \"\$(cat /tmp/agent-token-mode)\" = 600 ]"
check "token not in the process list"   "! grep -q $TOKEN /tmp/ps-during"
check "token not in sudo log"           "! grep -q $TOKEN /var/log/sudo.log"
check "sudo log has the command"        "grep -q token-stdin /var/log/sudo.log"
check "token not in the enroll log"     "! grep -q $TOKEN /var/log/mydm/enroll.log"
check "temporary token file removed"    "! ls /tmp/tmp.*/token 2>/dev/null"
exit $fail
fi
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*)
    drive=$(printf %s "$ROOT" | cut -c2 | tr 'A-Z' 'a-z')
    ROOT_IN="/mnt/$drive$(printf %s "$ROOT" | cut -c3-)"
    pod() { MSYS_NO_PATHCONV=1 wsl.exe -d podman-machine-default -u root -- podman "$@"; } ;;
  *) ROOT_IN=$ROOT; pod() { podman "$@"; } ;;
esac
pod run --rm -v "$ROOT_IN:/src:ro" docker.io/library/debian:13 sh /src/server/deploy/lab-install-token-test.sh --inside
