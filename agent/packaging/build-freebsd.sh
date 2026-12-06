#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Build the FreeBSD agent package on FreeBSD (docs/design/freebsd-agent.md):
#   dist/mydm-agent-<version>-freebsd-<arch>.pkg   pkg(8) package: /usr/local/sbin/mydm-agent,
#                                                  the rc.d service mydm_agent, licence texts
# Run from the repository root on a FreeBSD machine with Rust (pkg install rust) or set AGENT to a
# binary built elsewhere. The package's post-install runs `mydm-agent install-service`, which
# writes /usr/local/etc/rc.d/mydm_agent, sets mydm_agent_enable=YES and tries to (re)start it (pkg kills what its scripts leave running, so install.sh and the self-update start it afterwards); its
# pre-deinstall runs `uninstall-service`. ABI defaults to this machine's (pkg config abi), so build
# on the oldest FreeBSD release the package is for.
set -eu
SRC=${SRC:-$(pwd)}
OUT=${OUT:-$SRC/agent/dist}
[ "$(uname -s)" = FreeBSD ] || { echo "build-freebsd.sh: run on FreeBSD (pkg create)" >&2; exit 1; }
case "$(uname -m)" in
  amd64) ARCH=x86_64 ;;
  arm64) ARCH=aarch64 ;;
  *) echo "build-freebsd.sh: unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac
VERSION=${MDM_AGENT_VERSION:-$(sed -n 's/^version = "\(.*\)"/\1/p' "$SRC/server/Cargo.toml" | head -1)}
ABI=${ABI:-$(pkg config abi)}
if [ -z "${AGENT:-}" ]; then
  (cd "$SRC/server" && CARGO_PROFILE_RELEASE_STRIP=symbols cargo build --release -j "${MDM_BUILD_JOBS:-4}" -p mdm-agent)
  AGENT=${CARGO_TARGET_DIR:-$SRC/server/target}/release/mdm-agent
fi
mkdir -p "$OUT"
LEGAL="LICENSE LICENSE.GPL-3.0 NOTICE"

STAGE=$(mktemp -d)
META=$(mktemp -d)
trap 'rm -rf "$STAGE" "$META"' EXIT
install -d "$STAGE/usr/local/sbin" "$STAGE/usr/local/share/doc/mydm-agent"
install -m 0755 "$AGENT" "$STAGE/usr/local/sbin/mydm-agent"
: > "$META/plist"
echo "sbin/mydm-agent" >> "$META/plist"
# newsyslog rolls the service log at 10 MB, three copies kept (daemon -H reopens it on SIGHUP).
install -d "$STAGE/usr/local/etc/newsyslog.conf.d"
printf '%s
' '/var/log/mydm/agent.log  root:wheel  600  3  10240  *  J  /var/run/mydm_agent.pid'   > "$STAGE/usr/local/etc/newsyslog.conf.d/mydm-agent.conf"
echo "etc/newsyslog.conf.d/mydm-agent.conf" >> "$META/plist"
for f in $LEGAL; do
  install -m 0644 "$SRC/$f" "$STAGE/usr/local/share/doc/mydm-agent/$f"
  echo "share/doc/mydm-agent/$f" >> "$META/plist"
done

cat > "$META/+MANIFEST" <<EOF
name: mydm-agent
origin: sysutils/mydm-agent
version: "$VERSION"
comment: "MyDM device management agent"
desc: "Enrolls the device with a MyDM server, applies signed policies and runs signed commands. Runs as the rc.d service mydm_agent."
maintainer: "MyDM contributors"
www: "https://github.com/yplo/mydm"
prefix: /usr/local
abi: "$ABI"
licenselogic: single
licenses: [LGPL3]
categories: [sysutils]
scripts: {
  post-install: "/usr/local/sbin/mydm-agent install-service || true",
  pre-deinstall: "/usr/local/sbin/mydm-agent uninstall-service || true"
}
EOF

pkg create -M "$META/+MANIFEST" -p "$META/plist" -r "$STAGE" -o "$META"
mv "$META"/mydm-agent-"$VERSION".pkg "$OUT/mydm-agent-$VERSION-freebsd-$ARCH.pkg"
echo "$OUT/mydm-agent-$VERSION-freebsd-$ARCH.pkg"
