#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Cross-build the FreeBSD agent packages on Linux, in a rust:1-bookworm container (CI and the dev PC):
#   dist/mydm-agent-<version>-freebsd-<arch>.pkg   for every architecture in ARCHES
#                                                  (default: x86_64 aarch64)
#   docker run --rm -v "$PWD:/src" rust:1-bookworm sh /src/agent/packaging/build-freebsd-cross.sh
#
# clang and lld build against the headers and libraries of FreeBSD 14.0's base system, the oldest
# release of the 14 series, so the binary runs on every later one: base.txz from FreeBSD's archive,
# checked against the SHA-256 below and kept in $SYSROOT_DIR. The package is for any FreeBSD release
# (ABI with a wildcard) of 14.0 and newer.
set -eu
SRC=${SRC:-/src}
OUT=${OUT:-$SRC/agent/dist}
ARCHES=$(echo "${ARCHES:-x86_64 aarch64}" | tr , " ")
RELEASE=14.0
SYSROOT_DIR=${SYSROOT_DIR:-/sysroot}
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-/target}
export CARGO_PROFILE_RELEASE_STRIP=${CARGO_PROFILE_RELEASE_STRIP:-symbols}

need=""
for c in clang:clang ld.lld:lld llvm-ar:llvm curl:curl xz:xz-utils python3:python3; do
  command -v "${c%%:*}" >/dev/null || need="$need ${c#*:}"
done
if [ -n "$need" ]; then
  apt-get update -qq && apt-get install -y -qq $need >/dev/null
fi

VERSION=${MDM_AGENT_VERSION:-$(sed -n 's/^version = "\(.*\)"/\1/p' "$SRC/server/Cargo.toml" | head -1)}
mkdir -p "$OUT" "$SYSROOT_DIR"
for a in $ARCHES; do
  case "$a" in
    x86_64) dir=amd64; cpu=amd64; sum=05a7c268aa4bdc5eb178f4611875acaaee5b210b7b57ecc2445345ac839b7cb8 ;;
    aarch64) dir=arm64; cpu=aarch64; sum=fe89e6afbe52b84a9f888219b290878e8874e56bba515bb7a42ab8d3e28dd8b1 ;;
    *) echo "build-freebsd-cross.sh: unsupported architecture $a" >&2; exit 1 ;;
  esac
  txz="$SYSROOT_DIR/base-$RELEASE-$a.txz"
  if ! echo "$sum  $txz" | sha256sum -c --status 2>/dev/null; then
    # The archive can be slow: an interrupted download goes on where it stopped.
    curl -fsSL --retry 5 --retry-delay 5 --retry-all-errors -C - -o "$txz.part" \
      "https://archive.freebsd.org/old-releases/$dir/$RELEASE-RELEASE/base.txz"
    echo "$sum  $txz.part" | sha256sum -c --quiet || { rm -f "$txz.part"; exit 1; }
    mv "$txz.part" "$txz"
  fi
  root=$(mktemp -d)
  tar -xJf "$txz" -C "$root" ./usr/include ./usr/lib ./lib
  triple="$a-unknown-freebsd"
  cc="$root/cc"
  printf '#!/bin/sh\nexec clang --target=%s%s --sysroot=%s -fuse-ld=lld -Wno-unused-command-line-argument "$@"\n' \
    "$triple" "$RELEASE" "$root" > "$cc"
  chmod 755 "$cc"
  var=$(echo "$triple" | tr - _)
  upper=$(echo "$var" | tr a-z A-Z)
  rustup target add "$triple" >/dev/null
  (cd "$SRC/server" && env "CC_$var=$cc" "AR_$var=llvm-ar" "CARGO_TARGET_${upper}_LINKER=$cc" \
    cargo build --release --locked -p mdm-agent --target "$triple" ${CARGO_BUILD_JOBS:+-j "$CARGO_BUILD_JOBS"})
  MDM_AGENT_VERSION="$VERSION" SRC="$SRC" OUT="$OUT" ARCH="$a" ABI="FreeBSD:*:$cpu" \
    AGENT="$CARGO_TARGET_DIR/$triple/release/mdm-agent" sh "$SRC/agent/packaging/build-freebsd.sh"
  rm -rf "$root"
done
