#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Cross-build the Windows agent and tray on Linux and wrap them in an unsigned MSI, for each
# architecture in ARCHES (default: x86_64 i686 aarch64). Runs in a rust:1-bookworm container
# (build.sh windows) and in the GitLab agent-packages jobs. Release MSIs are built from MSVC
# exes (GitHub Actions or the dev PC) and signed outside CI; these builds are for testing.
#   x86_64, i686  MinGW-w64 from Debian (x86_64-pc-windows-gnu, i686-pc-windows-gnu)
#   aarch64       llvm-mingw (aarch64-pc-windows-gnullvm): Debian has no arm64 MinGW. The
#                 toolchain archive is pinned by version and SHA-256 below.
# MinGW builds can't delay-load pdh.dll, so network installs (WinPE) need an MSVC-built agent.
# Output: dist/mydm-agent-<version>-windows-<arch>.msi, dist/win-<arch>/mdm-agent.exe and mdm-tray.exe
# (cargo's names; the MSI installs them as mydm-agent.exe and mydm-tray.exe).
set -eu
SRC=${SRC:-/src}
OUT=${OUT:-$SRC/agent/dist}
ARCHES=$(echo "${ARCHES:-x86_64 i686 aarch64}" | tr , " ")
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-/target}
# Ship binaries without symbols: several MB smaller per binary (MSVC keeps them in a .pdb).
export CARGO_PROFILE_RELEASE_STRIP=${CARGO_PROFILE_RELEASE_STRIP:-symbols}

LLVM_MINGW_VERSION=20261117
LLVM_MINGW_SHA256=e7a15a49a2ea95e9f3d8a9d0cfabe5052a4b10fb4777cc54de5a8c27b64bb701
LLVM_MINGW_DIR=${LLVM_MINGW_DIR:-/opt/llvm-mingw}

need=""
for a in $ARCHES; do
  case "$a" in
    x86_64) command -v x86_64-w64-mingw32-gcc >/dev/null || need="$need gcc-mingw-w64-x86-64" ;;
    i686) command -v i686-w64-mingw32-gcc >/dev/null || need="$need gcc-mingw-w64-i686" ;;
    aarch64) command -v curl >/dev/null || need="$need curl"; command -v xz >/dev/null || need="$need xz-utils" ;;
    *) echo "unsupported architecture $a (x86_64, i686, aarch64)" >&2; exit 2 ;;
  esac
done
command -v wixl >/dev/null || need="$need wixl"
command -v msibuild >/dev/null || need="$need msitools"
if [ -n "$need" ]; then
  apt-get update -qq && apt-get install -y -qq $need >/dev/null
fi

llvm_mingw() {
  [ -x "$LLVM_MINGW_DIR/bin/aarch64-w64-mingw32-clang" ] && return
  name="llvm-mingw-$LLVM_MINGW_VERSION-ucrt-ubuntu-22.04-x86_64"
  tmp=$(mktemp -d)
  curl -fsSL --retry 3 -o "$tmp/l.tar.xz" \
    "https://github.com/mstorsjo/llvm-mingw/releases/download/$LLVM_MINGW_VERSION/$name.tar.xz"
  echo "$LLVM_MINGW_SHA256  $tmp/l.tar.xz" | sha256sum -c - >/dev/null
  mkdir -p "$LLVM_MINGW_DIR"
  tar -xJf "$tmp/l.tar.xz" -C "$LLVM_MINGW_DIR" --strip-components=1
  rm -rf "$tmp"
}

cd "$SRC/server"
for a in $ARCHES; do (
  case "$a" in
    x86_64) target=x86_64-pc-windows-gnu ;;
    i686) target=i686-pc-windows-gnu ;;
    aarch64)
      target=aarch64-pc-windows-gnullvm
      llvm_mingw
      export PATH="$LLVM_MINGW_DIR/bin:$PATH"
      export CARGO_TARGET_AARCH64_PC_WINDOWS_GNULLVM_LINKER=aarch64-w64-mingw32-clang
      export CC_aarch64_pc_windows_gnullvm=aarch64-w64-mingw32-clang
      export AR_aarch64_pc_windows_gnullvm=aarch64-w64-mingw32-ar
      # winresource (build.rs) would call plain llvm-windres, whose default target is x86_64.
      export WINDRES=aarch64-w64-mingw32-windres AR=aarch64-w64-mingw32-ar ;;
  esac
  rustup target add "$target" >/dev/null
  # The programs and the MSI around them get one version.
  . "$SRC/agent/packaging/version.sh"
  cargo build --release --locked -p mdm-agent -p mdm-tray -p mdm-user-sync -p mdm-credprov --target "$target"
  bin="$OUT/win-$a"
  mkdir -p "$bin"
  cp "$CARGO_TARGET_DIR/$target/release/mdm-agent.exe" "$CARGO_TARGET_DIR/$target/release/mdm-tray.exe" \
    "$CARGO_TARGET_DIR/$target/release/mdm-sync.exe" "$CARGO_TARGET_DIR/$target/release/mdm_credprov.dll" "$bin/"
  # The WinUI 3 App Store, when a Windows machine built it (ui/mdm-store/build.ps1; the GitLab job
  # store-windows): it can't be cross-built. Without it the MSI has none and the tray opens the
  # web store.
  case "$a" in x86_64) plat=x64 ;; i686) plat=Win32 ;; aarch64) plat=ARM64 ;; esac
  store="$SRC/ui/mdm-store/dist/$plat"
  [ -f "$store/MyDM.Store.exe" ] || store="$bin/store"
  ARCH=$a EXE="$bin/mdm-agent.exe" STORE_DIR="$store" sh "$SRC/agent/packaging/build-msi.sh"
) done
