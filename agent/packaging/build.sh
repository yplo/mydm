#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Build the agent packages in containers, from the repository root:
#   sh agent/packaging/build.sh linux             .deb, .rpm and static binaries (x86_64, aarch64, i686)
#   sh agent/packaging/build.sh windows           MinGW/llvm-mingw cross-built exes and unsigned MSIs
#                                                 (x86_64, i686, aarch64)
#   sh agent/packaging/build.sh freebsd           cross-built FreeBSD .pkg (x86_64, aarch64, i686)
#   sh agent/packaging/build.sh msi <exe> [arch]  MSI around a Windows build of mdm-agent.exe
#                                                 (arch x86_64 by default, i686 or aarch64)
# ARCHES limits linux, windows and freebsd to some architectures, e.g. ARCHES=aarch64.
# Uses podman (or PODMAN=docker). On the Windows dev PC podman runs inside its WSL machine, so
# this script calls it there (see AGENTS.md, dev machine notes). Output: agent/dist/.
set -eu
what=${1:-linux}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
PODMAN=${PODMAN:-podman}
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*)
    # Git Bash on Windows: run podman in the WSL machine; D:\x -> /mnt/d/x.
    drive=$(printf %s "$ROOT" | cut -c2 | tr 'A-Z' 'a-z')
    ROOT_IN="/mnt/$drive$(printf %s "$ROOT" | cut -c3-)"
    run() { MSYS_NO_PATHCONV=1 wsl.exe -d podman-machine-default -u root -- podman "$@"; } ;;
  *) ROOT_IN=$ROOT; run() { $PODMAN "$@"; } ;;
esac

# Lab builds: MDM_AGENT_VERSION (package and agent version) and MDM_AGENT_LAB_FAIL_SYNC (an agent
# that never syncs, to test the self-update rollback) are passed into the container when set.
# MDM_AGENT_TARGET_VOLUME: cargo target volume (default mydm-agent-target, shared by every
# checkout; cargo judges freshness by mtime, so a branch with older edits needs its own).
# Build limits (AGENTS.md): at most MDM_BUILD_JOBS rustc at once (default 4).
envs="-e CARGO_BUILD_JOBS=${MDM_BUILD_JOBS:-4}"
# Without a version the build gets the commit's, asked for here: a worktree's git folder isn't in the container.
SRC=$ROOT; . "$ROOT/agent/packaging/version.sh"
envs="$envs -e MDM_AGENT_VERSION=$MDM_AGENT_VERSION"
[ -n "${MDM_AGENT_LAB_FAIL_SYNC:-}" ] && envs="$envs -e MDM_AGENT_LAB_FAIL_SYNC=1"
[ -n "${VARIANT:-}" ] && envs="$envs -e VARIANT=$VARIANT"
[ -n "${ARCHES:-}" ] && envs="$envs -e ARCHES=$(printf %s "$ARCHES" | tr ' ' ',')"
case "$what" in
  linux)
    run run --rm $envs -v "$ROOT_IN:/src" -v mydm-cargo:/usr/local/cargo/registry -v "${MDM_AGENT_TARGET_VOLUME:-mydm-agent-target}:/target" \
      docker.io/library/rust:1-bookworm sh /src/agent/packaging/build-linux.sh ;;
  windows)
    # Its own target volume, and one for the llvm-mingw toolchain (downloaded once, hash-checked).
    run run --rm $envs -v "$ROOT_IN:/src" -v mydm-cargo:/usr/local/cargo/registry -v mydm-agent-win-target:/target \
      -v mydm-llvm-mingw:/opt/llvm-mingw \
      docker.io/library/rust:1-bookworm sh /src/agent/packaging/build-windows-cross.sh ;;
  freebsd)
    # Its own target volume, and one for FreeBSD's base system (downloaded once, hash-checked).
    run run --rm $envs -v "$ROOT_IN:/src" -v mydm-cargo:/usr/local/cargo/registry -v mydm-agent-freebsd-target:/target \
      -v mydm-freebsd-sysroot:/sysroot \
      docker.io/library/rust:1-bookworm sh /src/agent/packaging/build-freebsd-cross.sh ;;
  msi)
    exe=${2:?usage: build.sh msi <path to mdm-agent.exe inside the repo>}
    run run --rm $envs -v "$ROOT_IN:/src" -e EXE="/src/$exe" -e ARCH="${3:-x86_64}" -e SIGN_P12="${SIGN_P12:-}" -e SIGN_PASS_FILE="${SIGN_PASS_FILE:-}" \
      docker.io/library/debian:bookworm-slim sh /src/agent/packaging/build-msi.sh ;;
  *) echo "usage: build.sh linux | windows | freebsd | msi <exe> [arch]" >&2; exit 2 ;;
esac
