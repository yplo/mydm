#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Builds the BPF LSM programs into agent/dist/mdm-ebpf.o inside a docker.io/library/rust:1-bookworm
# container: build.sh starts one on a PC, CI jobs run in that image already. EBPF_TARGET and
# EBPF_TOOLS say where cargo's output and bpf-linker are kept (default /target and /tools).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
AGENT=$(dirname "$HERE")
TARGET=${EBPF_TARGET:-/target}
TOOLS=${EBPF_TOOLS:-/tools}
# bpf-linker links LLVM 23, the LLVM of current nightly rustc (apt.llvm.org packages).
curl -fsSL https://apt.llvm.org/llvm-snapshot.gpg.key -o /etc/apt/trusted.gpg.d/apt.llvm.org.asc
echo "deb http://apt.llvm.org/bookworm/ llvm-toolchain-bookworm-23 main" > /etc/apt/sources.list.d/llvm.list
apt-get update -qq && apt-get install -y -qq llvm-23-dev libpolly-23-dev libzstd-dev zlib1g-dev >/dev/null
rustup toolchain install nightly --profile minimal --component rust-src >/dev/null
export PATH="$TOOLS/bin:$PATH"
command -v bpf-linker >/dev/null || LLVM_PREFIX=/usr/lib/llvm-23 cargo install bpf-linker --locked --root "$TOOLS"
cd "$HERE"
cargo +nightly build --release --target bpfel-unknown-none -Z build-std=core --target-dir "$TARGET"
mkdir -p "$AGENT/dist"
cp "$TARGET/bpfel-unknown-none/release/mdm-ebpf" "$AGENT/dist/mdm-ebpf.o"
ls -l "$AGENT/dist/mdm-ebpf.o"
