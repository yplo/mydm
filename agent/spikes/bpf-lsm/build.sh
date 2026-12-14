#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Builds the BPF LSM spike (docs/design/linux-bpf-lsm-spike.md) in a rust container: the BPF
# object with nightly and bpf-linker, then a static musl lsm-probe that embeds it, into dist/.
# Run from the repository root: sh agent/spikes/bpf-lsm/build.sh (podman, or PODMAN=docker).
set -eu
here=agent/spikes/bpf-lsm
${PODMAN:-podman} run --rm -v "$PWD/$here:/src" -w /src -e CARGO_BUILD_JOBS=${MDM_BUILD_JOBS:-2} \
  -v mydm-bpf-spike-cargo:/usr/local/cargo/registry -v mydm-bpf-spike-tools:/tools \
  docker.io/library/rust:1-bookworm sh -euc '
    # bpf-linker links LLVM 23, the LLVM of current nightly rustc (apt.llvm.org packages).
    curl -fsSL https://apt.llvm.org/llvm-snapshot.gpg.key -o /etc/apt/trusted.gpg.d/apt.llvm.org.asc
    echo "deb http://apt.llvm.org/bookworm/ llvm-toolchain-bookworm-23 main" > /etc/apt/sources.list.d/llvm.list
    apt-get update -qq && apt-get install -y -qq musl-tools llvm-23-dev libpolly-23-dev libzstd-dev zlib1g-dev >/dev/null
    rustup toolchain install nightly --profile minimal --component rust-src >/dev/null
    rustup target add x86_64-unknown-linux-musl >/dev/null
    export PATH=/tools/bin:$PATH
    command -v bpf-linker >/dev/null || LLVM_PREFIX=/usr/lib/llvm-23 cargo install bpf-linker --locked --root /tools
    (cd lsm-ebpf && cargo +nightly build --release --target bpfel-unknown-none -Z build-std=core \
      --target-dir /src/target)
    LSM_EBPF_OBJECT=/src/target/bpfel-unknown-none/release/lsm-ebpf \
      cargo build --release --target x86_64-unknown-linux-musl --target-dir /src/target
    mkdir -p dist && cp target/x86_64-unknown-linux-musl/release/lsm-probe dist/
    ls -l dist/lsm-probe'
