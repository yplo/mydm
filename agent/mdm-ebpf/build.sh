#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Builds the agent's BPF LSM programs (docs/design/linux-enforcement-with-ebpf.md) with nightly
# Rust and bpf-linker in a rust container, into agent/dist/mdm-ebpf.o. agent/packaging's Linux
# build then embeds it (cargo feature `ebpf`). Run from the repository root:
# sh agent/mdm-ebpf/build.sh (podman, or PODMAN=docker).
set -eu
${PODMAN:-podman} run --rm -v "$PWD/agent:/src/agent" \
  -e CARGO_BUILD_JOBS=${MDM_BUILD_JOBS:-2} \
  -v mydm-ebpf-cargo:/usr/local/cargo/registry -v mydm-ebpf-tools:/tools -v mydm-ebpf-target:/target \
  docker.io/library/rust:1-bookworm sh /src/agent/mdm-ebpf/build-in-container.sh
