#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: Linux binaries for lab-linux-scripts-test.py, run inside rust:1-bookworm with the
# worktree at /src: the server (glibc) and a static (musl) agent, debug builds, in .lab-scripts/bin.
set -eu
cd /src/server
command -v musl-gcc >/dev/null || { apt-get update -qq && apt-get install -y -qq musl-tools >/dev/null; }
rustup target add x86_64-unknown-linux-musl >/dev/null
nice -n 10 cargo build -j4 --locked -p mdm-api -p mdm-device -p mdm-keytool
nice -n 10 cargo build -j4 --locked -p mdm-agent --target x86_64-unknown-linux-musl
mkdir -p /src/.lab-scripts/bin
cp "$CARGO_TARGET_DIR/debug/mdm-api" "$CARGO_TARGET_DIR/debug/mdm-device" "$CARGO_TARGET_DIR/debug/mdm-keytool" \
   "$CARGO_TARGET_DIR/x86_64-unknown-linux-musl/debug/mdm-agent" /src/.lab-scripts/bin/
ls -la /src/.lab-scripts/bin
