#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Builds the key setup module (server/crates/mdm-ceremony) into console/public/ceremony for `npm run
# dev` and local builds; the image builds it in deploy/Containerfile. Needs the wasm32 target and the
# wasm-bindgen-cli of the version server/Cargo.lock names:
#   rustup target add wasm32-unknown-unknown
#   cargo install --locked wasm-bindgen-cli --version <version>
set -eu
# This module makes the offline keys: never from the shared build cache (AGENTS.md "Build limits").
unset RUSTC_WRAPPER
here=$(cd "$(dirname "$0")/.." && pwd)
server="$here/../server"
want=$(awk '/^name = "wasm-bindgen"$/ { getline; gsub(/[^0-9.]/, ""); print; exit }' "$server/Cargo.lock")
have=$(wasm-bindgen --version | awk '{ print $2 }')
if [ "$want" != "$have" ]; then
  echo "wasm-bindgen $have installed, Cargo.lock needs $want: cargo install --locked wasm-bindgen-cli --version $want" >&2
  exit 1
fi
target=${CARGO_TARGET_DIR:-$server/target}
(cd "$server" && cargo build ${MDM_BUILD_JOBS:+-j "$MDM_BUILD_JOBS"} --release -p mdm-ceremony --lib --target wasm32-unknown-unknown)
wasm-bindgen --target web --out-dir "$here/public/ceremony" "$target/wasm32-unknown-unknown/release/mdm_ceremony.wasm"
echo "built $here/public/ceremony"
