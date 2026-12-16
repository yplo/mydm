#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
#
# Signs a release APK with the Android release key (APK Signature Scheme v2 and v3; minSdk 26 needs
# no v1 JAR signature) and checks it (docs/design/key-inventory-and-rotation.md, "Release signing").
# The v3 scheme carries a proof-of-rotation lineage, so the key can be rolled later without
# devices refusing the update: see the rotation steps there.
#
#   ANDROID_KEYSTORE=<.p12 or .jks>  ANDROID_KEYSTORE_PASS_FILE=<file with its password>
#   [ANDROID_KEY_ALIAS=mydm]  [ANDROID_LINEAGE=<lineage file, after a rotation>]
#   [BUILD_TOOLS=$ANDROID_HOME/build-tools/<version>]
#   sh android/scripts/sign-apk.sh <unsigned.apk> <signed.apk>
#
# Passwords are read from files (apksigner's file: form), never from the command line.
set -eu
[ "$#" -eq 2 ] || { echo "usage: $0 <unsigned.apk> <signed.apk>" >&2; exit 2; }
: "${ANDROID_KEYSTORE:?ANDROID_KEYSTORE is not set}"
: "${ANDROID_KEYSTORE_PASS_FILE:?ANDROID_KEYSTORE_PASS_FILE is not set}"
alias="${ANDROID_KEY_ALIAS:-mydm}"
if [ -z "${BUILD_TOOLS:-}" ]; then
  sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
  BUILD_TOOLS=$(ls -d "$sdk"/build-tools/* 2>/dev/null | sort -V | tail -1)
fi
[ -x "$BUILD_TOOLS/apksigner" ] || { echo "apksigner not found (set BUILD_TOOLS)" >&2; exit 1; }
in="$1"; out="$2"
aligned="$out.aligned"
"$BUILD_TOOLS/zipalign" -f -p 4 "$in" "$aligned"
lineage=""
[ -n "${ANDROID_LINEAGE:-}" ] && lineage="--lineage $ANDROID_LINEAGE"
# No --key-pass: apksigner uses the keystore's password for the key too. The same file given twice
# would be read line by line, the key's password from a second line that isn't there.
# shellcheck disable=SC2086
"$BUILD_TOOLS/apksigner" sign --ks "$ANDROID_KEYSTORE" --ks-key-alias "$alias" \
  --ks-pass "file:$ANDROID_KEYSTORE_PASS_FILE" \
  --v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled true $lineage \
  --out "$out" "$aligned"
rm -f "$aligned" "$out.idsig"
# Newer build tools say "V3.0 Signer: certificate ..." where older ones say "Signer #1 certificate ...".
certs=$("$BUILD_TOOLS/apksigner" verify --min-sdk-version 26 --print-certs "$out")
printf '%s\n' "$certs" | grep -E 'certificate (DN|SHA-256)' || { echo "no signer in $out" >&2; exit 1; }
echo "signed: $out"
