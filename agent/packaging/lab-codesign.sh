#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: a self-signed Authenticode code-signing certificate for test MSIs, in $LAB (default
# /src/.lab, git-ignored): codesign.p12, codesign.pass, codesign.cer. A lab VM trusts it with
#   Import-Certificate codesign.cer -CertStoreLocation Cert:\LocalMachine\Root
#   Import-Certificate codesign.cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher
# Production MSIs are signed with the organisation's real code-signing certificate instead.
set -eu
LAB=${LAB:-/src/.lab}
[ -f "$LAB/codesign.p12" ] && { echo "exists: $LAB/codesign.p12"; exit 0; }
command -v openssl >/dev/null || { apt-get update -qq && apt-get install -y -qq openssl >/dev/null; }
tmp=$(mktemp -d)
openssl req -x509 -newkey rsa:3072 -sha256 -days 825 -nodes -subj "/CN=MyDM Lab Code Signing" \
  -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=codeSigning" \
  -addext "basicConstraints=critical,CA:FALSE" -keyout "$tmp/key.pem" -out "$tmp/cert.pem" 2>/dev/null
head -c 24 /dev/urandom | base64 | tr -d '\n' > "$LAB/codesign.pass"
openssl pkcs12 -export -inkey "$tmp/key.pem" -in "$tmp/cert.pem" -passout "file:$LAB/codesign.pass" -out "$LAB/codesign.p12"
openssl x509 -in "$tmp/cert.pem" -outform DER -out "$LAB/codesign.cer"
rm -rf "$tmp"
echo "made $LAB/codesign.p12 and codesign.cer"
