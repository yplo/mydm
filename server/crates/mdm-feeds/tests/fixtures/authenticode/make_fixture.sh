#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Test cabinets for the driver signature check (mdm_feeds::authenticode), signed with throwaway
# roots (no Microsoft file is kept in the repository). Run from this folder:
#
#   sh make_fixture.sh
#
# Needs podman; it runs Debian with openssl, gcab and osslsigncode. Writes:
#   root.cer           test root (stands in for Microsoft's root in the tests)
#   good.cab           SHA-256 Authenticode, leaf (code signing + Windows hardware driver EKU)
#                      <- intermediate <- root
#   sha1.cab           the same chain, SHA-1 digest only
#   foreign.cab        a chain to another root the tests don't trust
#   nopurpose.cab      a leaf of the trusted root without a code signing purpose
#   unsigned.cab       no signature
# The keys are thrown away; only these files are kept.
set -eu
cd "$(dirname "$0")"
rm -f good.cab sha1.cab foreign.cab nopurpose.cab  # osslsigncode does not overwrite
OUT=$(pwd)
case "$OUT" in /[a-zA-Z]/*) OUT="/mnt/$(echo "$OUT" | cut -c2 | tr 'A-Z' 'a-z')/$(echo "$OUT" | cut -c4-)" ;; esac
# The container script goes in a file: wsl.exe drops quotes inside a long argument.
cat > gen.tmp.sh <<'GEN'
set -eu

apt-get update -qq >/dev/null && apt-get install -y -qq openssl gcab osslsigncode >/dev/null
cd /tmp
cat > ext.cnf <<EOF
[ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
[leaf]
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=codeSigning,1.3.6.1.4.1.311.10.3.5
[plain]
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
EOF
ca() { # name subject [issuer]
  openssl req -new -newkey rsa:2048 -nodes -keyout $1.key -subj "$2" -out $1.csr 2>/dev/null
  if [ -z "${3:-}" ]; then
    openssl x509 -req -in $1.csr -signkey $1.key -days 3650 -sha256 -extfile ext.cnf -extensions ca -out $1.pem 2>/dev/null
  else
    openssl x509 -req -in $1.csr -CA $3.pem -CAkey $3.key -CAcreateserial -days 3650 -sha256 -extfile ext.cnf -extensions ${4:-ca} -out $1.pem 2>/dev/null
  fi
}
ca root "/O=MyDM Test/CN=MyDM Test Root"
ca inter "/O=MyDM Test/CN=MyDM Test Driver CA" root
ca leaf "/O=MyDM Test/CN=MyDM Hardware Publisher" inter leaf
ca plain "/O=MyDM Test/CN=MyDM Test Web Server" inter plain
ca other "/O=Someone Else/CN=Other Root"
ca oleaf "/O=Someone Else/CN=Other Publisher" other leaf
openssl x509 -in root.pem -outform DER -out /out/root.cer
cat > e1d.inf <<'EOF'
[Version]
Signature="$Windows NT$"
Class=Net
Provider=%Maker%
DriverVer=02/08/2026,12.19.2.68
[Manufacturer]
%Maker%=Models,NTamd64.10.0
[Models.NTamd64.10.0]
%LM%=Install,PCI\VEN_8086&DEV_15BB
%V%=Install,PCI\VEN_8086&DEV_15BC
[Strings]
Maker="Intel"
LM="Ethernet Connection (7) I219-LM"
V="Ethernet Connection (7) I219-V"
EOF
printf "not really a driver\n" > e1d.sys
gcab -c -n unsigned.cab e1d.inf e1d.sys
cp unsigned.cab /out/unsigned.cab
sign() { # out leaf chain hash
  cat $2.pem $3 > chain.pem
  osslsigncode sign -certs chain.pem -key $2.key -h $4 -n "MyDM test driver" -in unsigned.cab -out /out/$1 >/dev/null
}
sign good.cab leaf inter.pem sha256
sign sha1.cab leaf inter.pem sha1
sign foreign.cab oleaf /dev/null sha256
sign nopurpose.cab plain inter.pem sha256
GEN
trap 'rm -f gen.tmp.sh' EXIT
MSYS_NO_PATHCONV=1 wsl -d podman-machine-default -u root -- podman run --rm -v "$OUT:/out" docker.io/library/debian:bookworm-slim sh /out/gen.tmp.sh
ls -la *.cab *.cer
