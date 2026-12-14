#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Tiny Windows update catalogs for the download tests (mdm-staging `os_catalog.rs`, mdm-device
# `os_catalog_flow.rs`), signed with a throwaway root as Microsoft signs wsusscn2.cab. Made-up
# updates; nothing of Microsoft's is kept in the repository. Run from this folder:
#
#   sh make_fixture.sh
#
# Needs podman; it runs Debian with python, openssl and osslsigncode. Writes:
#   root.cer        test root (stands in for Microsoft's root in the tests)
#   catalog1.cab    signed, 2 updates
#   catalog2.cab    signed, 3 updates (the next week's catalog)
#   unsigned.cab    catalog1 without a signature
# The keys are thrown away; only these files are kept.
set -eu
cd "$(dirname "$0")"
rm -f ./*.cab ./*.cer
OUT=$(pwd)
case "$OUT" in /[a-zA-Z]/*) OUT="/mnt/$(echo "$OUT" | cut -c2 | tr 'A-Z' 'a-z')/$(echo "$OUT" | cut -c4-)" ;; esac
# The container script goes in a file: wsl.exe drops quotes inside a long argument.
cat > gen.tmp.sh <<'GEN'
set -eu
apt-get update -qq >/dev/null && apt-get install -y -qq python3 openssl osslsigncode >/dev/null
cd /tmp
cat > ext.cnf <<EOF
[ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
[leaf]
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=codeSigning
EOF
for n in root leaf; do
  openssl req -new -newkey rsa:2048 -nodes -keyout $n.key -subj "/O=MyDM Test/CN=MyDM Test Catalog $n" -out $n.csr 2>/dev/null
done
openssl x509 -req -in root.csr -signkey root.key -days 3650 -sha256 -extfile ext.cnf -extensions ca -out root.pem 2>/dev/null
openssl x509 -req -in leaf.csr -CA root.pem -CAkey root.key -CAcreateserial -days 3650 -sha256 -extfile ext.cnf -extensions leaf -out leaf.pem 2>/dev/null
openssl x509 -in root.pem -outform DER -out /out/root.cer
python3 /out/make_fixture.py /out/unsigned.cab 2
python3 /out/make_fixture.py next.cab 3
sign() { osslsigncode sign -certs leaf.pem -key leaf.key -h sha256 -in "$1" -out "/out/$2" >/dev/null; }
sign /out/unsigned.cab catalog1.cab
sign next.cab catalog2.cab
GEN
trap 'rm -f gen.tmp.sh' EXIT
MSYS_NO_PATHCONV=1 wsl -d podman-machine-default -u root -- podman run --rm -v "$OUT:/out" docker.io/library/debian:bookworm-slim sh /out/gen.tmp.sh
ls -la ./*.cab ./*.cer
