#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# A firmware list and an uploaded cabinet's parts, signed as the LVFS signs its own, with
# throwaway roots (tests/lvfs.rs). Run from this folder in Git Bash; needs openssl, python and
# Node.js 22.15 or newer (for zstd). Writes:
#   root.cer             test root (stands in for the LVFS root)
#   list.xml.zst         a list with two releases of one dock
#   list.jcat            signed by a leaf of root.cer (with signed attributes)
#   direct.jcat          the same signature without signed attributes
#   foreign.jcat         signed by a chain to another root
#   checksum.jcat        only a SHA-256, no signature
#   dock.bin, dock.metainfo.xml, dock.jcat   what the uploaded cabinet holds
# The keys are thrown away; only these files are kept.
set -eu
cd "$(dirname "$0")"
export MSYS_NO_PATHCONV=1
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
W=$(cygpath -m "$T" 2>/dev/null || echo "$T")
cat > "$T/ext.cnf" <<'EOF'
[ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
[leaf]
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
EOF
for n in root other; do
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$W/$n.key" -subj "/O=MyDM Test/CN=Firmware $n" \
    -days 7300 -sha256 -config /dev/null -extensions ca -config "$W/ext.cnf" -out "$W/$n.pem" 2>/dev/null ||
  { openssl genrsa -out "$W/$n.key" 2048 2>/dev/null
    printf '[req]\ndistinguished_name=dn\n[dn]\n' > "$T/req.cnf"
    openssl req -new -key "$W/$n.key" -config "$W/req.cnf" -subj "/O=MyDM Test/CN=Firmware $n" -out "$W/$n.csr"
    openssl x509 -req -in "$W/$n.csr" -signkey "$W/$n.key" -days 7300 -sha256 -extfile "$W/ext.cnf" -extensions ca -out "$W/$n.pem" 2>/dev/null; }
  openssl genrsa -out "$W/$n-leaf.key" 2048 2>/dev/null
  printf '[req]\ndistinguished_name=dn\n[dn]\n' > "$T/req.cnf"
  openssl req -new -key "$W/$n-leaf.key" -config "$W/req.cnf" -subj "/O=MyDM Test/CN=Firmware signer of $n" -out "$W/$n-leaf.csr"
  openssl x509 -req -in "$W/$n-leaf.csr" -CA "$W/$n.pem" -CAkey "$W/$n.key" -CAcreateserial -days 7300 -sha256 \
    -extfile "$W/ext.cnf" -extensions leaf -out "$W/$n-leaf.pem" 2>/dev/null
done
openssl x509 -in "$W/root.pem" -outform DER -out root.cer
sign() { # file out signer [more]
  openssl cms -sign -binary -md sha256 -in "$1" -signer "$W/$3-leaf.pem" -inkey "$W/$3-leaf.key" \
    -outform PEM -out "$W/$2" ${4:-}
}
python make_fixture.py files
sign list.xml.zst list.p7 root
sign list.xml.zst direct.p7 root -noattr
sign list.xml.zst foreign.p7 other
sign dock.metainfo.xml meta.p7 root
sign dock.bin bin.p7 root
python make_fixture.py jcats "$W"
