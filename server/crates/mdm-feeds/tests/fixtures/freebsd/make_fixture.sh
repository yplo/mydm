#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Make the FreeBSD fixture repositories with the real pkg(8), on a FreeBSD machine:
#
#   sh make_fixture.sh [output folder]
#
#   prints/    a repository signed with a key known by its fingerprint (`signing_command`), as
#              pkg.freebsd.org is
#   pubkey/    the same packages, signed with a key file (`pkg repo . key`)
#   unsigned/  the catalogue of a repository nobody signed
#   *.pub      the public keys; other.pub signed nothing
#   fingerprint  SHA-256 of prints' key
#
# Packages: hello 1.0 (no architecture), hi 2.0_1,1 (amd64, depends on hello). The private keys are
# thrown away.
set -eu
OUT=$(cd "${1:-$(dirname "$0")}" && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
for k in prints pubkey other; do
  openssl genrsa -out "$T/$k.key" 2048 2>/dev/null
  openssl rsa -in "$T/$k.key" -pubout -out "$OUT/$k.pub" 2>/dev/null
done
sha256 -q "$OUT/prints.pub" > "$OUT/fingerprint"

# The signing command of pkg-repo(8): the checksum on standard input, then signature and key.
cat > "$T/sign" <<EOF
#!/bin/sh
read -t 5 sum
[ -z "\$sum" ] && exit 1
echo SIGNATURE
printf %s "\$sum" | openssl dgst -sign "$T/prints.key" -sha256 -binary
echo
echo CERT
cat "$OUT/prints.pub"
echo END
EOF
chmod 755 "$T/sign"

package() { # name version abi deps
  mkdir -p "$T/root/usr/local/share/$1"
  echo "MyDM test package $1" > "$T/root/usr/local/share/$1/README"
  cat > "$T/manifest" <<EOF
name: $1
origin: misc/$1
version: "$2"
comment: "MyDM test package $1"
desc: "A package for MyDM's tests."
maintainer: "tests@example.org"
www: "https://example.org/$1"
prefix: /usr/local
abi: "$3"
licenselogic: single
licenses: [MIT]
categories: [misc]
$4
EOF
  echo "share/$1/README" > "$T/plist"
  pkg create -M "$T/manifest" -p "$T/plist" -r "$T/root" -o "$T/All"
}
mkdir -p "$T/All"
package hello 1.0 "FreeBSD:14:*" ""
package hi 2.0_1,1 "FreeBSD:14:amd64" 'deps: { hello: { origin: misc/hello, version: "1.0" } }'

for r in prints pubkey unsigned; do
  rm -rf "${OUT:?}/$r"
  mkdir -p "$T/$r/All" "$OUT/$r/All"
  cp "$T"/All/*.pkg "$T/$r/All/"
  case $r in
    prints) pkg repo -q "$T/$r" signing_command: "$T/sign" ;;
    pubkey) pkg repo -q "$T/$r" "$T/$r.key" ;;
    unsigned) pkg repo -q "$T/$r" ;;
  esac
  cp "$T/$r/packagesite.pkg" "$OUT/$r/"
done
cp "$T"/All/*.pkg "$OUT/prints/All/"
rmdir "$OUT/pubkey/All" "$OUT/unsigned/All"
