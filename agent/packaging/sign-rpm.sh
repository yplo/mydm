#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
#
# Signs .rpm packages with the release OpenPGP key (rpmsign --addsign), so dnf, yum and zypper can
# check them with gpgcheck=1 once the public key is imported (docs/design/key-inventory-and-rotation.md,
# "Release signing"). Run in a Debian container (it installs rpm and gnupg) or anywhere with both.
#
#   RPM_GPG_KEY_FILE=<armored private key>  [RPM_GPG_PASS_FILE=<file with its passphrase>]
#   sh agent/packaging/sign-rpm.sh dist/*.rpm
#
# The key never touches the command line: it is imported into a throwaway GNUPGHOME that is removed
# afterwards. Each package is checked with `rpm -K` against the key's public half before the script
# succeeds.
set -eu
[ -n "${RPM_GPG_KEY_FILE:-}" ] || { echo "RPM_GPG_KEY_FILE is not set" >&2; exit 2; }
[ "$#" -gt 0 ] || { echo "usage: $0 <package.rpm>..." >&2; exit 2; }
if ! command -v rpmsign >/dev/null || ! command -v gpg >/dev/null; then
  apt-get update -qq && apt-get install -y -qq rpm gnupg >/dev/null
fi
GNUPGHOME=$(mktemp -d)
export GNUPGHOME
trap 'gpgconf --kill all 2>/dev/null || true; rm -rf "$GNUPGHOME"' EXIT
chmod 700 "$GNUPGHOME"
pass=""
[ -n "${RPM_GPG_PASS_FILE:-}" ] && pass="$RPM_GPG_PASS_FILE"
gpg --batch --quiet --import "$RPM_GPG_KEY_FILE"
fpr=$(gpg --batch --with-colons --list-secret-keys | awk -F: '$1 == "fpr" { print $10; exit }')
[ -n "$fpr" ] || { echo "no secret key in RPM_GPG_KEY_FILE" >&2; exit 1; }
echo "signing with $fpr"
# Passphrase from a file through loopback pinentry; none for a key without one.
signer="gpg --batch --no-tty --pinentry-mode loopback"
[ -n "$pass" ] && signer="$signer --passphrase-file $pass"
for f in "$@"; do
  rpmsign --addsign \
    --define "_gpg_name $fpr" --define "__gpg $(command -v gpg)" \
    --define "__gpg_sign_cmd %{__gpg} $signer --no-armor --digest-algo sha256 -u %{_gpg_name} -sbo %{__signature_filename} %{__plaintext_filename}" \
    "$f" >/dev/null
done
# Check every package against the public half, as a device would.
pub=$(mktemp)
gpg --batch --armor --export "$fpr" > "$pub"
db=$(mktemp -d)
rpm --dbpath "$db" --import "$pub"
for f in "$@"; do
  rpm --dbpath "$db" -K "$f" | grep -qi 'signatures ok\|pgp.*ok\|digests signatures OK' \
    || { rpm --dbpath "$db" -Kv "$f" >&2; echo "$f: signature check failed" >&2; exit 1; }
  echo "signed: $(basename "$f")"
done
rm -rf "$db" "$pub"
