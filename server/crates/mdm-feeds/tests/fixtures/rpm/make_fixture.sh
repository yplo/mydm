#!/bin/sh
# Regenerate the signed rpm (yum/dnf) test repository in this directory (needs python and gpg).
# Two throwaway keys: key.asc signs repodata/repomd.xml, other.asc doesn't. The private keys
# live only in a temporary GNUPGHOME, removed at the end.
set -eu
cd "$(dirname "$0")"
python make_fixture.py
GNUPGHOME=$(mktemp -d)
export GNUPGHOME
trap 'gpgconf --kill gpg-agent 2>/dev/null || true; rm -rf "$GNUPGHOME"' EXIT
chmod 700 "$GNUPGHOME"
gpg --batch --passphrase '' --quick-gen-key "MyDM test rpm repository <rpm@test.invalid>" ed25519 sign never
gpg --batch --passphrase '' --quick-gen-key "Other <other@test.invalid>" rsa2048 sign never
gpg --armor --export rpm@test.invalid > key.asc
gpg --armor --export other@test.invalid > other.asc
gpg --batch --yes --local-user rpm@test.invalid --detach-sign --armor -o repodata/repomd.xml.asc repodata/repomd.xml
