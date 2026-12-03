#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Regenerate the signed apt test repository in this directory (needs python and gpg).
# Two throwaway keys: key.asc signs the repository, other.asc doesn't. The private keys live
# only in a temporary GNUPGHOME, removed at the end.
set -eu
cd "$(dirname "$0")"
python make_fixture.py
GNUPGHOME=$(mktemp -d)
export GNUPGHOME
trap 'gpgconf --kill gpg-agent 2>/dev/null || true; rm -rf "$GNUPGHOME"' EXIT
chmod 700 "$GNUPGHOME"
gpg --batch --passphrase '' --quick-gen-key "MyDM test archive <apt@test.invalid>" ed25519 sign never
gpg --batch --passphrase '' --quick-gen-key "Other <other@test.invalid>" rsa2048 sign never
gpg --armor --export apt@test.invalid > key.asc
gpg --armor --export other@test.invalid > other.asc
gpg --batch --yes --local-user apt@test.invalid --clearsign -o dists/stable/InRelease dists/stable/Release
gpg --batch --yes --local-user apt@test.invalid -abs -o dists/stable/Release.gpg dists/stable/Release
