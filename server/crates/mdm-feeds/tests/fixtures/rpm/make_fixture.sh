#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Regenerate the signed rpm (yum/dnf) test repository in this directory (needs python and gpg).
# Two throwaway keys: key.asc signs repodata/repomd.xml and the package, other.asc doesn't. The private keys
# live only in a temporary GNUPGHOME, removed at the end.
set -eu
cd "$(dirname "$0")"
GNUPGHOME=$(mktemp -d)
export GNUPGHOME
trap 'gpgconf --kill gpg-agent 2>/dev/null || true; rm -rf "$GNUPGHOME"' EXIT
chmod 700 "$GNUPGHOME"
gpg --batch --passphrase '' --quick-gen-key "MyDM test rpm repository <rpm@test.invalid>" ed25519 sign never
gpg --batch --passphrase '' --quick-gen-key "Other <other@test.invalid>" rsa2048 sign never
gpg --armor --export rpm@test.invalid > key.asc
gpg --armor --export other@test.invalid > other.asc
# The package's header signature (binary, as rpm stores it), then the repository.
# (cygpath: a Windows python can't open Git Bash's /tmp paths.)
native() { cygpath -w "$1" 2>/dev/null || echo "$1"; }
python make_fixture.py header "$(native "$GNUPGHOME/hello.hdr")"
gpg --batch --yes --local-user rpm@test.invalid --detach-sign -o "$GNUPGHOME/hello.sig" "$GNUPGHOME/hello.hdr"
python make_fixture.py "$(native "$GNUPGHOME/hello.sig")"
gpg --batch --yes --local-user rpm@test.invalid --detach-sign --armor -o repodata/repomd.xml.asc repodata/repomd.xml
