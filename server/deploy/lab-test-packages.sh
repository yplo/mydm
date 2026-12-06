#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: build tiny test applications for desktop.applications@1 in a container, so app
# installs are tested without downloading anything: an MSI (wixl), a .deb (dpkg-deb) and an .rpm
# (rpmbuild), each installing one text file, at the version given.
#   sh server/deploy/lab-test-packages.sh [version]       (default 1.0.0)
# Output in .lab/test-packages/: mydm-lab-app-<v>.msi, mydm-lab-app_<v>_all.deb,
# mydm-lab-app-<v>-1.noarch.rpm and product-code-<v>.txt (the MSI's product code).
set -eu
v=${1:-1.0.0}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$ROOT/.lab/test-packages"
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*)
    drive=$(printf %s "$ROOT" | cut -c2 | tr 'A-Z' 'a-z')
    ROOT_IN="/mnt/$drive$(printf %s "$ROOT" | cut -c3-)"
    run() { MSYS_NO_PATHCONV=1 wsl.exe -d podman-machine-default -u root -- podman "$@"; } ;;
  *) ROOT_IN=$ROOT; run() { ${PODMAN:-podman} "$@"; } ;;
esac
run run --rm -v "$ROOT_IN/.lab/test-packages:/out" -v "$ROOT_IN/server/deploy:/deploy:ro" -e V="$v" \
  docker.io/library/debian:bookworm-slim sh /deploy/lab-test-packages-build.sh
