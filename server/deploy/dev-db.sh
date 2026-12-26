#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Development PostgreSQL 17 as the persistent container mdm-db (data in the mdm-pgdata volume),
# restarted with the Podman machine and visible in Podman Desktop. Creates it the first time,
# starts it otherwise, and returns. (Until 30 Nov 2026 it ran in the foreground with --rm, so a
# machine restart deleted the container; the volume was kept.) The lock table is four times the
# default: tests that migrate many databases at once filled it (26 Dec 2026).
set -eu
if command -v wsl.exe >/dev/null 2>&1 && ! podman info >/dev/null 2>&1; then
  pod() { MSYS_NO_PATHCONV=1 wsl.exe -d podman-machine-default -u root podman "$@"; }
else
  pod() { podman "$@"; }
fi
if pod container exists mdm-db; then
  pod start mdm-db
else
  pod run -d --name mdm-db --restart unless-stopped \
    -e POSTGRES_USER=mdm -e POSTGRES_PASSWORD=mdm -e POSTGRES_DB=mdm \
    -p 127.0.0.1:5432:5432 -v mdm-pgdata:/var/lib/postgresql/data docker.io/library/postgres:17 \
    -c max_locks_per_transaction=256
fi
