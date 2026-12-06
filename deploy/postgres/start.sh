#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Start of the db service in deploy/compose.yml (docs/design/backup-upgrade-and-rollback.md): the
# postgres image's own entrypoint with MyDM's pg_hba.conf (replication for the role mdm, for
# pg_basebackup), and WAL archiving only while backups are on (MDM_BACKUP_RECIPIENTS set), since an
# archive nobody empties would fill the disk. Each finished segment is copied into /wal (the
# volume pgwal, shared with the mdm container) under a dot name, made readable by the mdm
# container's user, then renamed, so a half-copied segment is never taken.
set -eu
if [ -n "${MDM_BACKUP_RECIPIENTS:-}" ]; then
  mkdir -p /wal
  chmod 0777 /wal
  set -- "$@" -c archive_mode=on \
    -c 'archive_command=test ! -f /wal/%f && cp %p /wal/.%f && chmod 0644 /wal/.%f && mv /wal/.%f /wal/%f' \
    -c archive_timeout=3600
fi
exec docker-entrypoint.sh postgres -c hba_file=/etc/mydm/pg_hba.conf "$@"
