#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: the branch test server for the FreeBSD agent, in the container mydm-lab-freebsd. Short for
# `lab.sh <command> freebsd`; ports and options are in labs/freebsd.env.
#
#   sh server/deploy/lab-freebsd-run.sh build | up | down | drop | logs
#
# `down` keeps the database; `drop` deletes it.
exec sh "$(dirname "$0")/lab.sh" "${1:-}" freebsd
