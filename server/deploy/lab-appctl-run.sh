#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: the branch test server for app control, app origins and install traces (STAGING=1 also runs staging), in the container mydm-lab-appctl. Short for
# `lab.sh <command> appctl`; ports and options are in labs/appctl.env.
#
#   sh server/deploy/lab-appctl-run.sh build | up | restart | down | drop | logs
#
# `down` keeps the database; `drop` deletes it.
exec sh "$(dirname "$0")/lab.sh" "${1:-}" appctl
