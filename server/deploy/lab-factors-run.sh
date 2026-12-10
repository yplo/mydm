#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: the branch test server for second factors at the OS sign-in, in the container mydm-lab-factors. Short for
# `lab.sh <command> factors`; ports and options are in labs/factors.env.
#
#   sh server/deploy/lab-factors-run.sh build | up | down | drop | logs
#
# `down` keeps the database; `drop` deletes it.
exec sh "$(dirname "$0")/lab.sh" "${1:-}" factors
