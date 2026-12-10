#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: the branch test server for the full-screen app store, in the container mydm-lab-store. Short for
# `lab.sh <command> store`; ports and options are in labs/store.env.
#
#   sh server/deploy/lab-store-run.sh build | up | down | drop | logs
#
# `down` keeps the database; `drop` deletes it.
exec sh "$(dirname "$0")/lab.sh" "${1:-}" store
