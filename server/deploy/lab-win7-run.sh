#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: the branch test server for the Windows 7, 8 and 8.1 VMs (docs/design/windows-7-8-and-8-1-agent.md),
# in a container in the VM mdm-labhost (lab-host-vm.sh), which those VMs reach without a tunnel. Short for
# `lab.sh <command> win7`; ports and options are in labs/win7.env.
#
#   sh server/deploy/lab-win7-run.sh up | down | drop | logs
#
# `down` keeps the database; `drop` deletes it.
exec sh "$(dirname "$0")/lab.sh" "${1:-}" win7
