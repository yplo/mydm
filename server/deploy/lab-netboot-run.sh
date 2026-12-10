#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: the network boot server, in a container in the VM mdm-labhost (lab-host-vm.sh). PXE clients
# on VMware NAT load TFTP and the boot API from it directly. Short for `lab.sh <command> netboot`; ports
# and options are in labs/netboot.env. The VMs' DHCP entries must name it (lab-pxe-dhcp.ps1).
#
#   sh server/deploy/lab-netboot-run.sh up | down | logs
#
# The owner keeps this server for rebuilding lab VMs: no `drop` here.
case "${1:-}" in up | down | logs) ;; *) echo "usage: $0 up|down|logs" >&2; exit 2 ;; esac
exec sh "$(dirname "$0")/lab.sh" "$1" netboot
