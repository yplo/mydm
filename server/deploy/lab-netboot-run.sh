#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab: a separate server for network-boot tests, beside the shared lab server (which stays on
# 8080/8081). Own database (mdm_netboot), own secrets in $LAB, TFTP on UDP 69 and the boot API on
# the VMnet8 address, so PXE clients on VMware NAT reach it.
#
#   sh server/deploy/lab-netboot-run.sh          (from the repository root; foreground)
#
# Then once: API=http://127.0.0.1:18280 ADMIN=$(cat .lab-netboot/admin.txt) LAB=.lab-netboot \
#   KEYTOOL=$BIN/mdm-keytool sh server/deploy/lab-setup.sh
set -eu
HOST=${HOST:-192.168.243.1}
export LAB=${LAB:-.lab-netboot}
export BIN=${BIN:-/c/Users/yplo/.cache/mydm-netboot-target/debug}
export MDM_DATABASE_URL=${MDM_DATABASE_URL:-postgres://mdm:mdm@127.0.0.1:5432/mdm_netboot}
export MDM_API_LISTEN=${MDM_API_LISTEN:-127.0.0.1:18280}
export MDM_DEVICE_LISTEN=${MDM_DEVICE_LISTEN:-0.0.0.0:18281}
export MDM_BROKER_LISTEN=${MDM_BROKER_LISTEN:-0.0.0.0:18883}
# HTTPS and MQTT only once lab-setup.sh has made the PKI (lab-run.sh reads ca_sha256.txt).
if [ -s "$LAB/ca_sha256.txt" ]; then
  export MDM_DEVICE_TLS_LISTEN=${MDM_DEVICE_TLS_LISTEN:-0.0.0.0:18443}
  export MDM_TLS_NAMES=${MDM_TLS_NAMES:-$HOST,localhost,127.0.0.1}
fi
export MDM_CONSOLE_URL=${MDM_CONSOLE_URL:-http://localhost:18280}
export MDM_PUBLIC_URL=${MDM_PUBLIC_URL:-https://$HOST:18443}
export MDM_BOOTSTRAP_URL=${MDM_BOOTSTRAP_URL:-http://$HOST:18281}
export MDM_NETBOOT_URL=${MDM_NETBOOT_URL:-http://$HOST:18281}
export MDM_NETBOOT_TFTP_LISTEN=${MDM_NETBOOT_TFTP_LISTEN:-0.0.0.0:69}
export MDM_NETBOOT_DIR=${MDM_NETBOOT_DIR:-/d/Development/mydm/.lab/netboot}
exec sh server/deploy/lab-run.sh
