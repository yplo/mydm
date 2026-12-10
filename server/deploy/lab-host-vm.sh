#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: mdm-labhost, a small Linux VM with Podman and PostgreSQL 17 on VMware's NAT network, for
# the lab servers that VMs must reach directly (network boot, Windows 7; lab.sh, WHERE=vm).
#
#   sh server/deploy/lab-host-vm.sh create <ubuntu cloud image>
#   sh server/deploy/lab-host-vm.sh start | stop | status
#
# Fixed address LABHOST_IP (192.168.243.10, below VMware's DHCP range), user lab with .lab/vm_ed25519.
# It is a lab VM like the others: stop it when the run ends.
set -eu
cd "$(dirname "$0")/../.."
NAME=mdm-labhost
LABHOST_IP=${LABHOST_IP:-192.168.243.10}
LAB_VMS=${LAB_VMS:-/e/VirtualMachines/mydm-lab}
VMRUN=${VMRUN:-"/c/Program Files (x86)/VMware/VMware Workstation/vmrun.exe"}
KEY=.lab/vm_ed25519
[ -f "$KEY" ] || KEY=../mydm/.lab/vm_ed25519
vmx=$(printf '%s' "$LAB_VMS/$NAME/$NAME.vmx" | sed 's|^/\([a-z]\)/|\1:/|' | tr '/' '\\')
vm() {
  ssh -i "$KEY" -o BatchMode=yes -o ConnectTimeout=10 -o LogLevel=ERROR -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null "lab@$LABHOST_IP" "$@"
}
wait_ssh() {
  for _ in $(seq 90); do vm true 2>/dev/null && return 0; sleep 4; done
  echo "$NAME does not answer on $LABHOST_IP" >&2
  exit 1
}
case "${1:-}" in
create)
  KEY_PUB=$KEY.pub VM_IP=$LABHOST_IP MEM=4096 DISK=80G sh server/deploy/lab-vm.sh "$NAME" "${2:?which cloud image}" ubuntu
  wait_ssh
  vm 'cloud-init status --wait >/dev/null; sudo apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq podman >/dev/null &&
    sudo systemctl enable -q podman-restart.service &&
    sudo podman run -d --name mdm-db --restart always -p 127.0.0.1:5432:5432 -v mdm-db:/var/lib/postgresql/data \
      -e POSTGRES_USER=mdm -e POSTGRES_PASSWORD=mdm -e POSTGRES_DB=mdm docker.io/library/postgres:17 >/dev/null && podman --version'
  # Show it in VMware Workstation's library (owner's rule): opening the .vmx once registers it.
  WS=${WS:-"/c/Program Files (x86)/VMware/VMware Workstation/vmware.exe"}
  [ -x "$WS" ] && ("$WS" "$vmx" >/dev/null 2>&1 &)
  echo "$NAME ready on $LABHOST_IP"
  ;;
start)
  "$VMRUN" -T ws start "$vmx" nogui
  wait_ssh
  echo "$NAME up on $LABHOST_IP"
  ;;
stop) "$VMRUN" -T ws stop "$vmx" soft ;;
status) "$VMRUN" list | tr -d '\r' | grep -i "$NAME" || echo "$NAME is stopped" ;;
*) echo "usage: $0 create <image>|start|stop|status" >&2; exit 2 ;;
esac
