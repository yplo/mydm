#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Create and start a Linux lab VM in VMware Workstation from a cloud image (README "Test lab").
#
#   sh server/deploy/lab-vm.sh <name> <image.qcow2|.img|.qcow2.xz> [ubuntu|rocky|freebsd]
#
# The image is converted to a VMware disk (qemu-img, in a container), grown to 20 GB, and booted
# with a cloud-init seed ISO that creates user `lab` with passwordless sudo and only the lab SSH
# key (.lab/vm_ed25519.pub): no passwords anywhere. FreeBSD: the BASIC-CLOUDINIT image, whose
# nuageinit reads the same seed (user `lab` in wheel, sudo, open-vm-tools from pkg). Prints the VM's IP when VMware Tools reports it.
#   ssh -i .lab/vm_ed25519 lab@<ip>
#
# VMs live in $LAB_VMS (default C:\VirtualMachines\mydm-lab). Delete one with
#   vmrun stop <vmx> hard && vmrun deleteVM <vmx>
set -eu
name=${1:?usage: lab-vm.sh <name> <image> [ubuntu|rocky|freebsd]}
image=${2:?usage: lab-vm.sh <name> <image> [ubuntu|rocky|freebsd]}
flavour=${3:-ubuntu}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
LAB_VMS=${LAB_VMS:-/c/VirtualMachines/mydm-lab}
VMRUN=${VMRUN:-"/c/Program Files (x86)/VMware/VMware Workstation/vmrun.exe"}
KEY="$ROOT/.lab/vm_ed25519.pub"
[ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N "" -C mydm-lab-agent-tests -f "$ROOT/.lab/vm_ed25519"
case "$flavour" in
  ubuntu) guest=ubuntu-64 ;;
  rocky) guest=rhel9-64 ;;
  freebsd) guest=freebsd14-64 ;;
  *) echo "flavour must be ubuntu, rocky or freebsd" >&2; exit 2 ;;
esac

dir="$LAB_VMS/$name"
[ -e "$dir/$name.vmx" ] && { echo "exists: $dir/$name.vmx" >&2; exit 1; }
mkdir -p "$dir/seed"

cat > "$dir/seed/meta-data" <<EOF
instance-id: $name-$(date +%s)
local-hostname: $name
EOF
if [ "$flavour" = freebsd ]; then
cat > "$dir/seed/user-data" <<EOF
#cloud-config
hostname: $name
ssh_pwauth: false
users:
  - name: lab
    groups: wheel
    shell: /bin/sh
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    ssh_authorized_keys:
      - $(cat "$KEY")
packages:
  - sudo
  - open-vm-tools-nox11
runcmd:
  - sysrc vmware_guestd_enable=YES
  - service vmware-guestd start
EOF
else
cat > "$dir/seed/user-data" <<EOF
#cloud-config
hostname: $name
ssh_pwauth: false
users:
  - name: lab
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    shell: /bin/bash
    lock_passwd: true
    ssh_authorized_keys:
      - $(cat "$KEY")
packages:
  - open-vm-tools
  - nftables
runcmd:
  - systemctl enable --now vmtoolsd || systemctl enable --now open-vm-tools || true
EOF
fi

# Windows path -> path inside the podman WSL machine (/c/x -> /mnt/c/x).
in_wsl() { printf '/mnt%s' "$1"; }
podman_run() { MSYS_NO_PATHCONV=1 wsl.exe -d podman-machine-default -u root -- podman run --rm "$@"; }
imgdir=$(cd "$(dirname "$image")" && pwd)
podman_run -v "$(in_wsl "$imgdir"):/img:ro" -v "$(in_wsl "$dir"):/vm" docker.io/library/debian:bookworm-slim sh -c "
  set -e
  apt-get update -qq >/dev/null && apt-get install -y -qq qemu-utils genisoimage >/dev/null 2>&1
  case '$(basename "$image")' in
    *.xz) apt-get install -y -qq xz-utils >/dev/null 2>&1; xz -dc '/img/$(basename "$image")' > /tmp/disk.qcow2 ;;
    *) cp '/img/$(basename "$image")' /tmp/disk.qcow2 ;;
  esac
  qemu-img resize -q /tmp/disk.qcow2 20G
  qemu-img convert -O vmdk -o subformat=monolithicSparse /tmp/disk.qcow2 /vm/disk.vmdk
  genisoimage -quiet -output /vm/seed.iso -volid cidata -joliet -rock /vm/seed/user-data /vm/seed/meta-data
"

cat > "$dir/$name.vmx" <<EOF
.encoding = "UTF-8"
config.version = "8"
virtualHW.version = "21"
displayName = "$name"
guestOS = "$guest"
memsize = "2048"
numvcpus = "2"
nvme0.present = "TRUE"
nvme0:0.present = "TRUE"
nvme0:0.fileName = "disk.vmdk"
sata0.present = "TRUE"
sata0:1.present = "TRUE"
sata0:1.deviceType = "cdrom-image"
sata0:1.fileName = "seed.iso"
pciBridge0.present = "TRUE"
pciBridge4.present = "TRUE"
pciBridge4.virtualDev = "pcieRootPort"
pciBridge4.functions = "8"
pciBridge5.present = "TRUE"
pciBridge5.virtualDev = "pcieRootPort"
pciBridge5.functions = "8"
ethernet0.present = "TRUE"
ethernet0.connectionType = "nat"
ethernet0.virtualDev = "vmxnet3"
ethernet0.addressType = "generated"
tools.syncTime = "TRUE"
uuid.action = "create"
msg.autoAnswer = "TRUE"
EOF

win() { printf '%s' "$1" | sed 's|^/\([a-z]\)/|\1:/|' | tr '/' '\\'; }
vmx=$(win "$dir/$name.vmx")
"$VMRUN" -T ws start "$vmx" nogui
echo "started $vmx; waiting for an IP (cloud-init installs VMware Tools first)…"
ip=$(timeout 900 "$VMRUN" -T ws getGuestIPAddress "$vmx" -wait 2>/dev/null || true)
echo "ip: ${ip:-unknown}"
[ -n "$ip" ] && echo "ssh -i .lab/vm_ed25519 -o StrictHostKeyChecking=accept-new lab@$ip"
