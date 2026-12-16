#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab: an empty VMware VM that boots from the network (PXE on VMnet8), for network-install
# tests. The MAC is fixed so lab-pxe-dhcp.ps1's VMware DHCP entry points it at the MDM's TFTP.
#
#   sh server/deploy/lab-pxe-vm.sh mdm-pxe-ubuntu 00:50:56:3a:10:01 ubuntu-64 6144
#   sh server/deploy/lab-pxe-vm.sh mdm-pxe-win    00:50:56:3a:10:02 windows11-64 8192
#
# FIRMWARE=bios makes a BIOS VM, which lab-pxe-dhcp.ps1's default boot file is for. The default, efi,
# needs `lab-pxe-dhcp.ps1 -BootFile netboot.xyz.efi`: with the wrong one the VM never reaches the menu.
#
# Creates the VM only; start it with vmrun once no other lab VM runs (one at a time).
set -eu
name=${1:?usage: lab-pxe-vm.sh <name> <mac> <guestOS> [memory MB] [disk GB]}
mac=${2:?mac}
guest=${3:?guestOS}
mem=${4:-6144}
disk=${5:-64}
FIRMWARE=${FIRMWARE:-efi}
case "$FIRMWARE" in efi | bios) ;; *) echo "FIRMWARE is efi or bios" >&2; exit 1 ;; esac
LAB_VMS=${LAB_VMS:-/f/VirtualMachines/mydm-lab}
VDM=${VDM:-"/c/Program Files/VMware/VMware Workstation/vmware-vdiskmanager.exe"}
dir="$LAB_VMS/$name"
[ -e "$dir/$name.vmx" ] && { echo "exists: $dir/$name.vmx" >&2; exit 1; }
mkdir -p "$dir"
win() { cygpath -w "$1" 2>/dev/null || echo "$1"; }
# Growable single-file disk: takes space only as the install writes. SATA, not NVMe: when the host
# SSD stalls writes for seconds, the virtual NVMe controller resets and DISM fails (MEMORY.md).
"$VDM" -c -s "${disk}GB" -a lsilogic -t 0 "$(win "$dir/disk.vmdk")" >/dev/null
# No .vmem file: writing one to the USB hard disk took 3 minutes before the VM powered on.
cat > "$dir/$name.vmx" <<EOF
.encoding = "UTF-8"
config.version = "8"
virtualHW.version = "21"
displayName = "$name"
guestOS = "$guest"
firmware = "$FIRMWARE"
uefi.secureBoot.enabled = "FALSE"
memsize = "$mem"
mainMem.useNamedFile = "FALSE"
numvcpus = "2"
sata0.present = "TRUE"
sata0:0.present = "TRUE"
sata0:0.fileName = "disk.vmdk"
pciBridge0.present = "TRUE"
pciBridge4.present = "TRUE"
pciBridge4.virtualDev = "pcieRootPort"
pciBridge4.functions = "8"
pciBridge5.present = "TRUE"
pciBridge5.virtualDev = "pcieRootPort"
pciBridge5.functions = "8"
ethernet0.present = "TRUE"
ethernet0.connectionType = "nat"
ethernet0.virtualDev = "e1000e"
ethernet0.addressType = "static"
ethernet0.address = "$mac"
uuid.action = "create"
msg.autoAnswer = "TRUE"
EOF
# Show it in VMware Workstation's library (owner's rule): opening the .vmx once registers it.
WS=${WS:-"/c/Program Files/VMware/VMware Workstation/vmware.exe"}
[ -x "$WS" ] && ("$WS" "$(win "$dir/$name.vmx")" >/dev/null 2>&1 &)
echo "created $dir/$name.vmx (MAC $mac, ${mem} MB, ${disk} GB thin disk)"
