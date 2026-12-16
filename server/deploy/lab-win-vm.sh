#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Create and start a Windows 11 lab VM in VMware Workstation with an unattended install:
#
#   sh server/deploy/lab-win-vm.sh <name> <Windows 11 ISO>
#
# Windows Server evaluation ISOs (CIS member-server runs): set IMAGE to the image NAME in the ISO's
# sources/install.wim (Desktop Experience is "Windows Server 2025 SERVERSTANDARD", or 2022; the
# "Standard Evaluation (Desktop Experience)" label Setup shows is not the name, and a wrong name
# stalls Setup before it touches the disk), KEY to empty (evaluations need none) and GUEST_OS, e.g.
#   IMAGE="Windows Server 2025 SERVERSTANDARD" KEY= GUEST_OS=windows2022srvNext-64 LAB_VMS=/f/LabVMs \
#     sh server/deploy/lab-win-vm.sh mdm-srv2025 <ISO>
#
# BIOS firmware (so setup starts from the DVD without a key press), TPM/Secure Boot checks bypassed
# through LabConfig, local admin `lab` with a random password kept in .lab/win-lab.pass (a lab test
# credential, never reused), and at first logon: OpenSSH server with only the lab key
# (.lab/vm_ed25519.pub) and the lab code-signing certificate trusted, so signed lab MSIs install.
# VMware Tools come from Workstation's windows.iso (so vmrun can reach the guest). Setup takes
# 15-30 minutes. Then:  ssh -i .lab/vm_ed25519 lab@<ip>
set -eu
name=${1:?usage: lab-win-vm.sh <name> <iso>}
iso=${2:?usage: lab-win-vm.sh <name> <iso>}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
LAB_VMS=${LAB_VMS:-/f/VirtualMachines/mydm-lab}
VMW="/c/Program Files/VMware/VMware Workstation"
dir="$LAB_VMS/$name"
[ -e "$dir/$name.vmx" ] && { echo "exists: $dir/$name.vmx" >&2; exit 1; }
[ -f "$ROOT/.lab/vm_ed25519.pub" ] || ssh-keygen -q -t ed25519 -N "" -C mydm-lab-agent-tests -f "$ROOT/.lab/vm_ed25519"
[ -f "$ROOT/.lab/codesign.cer" ] || { echo "run agent/packaging/lab-codesign.sh first" >&2; exit 1; }
[ -f "$ROOT/.lab/win-lab.pass" ] || { printf 'Lab-%s' "$(head -c 18 /dev/urandom | base64 | tr -d '/+=\n')" > "$ROOT/.lab/win-lab.pass"; }
pass=$(cat "$ROOT/.lab/win-lab.pass")
mkdir -p "$dir/config"

cp "$ROOT/.lab/vm_ed25519.pub" "$dir/config/lab_key.pub"
cp "$ROOT/.lab/codesign.cer" "$dir/config/codesign.cer"
cp "$ROOT/server/deploy/lab-win-setup.ps1" "$dir/config/setup.ps1"
IMAGE=${IMAGE:-Windows 11 Pro}
KEY=${KEY-VK7JG-NPHTM-C97JM-9MPGT-3V66T}
if [ -n "$KEY" ]; then pk="<ProductKey><Key>$KEY</Key><WillShowUI>Never</WillShowUI></ProductKey>"; else pk=""; fi
sed -e "s/@NAME@/$name/g" -e "s/@PASS@/$pass/g" -e "s|@IMAGE@|$IMAGE|g" -e "s|@LOCALE@|${LOCALE:-en-GB}|g" -e "s|@PRODUCTKEY@|$pk|g" "$ROOT/server/deploy/lab-win-autounattend.xml" > "$dir/config/autounattend.xml"

in_wsl() { printf '/mnt%s' "$1"; }
MSYS_NO_PATHCONV=1 wsl.exe -d "${MACHINE:-podman-machine-default}" -u root -- podman run --rm -v "$(in_wsl "$dir"):/vm" \
  docker.io/library/debian:bookworm-slim sh -c "apt-get update -qq >/dev/null && apt-get install -y -qq genisoimage >/dev/null 2>&1 &&
  genisoimage -quiet -output /vm/config.iso -volid MDMCONFIG -joliet -rock /vm/config"
rm -f "$dir/config/autounattend.xml"   # holds the password; the ISO copy is enough

win() { printf '%s' "$1" | sed 's|^/\([a-z]\)/|\1:/|' | tr '/' '\\'; }
"$VMW/vmware-vdiskmanager.exe" -c -s 64GB -a lsilogic -t 0 "$(win "$dir/disk.vmdk")" >/dev/null
cat > "$dir/$name.vmx" <<EOF
.encoding = "UTF-8"
config.version = "8"
virtualHW.version = "21"
displayName = "$name"
guestOS = "${GUEST_OS:-windows11-64}"
firmware = "bios"
memsize = "4096"
numvcpus = "2"
sata0.present = "TRUE"
sata0:0.present = "TRUE"
sata0:0.fileName = "disk.vmdk"
sata0:1.present = "TRUE"
sata0:1.deviceType = "cdrom-image"
sata0:1.fileName = "$(win "$iso")"
sata0:2.present = "TRUE"
sata0:2.deviceType = "cdrom-image"
sata0:2.fileName = "config.iso"
sata0:3.present = "TRUE"
sata0:3.deviceType = "cdrom-image"
sata0:3.fileName = "$(win "$VMW/windows.iso")"
pciBridge0.present = "TRUE"
pciBridge4.present = "TRUE"
pciBridge4.virtualDev = "pcieRootPort"
pciBridge4.functions = "8"
ethernet0.present = "TRUE"
ethernet0.connectionType = "nat"
ethernet0.virtualDev = "e1000e"
ethernet0.addressType = "generated"
usb.present = "TRUE"
ehci.present = "TRUE"
usb_xhci.present = "TRUE"
svga.present = "TRUE"
tools.syncTime = "TRUE"
uuid.action = "create"
msg.autoAnswer = "TRUE"
bios.bootOrder = "hdd,cdrom"
EOF
vmx=$(win "$dir/$name.vmx")
"$VMW/vmrun.exe" -T ws start "$vmx" nogui
# Show it in VMware Workstation's library (owner's rule): opening the .vmx once registers it.
("$VMW/vmware.exe" "$vmx" >/dev/null 2>&1 &)
echo "started $vmx: unattended Windows setup running (15-30 minutes)"
