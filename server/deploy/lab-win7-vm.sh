#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: create and start a Windows 7 SP1 x64 lab VM in VMware Workstation with an unattended
# install (PLAN.md "Windows 7, 8 and 8.1 agent"):
#
#   sh server/deploy/lab-win7-vm.sh <name> <Windows 7 SP1 x64 ISO, Ultimate or Enterprise for BitLocker> <prerequisites folder>
#
# The prerequisites folder holds what the agent needs on Windows 7, downloaded from Microsoft:
# windows6.1-kb4490628-x64.msu, windows6.1-kb4474419-v3-x64.msu, ndp48-x86-x64-allos-enu.exe and
# Win7AndW2K8R2-KB3191566-x64.msu (from WMF 5.1's zip). They go on the config ISO with
# lab-win7-setup.ps1, which installs them (two restarts) and then runs the lab shell
# (lab-win7-shell.py: Windows 7 has no OpenSSH, and current VMware Tools don't support it).
# INDEX picks the edition in install.wim (Microsoft's x64 SP1 DVDs: 1 Home Basic, 2 Home Premium,
# 3 Professional, 4 Ultimate, the default; single-edition ISOs: 1).
# Local admin `lab` with the password from .lab/win-lab.pass, signed in automatically.
# BIOS, SATA disk (Windows 7 has AHCI but no NVMe driver), e1000 network (no e1000e driver).
# Setup and both restarts take 30-45 minutes. Find the VM's address in
# C:\ProgramData\VMware\vmnetdhcp.leases by its MAC, or wait for "ready" in the shell's log.
#
# Keep it for the next run; remove a broken one: vmrun stop <vmx> hard; vmrun deleteVM <vmx>; rm -rf the VM folder.
set -eu
name=${1:?usage: lab-win7-vm.sh <name> <iso> <prerequisites folder>}
iso=${2:?usage: lab-win7-vm.sh <name> <iso> <prerequisites folder>}
pre=${3:?usage: lab-win7-vm.sh <name> <iso> <prerequisites folder>}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
MAIN=${MAIN:-$ROOT}
LAB_VMS=${LAB_VMS:-/e/VirtualMachines/mydm-lab}
VMW=${VMW:-"/c/Program Files/VMware/VMware Workstation"}
[ -x "$VMW/vmrun.exe" ] || VMW="/c/Program Files (x86)/VMware/VMware Workstation"
# WIN=8.1: Windows 8.1 (Microsoft's x64 DVD; installed with the public KMS client key of 8.1 Pro and
# left unactivated). Its prerequisites folder holds Windows8.1-KB2919442-x64.msu,
# Windows8.1-KB2919355-x64.msu and Win8.1AndW2K12R2-KB3191564-x64.msu (WMF 5.1).
WIN=${WIN:-7}
dir="$LAB_VMS/$name"
[ -e "$dir/$name.vmx" ] && { echo "exists: $dir/$name.vmx" >&2; exit 1; }
[ -f "$MAIN/.lab/codesign.cer" ] || { echo "run agent/packaging/lab-codesign.sh first" >&2; exit 1; }
[ -f "$MAIN/.lab/win-lab.pass" ] || { printf 'Lab-%s' "$(head -c 18 /dev/urandom | base64 | tr -d '/+=\n')" > "$MAIN/.lab/win-lab.pass"; }
[ -f "$MAIN/.lab/win7-shell.token" ] || head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$MAIN/.lab/win7-shell.token"
pass=$(cat "$MAIN/.lab/win-lab.pass")
mkdir -p "$dir/config/prereq"
if [ "$WIN" = 8.1 ]; then
  prereqs="Windows8.1-KB2919442-x64.msu Windows8.1-KB2919355-x64.msu Win8.1AndW2K12R2-KB3191564-x64.msu"
  guest=windows8-64 key='<ProductKey><Key>GCRJD-8NW9H-F2CDX-CCM8D-9D6T9</Key><WillShowUI>OnError</WillShowUI></ProductKey>'
  oobe='<HideOnlineAccountScreens>true</HideOnlineAccountScreens><HideLocalAccountScreen>true</HideLocalAccountScreen>'
  sel='<Key>/IMAGE/NAME</Key><Value>Windows 8.1 Pro</Value>'
else
  prereqs="windows6.1-kb4490628-x64.msu windows6.1-kb4474419-v3-x64.msu ndp48-x86-x64-allos-enu.exe Win7AndW2K8R2-KB3191566-x64.msu"
  guest=windows7-64 key= oobe= sel="<Key>/IMAGE/INDEX</Key><Value>${INDEX:-4}</Value>"
fi
for f in $prereqs; do
  src=$(find "$pre" -name "$f" | head -1)
  [ -n "$src" ] || { echo "missing $f in $pre" >&2; exit 1; }
  cp "$src" "$dir/config/prereq/"
done
cp "$MAIN/.lab/codesign.cer" "$dir/config/codesign.cer"
cp "$MAIN/.lab/win7-shell.token" "$dir/config/shell.token"
cp "$ROOT/server/deploy/lab-win7-setup.ps1" "$dir/config/setup.ps1"
sed -e "s/@NAME@/$name/g" -e "s/@PASS@/$pass/g" -e "s|<Key>/IMAGE/INDEX</Key><Value>@INDEX@</Value>|$sel|" -e "s|@PRODUCTKEY@|$key|" -e "s|@OOBE81@|$oobe|" "$ROOT/server/deploy/lab-win7-autounattend.xml" > "$dir/config/autounattend.xml"

in_wsl() { printf '/mnt%s' "$1"; }
MSYS_NO_PATHCONV=1 wsl.exe -d podman-machine-default -u root -- podman run --rm -v "$(in_wsl "$dir"):/vm" \
  docker.io/library/debian:bookworm-slim sh -c "apt-get update -qq >/dev/null && apt-get install -y -qq genisoimage >/dev/null 2>&1 &&
  genisoimage -quiet -output /vm/config.iso -volid MDMCONFIG -joliet -rock /vm/config"
rm -rf "$dir/config"   # holds the password and the token; the ISO copy is enough

win() { printf '%s' "$1" | sed 's|^/\([a-z]\)/|\1:/|' | tr '/' '\\'; }
"$VMW/vmware-vdiskmanager.exe" -c -s 40GB -a lsilogic -t 0 "$(win "$dir/disk.vmdk")" >/dev/null
# A small data disk for the BitLocker recovery key check (Ultimate and Enterprise have BitLocker).
"$VMW/vmware-vdiskmanager.exe" -c -s 1GB -a lsilogic -t 0 "$(win "$dir/data.vmdk")" >/dev/null
cat > "$dir/$name.vmx" <<EOF
.encoding = "UTF-8"
config.version = "8"
virtualHW.version = "21"
displayName = "$name"
guestOS = "$guest"
firmware = "bios"
memsize = "3072"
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
sata0:3.fileName = "data.vmdk"
ethernet0.present = "TRUE"
ethernet0.connectionType = "nat"
ethernet0.virtualDev = "e1000"
ethernet0.addressType = "generated"
usb.present = "TRUE"
ehci.present = "TRUE"
svga.present = "TRUE"
uuid.action = "create"
msg.autoAnswer = "TRUE"
bios.bootOrder = "hdd,cdrom"
EOF
vmx=$(win "$dir/$name.vmx")
"$VMW/vmrun.exe" -T ws start "$vmx" nogui
# Show it in Workstation's library (AGENTS.md: register every lab VM).
"$VMW/vmware.exe" "$vmx" >/dev/null 2>&1 &
echo "started $vmx: unattended Windows $WIN setup, then prerequisites (30-45 minutes)"
