#!/bin/sh
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: rebuild a Windows lab VM's config ISO (setup.ps1, key, certificate, answer file) and
# restart the VM, so changes to server/deploy/lab-win-setup.ps1 apply without reinstalling Windows
# (the setup runs as a startup task from that ISO at every boot).
#   sh server/deploy/lab-win-reconfig.sh <name>
set -eu
name=${1:?usage: lab-win-reconfig.sh <name>}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
LAB_VMS=${LAB_VMS:-/c/VirtualMachines/mydm-lab}
VMRUN="/c/Program Files (x86)/VMware/VMware Workstation/vmrun.exe"
dir="$LAB_VMS/$name"
vmx="C:\\VirtualMachines\\mydm-lab\\$name\\$name.vmx"
"$VMRUN" -T ws stop "$vmx" hard 2>/dev/null || true
mkdir -p "$dir/config"
cp "$ROOT/.lab/vm_ed25519.pub" "$dir/config/lab_key.pub"
cp "$ROOT/.lab/codesign.cer" "$dir/config/codesign.cer"
cp "$ROOT/server/deploy/lab-win-setup.ps1" "$dir/config/setup.ps1"
sed -e "s/@NAME@/$name/g" -e "s/@PASS@/$(cat "$ROOT/.lab/win-lab.pass")/g" "$ROOT/server/deploy/lab-win-autounattend.xml" > "$dir/config/autounattend.xml"
rm -f "$dir/config.iso"
MSYS_NO_PATHCONV=1 wsl.exe -d podman-machine-default -u root -- podman run --rm -v "/mnt$dir:/vm" docker.io/library/debian:bookworm-slim sh -c \
  "apt-get update -qq >/dev/null && apt-get install -y -qq genisoimage >/dev/null 2>&1 && genisoimage -quiet -output /vm/config.iso -volid MDMCONFIG -joliet -rock /vm/config"
rm -f "$dir/config/autounattend.xml"
"$VMRUN" -T ws start "$vmx" nogui
echo "restarted $name with the new setup"
