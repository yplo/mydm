# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only: point the PXE test VMs at the MDM's netboot TFTP server through VMware's NAT DHCP
# (VMnet8). Adds one host entry per test VM MAC to vmnetdhcp.conf, keeps a backup, and restarts
# the VMware DHCP service. Other VMs are not affected: the entries match only these MACs.
# NextServer is the lab VM mdm-labhost (lab-host-vm.sh); BootFile is the BIOS loader, netboot.xyz.efi for UEFI VMs.
# Run in an elevated PowerShell:  powershell -ExecutionPolicy Bypass -File lab-pxe-dhcp.ps1 [-Remove]
param(
    [switch]$Remove,
    [string]$NextServer = "192.168.243.10",
    [string]$BootFile = "netboot.xyz.kpxe"
)
$ErrorActionPreference = "Stop"
$conf = "C:\ProgramData\VMware\vmnetdhcp.conf"
# Static MACs set in the test VMs' .vmx files (VMware's static range 00:50:56:00-3F).
$hosts = [ordered]@{
    "mdm-pxe-ubuntu" = "00:50:56:3a:10:01"
    "mdm-pxe-win"    = "00:50:56:3a:10:02"
}
$begin = "# BEGIN MyDM PXE lab"
$end = "# END MyDM PXE lab"

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this in an elevated PowerShell (Run as administrator)."
}
$text = Get-Content $conf -Raw
Copy-Item $conf "$conf.mydm-backup-$(Get-Date -Format yyyyMMddHHmmss)"
# Drop an earlier copy of our block, then add it again unless removing.
$text = [regex]::Replace($text, "(?s)\r?\n?$([regex]::Escape($begin)).*?$([regex]::Escape($end))\r?\n?", "`r`n")
if (-not $Remove) {
    $block = @($begin)
    foreach ($h in $hosts.GetEnumerator()) {
        $block += "host $($h.Key) {"
        $block += "    hardware ethernet $($h.Value);"
        $block += "    filename `"$BootFile`";"
        $block += "    next-server $NextServer;"
        $block += "}"
    }
    $block += $end
    $text = $text.TrimEnd() + "`r`n`r`n" + ($block -join "`r`n") + "`r`n"
}
Set-Content -Path $conf -Value $text -Encoding ASCII -NoNewline
Restart-Service VMnetDHCP
Write-Host ("Done: PXE entries " + $(if ($Remove) { "removed" } else { "added" }) + "; VMware DHCP restarted.")
Get-Content $conf | Select-String "MyDM PXE" -Context 0,12
