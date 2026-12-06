# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Makes bcd-onecpu: the boot configuration MyDM hands wimboot for Windows PE of Windows 7, 8 and
# 8.1 in network installs (docs/design/windows-7-8-and-8-1-agent.md). Windows PE 3.0 started by
# wimboot crashes early (PAGE_FAULT_IN_NONPAGED_AREA, stop 0x50) on machines with more than one
# processor; `onecpu` makes it start on one. Only Windows PE uses this store: the installed
# Windows gets its own boot configuration from bcdboot, and its first-boot script clears
# `onecpu` again, so the PC runs on all its processors.
#
# A fresh store with the standard RAM-disk entries Microsoft documents for booting Windows PE
# from a WIM ("Boot to Windows PE from a network"); wimboot serves boot.sdi and boot.wim at
# these paths. Run once in an elevated PowerShell on any Windows 10 or 11, then commit the file:
#   powershell -ExecutionPolicy Bypass -File make-bcd-onecpu.ps1 [-Out bcd-onecpu]
param([string]$Out = (Join-Path $PSScriptRoot 'bcd-onecpu'))
$ErrorActionPreference = 'Stop'
function bcd { & bcdedit.exe /store $Out @args; if ($LASTEXITCODE -ne 0) { throw "bcdedit $args failed" } }
if (Test-Path $Out) { Remove-Item -Force $Out }
& bcdedit.exe /createstore $Out | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'bcdedit /createstore failed (run elevated)' }
bcd /create '{ramdiskoptions}' /d 'Ramdisk options' | Out-Null
bcd /set '{ramdiskoptions}' ramdisksdidevice boot | Out-Null
bcd /set '{ramdiskoptions}' ramdisksdipath '\boot\boot.sdi' | Out-Null
$created = & bcdedit.exe /store $Out /create /d 'MyDM Windows PE' /application osloader
$guid = [regex]::Match(($created -join ' '), '\{[0-9a-fA-F-]{36}\}').Value
if (-not $guid) { throw "no loader id in: $created" }
bcd /set $guid device 'ramdisk=[boot]\sources\boot.wim,{ramdiskoptions}' | Out-Null
bcd /set $guid osdevice 'ramdisk=[boot]\sources\boot.wim,{ramdiskoptions}' | Out-Null
bcd /set $guid path '\windows\system32\boot\winload.exe' | Out-Null
bcd /set $guid systemroot '\windows' | Out-Null
bcd /set $guid detecthal yes | Out-Null
bcd /set $guid winpe yes | Out-Null
bcd /set $guid onecpu yes | Out-Null
bcd /create '{bootmgr}' /d 'Windows Boot Manager' | Out-Null
bcd /set '{bootmgr}' timeout 0 | Out-Null
bcd /set '{bootmgr}' displayorder $guid | Out-Null
bcd /set '{bootmgr}' default $guid | Out-Null
& bcdedit.exe /store $Out /enum all
Write-Host "wrote $Out ($((Get-Item $Out).Length) bytes)"
