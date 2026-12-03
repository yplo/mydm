# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Build the WinUI 3 App Store (C++/WinRT) and collect what it needs to run into one folder, which
# build-msi.sh installs as <agent dir>\store\ (STORE_DIR).
#   powershell -File ui/mdm-store/build.ps1 [-Platform x64|Win32|ARM64] [-Out <folder>]
# Needs Visual Studio 2022 (or its Build Tools) with the C++ desktop tools and a Windows 10 SDK.
param(
    [string]$Platform = "x64",
    [string]$Configuration = "Release",
    [string]$Out = ""
)
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $Out) { $Out = Join-Path $here "dist\$Platform" }
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$msb = & $vswhere -latest -products * -requires Microsoft.Component.MSBuild -find "MSBuild\**\Bin\MSBuild.exe" | Select-Object -First 1
if (-not $msb) { $msb = "${env:ProgramFiles}\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe" }
$proj = Join-Path $here "MyDM.Store.vcxproj"
& $msb $proj -t:restore -p:RestorePackagesConfig=true "-p:Platform=$Platform" -v:m -nologo
if ($LASTEXITCODE) { exit $LASTEXITCODE }
& $msb $proj "-p:Configuration=$Configuration" "-p:Platform=$Platform" -m:4 -v:m -nologo
if ($LASTEXITCODE) { exit $LASTEXITCODE }
$bin = Join-Path $here "bin\$Platform\$Configuration"
if (Test-Path $Out) { Remove-Item -Recurse -Force $Out }
New-Item -ItemType Directory -Force $Out | Out-Null
# Everything the app loads at run time; not the linker's or debugger's files.
Get-ChildItem $bin -Recurse -File | Where-Object { $_.Extension -notin ".pdb", ".lib", ".exp", ".ilk", ".winmd" } | ForEach-Object {
    $rel = $_.FullName.Substring($bin.Length).TrimStart('\')
    $dest = Join-Path $Out $rel
    New-Item -ItemType Directory -Force (Split-Path -Parent $dest) | Out-Null
    Copy-Item $_.FullName $dest
}
$mb = (Get-ChildItem $Out -Recurse | Measure-Object Length -Sum).Sum / 1MB
Write-Host ("App Store in {0} ({1:N0} MB)" -f $Out, $mb)
