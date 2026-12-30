# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Build the Windows 7, 8 and 8.1 agent and tray (PLAN.md "Windows 7, 8 and 8.1 agent").
#
# Rust's standard library on the normal Windows targets needs Windows 10, so this build uses the
# tier-3 targets x86_64-win7-windows-msvc and i686-win7-windows-msvc: nightly Rust with the
# standard library rebuilt (-Z build-std). Needs Visual Studio's C++ build tools, like the normal
# Windows build, and once: rustup toolchain install nightly --profile minimal -c rust-src
# (MDM_WIN7_TOOLCHAIN names another toolchain; GitHub's agent-windows7 job pins a dated one).
#
#   powershell -File agent\packaging\build-win7.ps1 [-Arch x86_64|i686|all] [-Jobs 6] [-Debug]
#
# Output: agent\dist\win7-<arch>\mdm-agent.exe, mdm-tray.exe and mdm_credprov.dll (sign-in tile), each
# checked by win7-imports.ps1 to import only what Windows 7 SP1 has (the build fails otherwise). Then the MSI (in podman):
#   VARIANT=win7 sh agent/packaging/build.sh msi agent/dist/win7-x86_64/mdm-agent.exe x86_64
# The target directory defaults to E:\BuildCache\mydm-win7-target (MDM_WIN7_TARGET_DIR);
# delete it when done, it holds a rebuilt standard library per target.
param(
    [ValidateSet('x86_64', 'i686', 'all')][string]$Arch = 'x86_64',
    [int]$Jobs = 6,
    [switch]$Debug
)
$ErrorActionPreference = 'Stop'
# Packages never come from the shared build cache (AGENTS.md "Build limits").
$env:RUSTC_WRAPPER = $null
$root = Resolve-Path (Join-Path $PSScriptRoot '..\..')
$targetDir = if ($env:MDM_WIN7_TARGET_DIR) { $env:MDM_WIN7_TARGET_DIR } else { 'E:\BuildCache\mydm-win7-target' }
$toolchain = if ($env:MDM_WIN7_TOOLCHAIN) { $env:MDM_WIN7_TOOLCHAIN } else { 'nightly' }
$arches = if ($Arch -eq 'all') { @('x86_64', 'i686') } else { @($Arch) }
$profileArgs = if ($Debug) { @() } else { @('--release') }
$profileDir = if ($Debug) { 'debug' } else { 'release' }
# Several threads share this PC: build at low priority (AGENTS.md "Build limits").
(Get-Process -Id $PID).PriorityClass = 'BelowNormal'
Push-Location (Join-Path $root 'server')
try {
    foreach ($a in $arches) {
        $target = "$a-win7-windows-msvc"
        $cargoArgs = @("+$toolchain", 'build', '-Z', 'build-std=std,panic_abort', '--target', $target,
            '-j', "$Jobs", '--target-dir', $targetDir) + $profileArgs + @('-p', 'mdm-agent', '-p', 'mdm-tray', '-p', 'mdm-user-sync', '-p', 'mdm-credprov')
        & cargo @cargoArgs
        if ($LASTEXITCODE -ne 0) { throw "cargo build for $target failed" }
        $out = Join-Path $root "agent\dist\win7-$a"
        New-Item -ItemType Directory -Force -Path $out | Out-Null
        $built = foreach ($exe in 'mdm-agent.exe', 'mdm-tray.exe', 'mdm-sync.exe', 'mdm_credprov.dll') {
            Copy-Item (Join-Path $targetDir "$target\$profileDir\$exe") $out -Force
            Join-Path $out $exe
        }
        # A function newer than Windows 7 SP1 in an import table stops the program before it
        # starts there (IsProcessCritical, 15 Dec 2026): check every one against Windows 7's DLLs.
        & (Join-Path $PSScriptRoot 'win7-imports.ps1') @built
        if ($LASTEXITCODE -ne 0) { throw "$out imports what Windows 7 doesn't have (see above); look it up at run time instead" }
        Write-Host "built $out"
    }
} finally {
    Pop-Location
}
