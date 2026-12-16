# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Runs one build at a time on a PC that several sessions share (AGENTS.md "Build limits"): waits
# for the lock file, holds it open while the command runs, and returns the command's exit code.
# Windows frees the lock by itself when this process ends, however it ends.
#
#   powershell -ExecutionPolicy Bypass -File scripts\with-build-lock.ps1 cargo test -j2 -p mdm-core
#
# The lock file is .mydm-build.lock in the folder that holds the main checkout, so every worktree
# uses the same one whatever letter the drive has. MDM_BUILD_LOCK names another lock file.
$lock = $env:MDM_BUILD_LOCK
if (-not $lock) {
    $git = git -C $PSScriptRoot rev-parse --path-format=absolute --git-common-dir
    if (-not $git) { Write-Output 'no git checkout around this script: set MDM_BUILD_LOCK'; exit 2 }
    $lock = Join-Path (Split-Path (Split-Path $git)) '.mydm-build.lock'
}
if ($args.Count -eq 0) { Write-Output 'usage: with-build-lock.ps1 <command> [arguments]'; exit 2 }
$handle = $null
while (-not $handle) {
    try { $handle = [IO.File]::Open($lock, 'OpenOrCreate', 'ReadWrite', 'None') }
    catch [IO.DirectoryNotFoundException] { Write-Output "no folder for $lock"; exit 2 }
    catch [IO.IOException] { Start-Sleep -Seconds 30 }
}
$code = 1
try {
    $command = $args[0]
    $rest = @($args | Select-Object -Skip 1)
    & $command @rest
    $code = $LASTEXITCODE
} finally { $handle.Dispose() }
exit $code
