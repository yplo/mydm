# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Runs one build at a time on a PC that several sessions share (AGENTS.md "Build limits"): waits
# its turn for the lock file, holds it open while the command runs, and returns the command's exit
# code. Windows frees the lock by itself when this process ends, however it ends.
#
#   powershell -ExecutionPolicy Bypass -File scripts\with-build-lock.ps1 cargo test -j2 -p mdm-core
#
# The lock file is .mydm-build.lock in the folder that holds the main checkout, so every worktree
# uses the same one whatever letter the drive has. MDM_BUILD_LOCK names another lock file.
#
# Waiters take turns in the order they came: each one puts a ticket in the folder <lock>.queue,
# named by the time it arrived, and tries the lock only while its ticket is the oldest there. A
# ticket is open with delete-on-close, so it goes away when its waiter ends, however it ends, and a
# waiter that died never holds up the queue. Copies of this script from before the queue have no
# ticket and try the lock every 30 seconds; the waiter at the head of the queue tries every 2, so
# it nearly always gets in first.
#
# Each step goes as one line into <lock>.log: the time (UTC), the process ID, the step and the
# command, when a waiter takes its ticket, gets the lock, when its command ends, when it lets the
# lock go and when it exits. A waiter that stays in the queue then shows which step it stopped at.
# Writing that line may fail (another waiter writing at the same moment); a job never stops for it.
$lock = $env:MDM_BUILD_LOCK
if (-not $lock) {
    $git = git -C $PSScriptRoot rev-parse --path-format=absolute --git-common-dir
    if (-not $git) { Write-Output 'no git checkout around this script: set MDM_BUILD_LOCK'; exit 2 }
    $lock = Join-Path (Split-Path (Split-Path $git)) '.mydm-build.lock'
}
if ($args.Count -eq 0) { Write-Output 'usage: with-build-lock.ps1 <command> [arguments]'; exit 2 }
if (-not (Test-Path -LiteralPath (Split-Path $lock))) { Write-Output "no folder for $lock"; exit 2 }

$log = "$lock.log"
$what = ($args | ForEach-Object { "$_" }) -join ' '
function Write-Step([string]$step) {
    $line = '{0:yyyy-MM-ddTHH:mm:ssZ} {1} {2}: {3}' -f [DateTime]::UtcNow, $PID, $step, $what
    for ($try = 0; $try -lt 3; $try++) {
        try {
            # Kept to about a megabyte: the older half goes to <lock>.log.old.
            $old = Get-Item -LiteralPath $log -ErrorAction SilentlyContinue
            if ($old -and $old.Length -gt 1MB) { Move-Item -LiteralPath $log "$log.old" -Force -ErrorAction Stop }
            [IO.File]::AppendAllText($log, "$line`r`n")
            return
        } catch { Start-Sleep -Milliseconds 200 }
    }
}

$queue = "$lock.queue"
$null = New-Item -ItemType Directory -Force -Path $queue
# The arrival time in ticks, padded so names sort by it; the process ID keeps names apart.
$name = '{0:D20}-{1}' -f [DateTime]::UtcNow.Ticks, $PID
$ticket = [IO.FileStream]::new((Join-Path $queue $name), [IO.FileMode]::CreateNew, [IO.FileAccess]::ReadWrite,
    [IO.FileShare]::Delete, 1, [IO.FileOptions]::DeleteOnClose)
Write-Step 'ticket'

$handle = $null
$said = -1
try {
    while (-not $handle) {
        $ahead = @(Get-ChildItem -LiteralPath $queue -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -lt $name }).Count
        if ($ahead -ne $said) {
            if ($ahead -gt 0) { Write-Output "waiting for the build lock: $ahead ahead in the queue" }
            $said = $ahead
        }
        if ($ahead -eq 0) {
            try { $handle = [IO.File]::Open($lock, 'OpenOrCreate', 'ReadWrite', 'None') }
            catch [IO.IOException] { Start-Sleep -Seconds 2 }
        } else {
            Start-Sleep -Seconds 5
        }
    }
} finally {
    # Leaving the queue as soon as the lock is ours lets the next waiter start trying.
    $ticket.Dispose()
}

$code = 1
Write-Step 'locked'
try {
    $command = $args[0]
    $rest = @($args | Select-Object -Skip 1)
    & $command @rest
    $code = $LASTEXITCODE
    Write-Step "ended with $code"
} finally {
    $handle.Dispose()
    Write-Step 'released'
}
Write-Step 'exit'
exit $code
