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
#
# Tests on Windows reach their PostgreSQL inside the Podman machine, and each new connection there
# needs 512 KB of the machine's memory in one piece. When none is left, connections hang and tests
# fail after 30 seconds with "pool timed out" or a 500. So before the command the script makes room
# when there is little (it drops the machine's file cache and compacts its memory; nothing is
# stopped), and after it says how many connections failed that way while the command ran. It does
# this only while the machine runs, never starts it, and never fails a job over it. It never runs
# `sync` (26 Dec 2026: with a file system whose server had gone, `sync` hung in the kernel for
# hours and held the queue), and gives the whole step 25 seconds: then it ends the wsl.exe it
# started, only that one, and the job goes on without the room.
# MDM_BUILD_WSL names another WSL distribution; `none` turns it off.
#
# Development builds share compiled crates through sccache (28 Dec 2026), so a new branch folder
# doesn't compile everything again. It works where sccache.exe is in E:\BuildCache\sccache
# (MDM_BUILD_CACHE_DIR names another folder), which also holds the cache, at most 20 GB.
# Our own crates are compiled incrementally as before and not cached, so a small rebuild stays fast;
# with CARGO_INCREMENTAL=0, best for one full run in a new folder, they come from the cache too.
# MDM_BUILD_CACHE=off turns it off. It is also off for a command with --release or -r, with
# MDM_AGENT_VERSION set, with a RUSTC_WRAPPER or CARGO_INCREMENTAL=1 of the caller's own, and behind
# another lock file; the scripts that make packages turn it off themselves. Containers never see it.
# The job goes on without the cache when its server doesn't start, and when the server dies on the way.
# The main checkout may be reached through a junction: since MyDM's folders moved to E: (docs/LAB-SETUP.md
# "Folders on E:"), F:\Development\mydm is a junction to E:\Development\mydm. The lock goes beside the
# folder the checkout really is, so a worktree and the main checkout find the same lock whichever path
# they were started from, and the lock never depends on the drive the junction is on.
function Resolve-Real([string]$path) {
    $parts = @($path -split '[\\/]' | Where-Object { $_ })
    $real = $parts[0]
    foreach ($part in $parts | Select-Object -Skip 1) {
        $real = Join-Path $real $part
        $item = Get-Item -LiteralPath $real -Force -ErrorAction SilentlyContinue
        if ($item -and ($item.LinkType -eq 'Junction' -or $item.LinkType -eq 'SymbolicLink') -and $item.Target) {
            $real = @($item.Target)[0]
        }
    }
    $real
}
$lock = $env:MDM_BUILD_LOCK
if (-not $lock) {
    $git = git -C $PSScriptRoot rev-parse --path-format=absolute --git-common-dir
    if (-not $git) { Write-Output 'no git checkout around this script: set MDM_BUILD_LOCK'; exit 2 }
    $lock = Join-Path (Resolve-Real (Split-Path (Split-Path $git))) '.mydm-build.lock'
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
        $older = @(Get-ChildItem -LiteralPath $queue -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -lt $name })
        # A ticket nobody holds open belongs to no waiter. Delete-on-close can miss: on 28 Dec 2026 the
        # USB disk the lock was on dropped out and came back while a waiter held its ticket; Windows
        # couldn't delete the file through the old handle, and every later waiter stood behind it. A
        # live waiter holds its ticket open sharing only Delete, so an open that shares nothing fails
        # for it and succeeds only for a dead ticket; the open deletes that ticket as it closes. A
        # ticket is opened in the same call that creates it, so a new one is never taken for dead,
        # and tickets younger than a minute are left alone all the same.
        foreach ($t in $older) {
            if (([DateTime]::UtcNow - $t.CreationTimeUtc).TotalSeconds -lt 60) { continue }
            try {
                $dead = [IO.FileStream]::new($t.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read,
                    [IO.FileShare]::None, 1, [IO.FileOptions]::DeleteOnClose)
                $dead.Dispose()
                Write-Step "cleared the ticket $($t.Name) that no waiter held"
            } catch { }
        }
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
    # If the disk came back under the open handle, closing it deletes nothing: remove our own ticket.
    Remove-Item -LiteralPath (Join-Path $queue $name) -Force -ErrorAction SilentlyContinue
}

# Runs a shell script in the Podman machine and returns what it prints; nothing when the machine
# isn't running or doesn't answer in time.
$machine = if ($env:MDM_BUILD_WSL) { $env:MDM_BUILD_WSL } else { 'podman-machine-default' }
function Invoke-Machine([string]$script, [int]$seconds) {
    if ($machine -eq 'none') { return }
    $run = {
        param($arguments, $limit)
        $start = [Diagnostics.ProcessStartInfo]::new('wsl.exe', $arguments)
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardOutput = $true
        $start.EnvironmentVariables['WSL_UTF8'] = '1'
        $p = [Diagnostics.Process]::Start($start)
        $text = $p.StandardOutput.ReadToEndAsync()
        if (-not $p.WaitForExit($limit * 1000)) { $p.Kill(); return }
        if ($p.ExitCode -eq 0 -and $text.Wait(2000)) { $text.Result }
    }
    try {
        # `wsl -d` starts a stopped distribution, so look first.
        $running = (& $run '--list --running --quiet' 10) -split '\r?\n' | ForEach-Object { $_.Trim() }
        if ($running -notcontains $machine) { return }
        $coded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($script))
        & $run "-d $machine -u root -- sh -c `"echo $coded | base64 -d | sh`"" $seconds
    } catch { }
}

# Free pieces of 512 KB, from /proc/buddyinfo (the columns after the zone are orders 0 to 10).
$room = @'
free() { awk '{ n += $12 + 2 * $13 + 4 * $14 + 8 * $15 } END { print n + 0 }' /proc/buddyinfo; }
before=$(free)
if [ "$before" -lt 256 ]; then
  timeout 10 sh -c 'echo 1 > /proc/sys/vm/drop_caches'
  timeout 10 sh -c 'echo 1 > /proc/sys/vm/compact_memory'
fi
echo "$before $(free) $(date +%s)"
'@ -replace "`r", ''
$began = $null
$made = "$(Invoke-Machine $room 25)".Trim() -split ' '
if ($made.Count -eq 3) {
    $began = $made[2]
    if ($made[0] -ne $made[1]) {
        Write-Output "Podman machine: made room for new connections ($($made[0]) free pieces of 512 KB, now $($made[1]))"
    }
}

# Runs sccache with a time limit; true when it ended well. Only the process started here is ended.
function Invoke-Sccache([string]$arguments, [int]$seconds) {
    try {
        $start = [Diagnostics.ProcessStartInfo]::new($sccache, $arguments)
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $p = [Diagnostics.Process]::Start($start)
        if (-not $p.WaitForExit($seconds * 1000)) { $p.Kill(); return $false }
        return $p.ExitCode -eq 0
    } catch { return $false }
}

$cacheDir = if ($env:MDM_BUILD_CACHE_DIR) { $env:MDM_BUILD_CACHE_DIR } else { 'E:\BuildCache\sccache' }
$sccache = Join-Path $cacheDir 'sccache.exe'
$cached = $false
if ($env:MDM_BUILD_CACHE -ne 'off' -and (Split-Path $lock -Leaf) -eq '.mydm-build.lock' -and
    -not $env:RUSTC_WRAPPER -and $env:CARGO_INCREMENTAL -ne '1' -and -not $env:MDM_AGENT_VERSION -and
    -not ($args | Where-Object { "$_" -match '(^|\s)(--release|-r)(\s|$)' }) -and (Test-Path -LiteralPath $sccache)) {
    $env:SCCACHE_DIR = Join-Path $cacheDir 'cache'
    $env:SCCACHE_CACHE_SIZE = '20G'
    $env:SCCACHE_SERVER_PORT = '4327'
    $env:SCCACHE_IDLE_TIMEOUT = '1800'
    # Without this a build stops when the server goes away; with it the crate is compiled directly.
    $env:SCCACHE_IGNORE_SERVER_IO_ERROR = '1'
    # The same crate in another worktree counts as the same, except where it builds its own folder's
    # path in: a test must never read another worktree's files.
    $env:SCCACHE_BASEDIRS_GIT_ROOT = 'true'
    $env:SCCACHE_BASEDIRS_VERBATIM_ENV_DEPS = 'CARGO_MANIFEST_DIR,CARGO_MANIFEST_PATH'
    # One left by a job that was ended would hold that job's settings.
    $null = Invoke-Sccache '--stop-server' 10
    $cached = Invoke-Sccache '--start-server' 20
    if ($cached) {
        $env:RUSTC_WRAPPER = $sccache
    } else {
        Write-Output 'build cache: sccache did not start, building without it'
    }
}

$code = 1
Write-Step 'locked'
try {
    $command = $args[0]
    $rest = @($args | Select-Object -Skip 1)
    & $command @rest
    $code = $LASTEXITCODE
    Write-Step "ended with $code"
    if ($began) {
        $failed = "journalctl -k -o short-iso --since @$began 2>/dev/null | grep 'page allocation failure: order:7' | cut -c12-19 | tr '\n' ' '"
        $times = "$(Invoke-Machine $failed 30)".Trim()
        if ($times) {
            $count = ($times -split ' ').Count
            Write-Output "Podman machine: no 512 KB piece of memory left for a new connection while this ran, at $times"
            Write-Output 'A test that failed at such a time with "pool timed out" or a 500 after 30 seconds lost its database connection: run it again before looking for a bug (docs/LAB-SETUP.md).'
            Write-Step "lost connections into the Podman machine: $count"
        }
    }
} finally {
    if ($cached) { $null = Invoke-Sccache '--stop-server' 10 }
    $handle.Dispose()
    Write-Step 'released'
}
Write-Step 'exit'
exit $code
