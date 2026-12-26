# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
# Lab only, sourced by lab scripts: ends one background program the script started itself, and
# nothing else (AGENTS.md "Ending processes on Windows"). Git Bash's `kill` on a Windows program
# also ends every process whose parent has the same ID, and Windows gives IDs out again.
#
#   ssh -N … & note_started $!     # once the program runs
#   end_started                    # ends it when its start time and command line still match
#
# Elsewhere (no Windows process behind the shell's ID) it is an ordinary `kill`.

# One process as `<start time> <command line>`, nothing when it is gone.
started_look='$p = Get-CimInstance Win32_Process -Filter "ProcessId=$env:STARTED_WIN"
  $is = if ($p) { $p.CreationDate.ToString("o") + " " + $p.CommandLine }'

note_started() { # note_started <shell's process ID>
  started_pid=$1 started_win='' started_is=''
  [ -r "/proc/$1/winpid" ] || return 0
  sleep 1 # the shell's copy of itself has become the program by then
  started_win=$(cat "/proc/$1/winpid" 2>/dev/null) || return 0
  started_is=$(STARTED_WIN=$started_win powershell -NoProfile -Command "$started_look; \$is" | tr -d '\r')
}

end_started() {
  [ -n "${started_pid:-}" ] || return 0
  if [ -z "$started_win" ] && [ ! -d /proc/registry ]; then # not Git Bash: an ordinary Unix process
    kill "$started_pid" 2>/dev/null
    wait "$started_pid" 2>/dev/null
  elif [ -z "$started_is" ]; then
    echo "process $started_pid was not found when it started; if it still runs, end it by hand" >&2
  elif STARTED_WIN=$started_win STARTED_IS=$started_is powershell -NoProfile -Command "$started_look
    if (-not \$is) { exit 0 }
    if (\$is -cne \$env:STARTED_IS) { exit 3 }
    Stop-Process -Id \$env:STARTED_WIN -Force"; then
    wait "$started_pid" 2>/dev/null
  else
    echo "process $started_win was left alone: it is another program now, or could not be ended" >&2
  fi
  started_pid=''
}
