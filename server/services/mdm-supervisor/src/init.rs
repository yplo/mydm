// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! PID 1 of the container: starts the supervisor proper as its child, passes signals on to it and
//! collects every process that ends.
//!
//! The kernel hands PID 1 each process whose own parent is gone (a health check that ran into its
//! timeout, a program some tool left behind), and such a process stays a zombie until PID 1 waits
//! for it. The supervisor waits only for the services it started, and collecting others in the same
//! process would take the exit codes tokio waits for, so a process of its own does it.

use std::io::Error;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, ExitStatus};
use std::sync::atomic::{AtomicI32, Ordering};

extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
    fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
}

/// SIGHUP, SIGINT, SIGQUIT, SIGTERM: the same numbers on every Linux architecture we build for.
const PASSED_ON: [i32; 4] = [1, 2, 3, 15];

/// The child, once it runs; a signal that came before waits in `EARLY`.
static CHILD: AtomicI32 = AtomicI32::new(0);
static EARLY: AtomicI32 = AtomicI32::new(0);

extern "C" fn pass_on(sig: i32) {
    match CHILD.load(Ordering::SeqCst) {
        0 => EARLY.store(sig, Ordering::SeqCst),
        // SAFETY: kill() is async-signal-safe and takes no memory of ours.
        pid => unsafe {
            kill(pid, sig);
        },
    }
}

/// As PID 1: run this program again as a child and return its exit code when it ends. `None`: this
/// isn't PID 1, or the child can't be started, so the caller goes on by itself.
pub fn take_over() -> Option<i32> {
    if std::process::id() != 1 {
        return None;
    }
    let mut args = std::env::args_os();
    args.next();
    let started = std::env::current_exe().and_then(|exe| run(Command::new(exe).args(args)));
    started
        .map_err(|e| eprintln!("mdm-supervisor: not collecting ended processes: {e}"))
        .ok()
}

/// Start `command`, pass signals on to it and collect every child that ends, until it does.
pub fn run(command: &mut Command) -> std::io::Result<i32> {
    // Until the new child is known, signals wait in `EARLY` and never go to an earlier child.
    CHILD.store(0, Ordering::SeqCst);
    let child = command.spawn()?.id() as i32;
    for sig in PASSED_ON {
        // SAFETY: `pass_on` only reads and writes atomics and calls kill(), as a handler may.
        unsafe { signal(sig, pass_on) };
    }
    CHILD.store(child, Ordering::SeqCst);
    let early = EARLY.swap(0, Ordering::SeqCst);
    if early != 0 {
        pass_on(early);
    }
    loop {
        let mut status = 0;
        // SAFETY: `status` outlives the call. Nothing else in this process waits for a child.
        let ended = unsafe { waitpid(-1, &mut status, 0) };
        if ended == child {
            let s = ExitStatus::from_raw(status);
            return Ok(s.code().unwrap_or_else(|| 128 + s.signal().unwrap_or(0)));
        }
        if ended < 0 {
            let e = Error::last_os_error();
            if e.kind() != std::io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }
}
