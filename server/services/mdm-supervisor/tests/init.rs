// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! PID 1's part (src/init.rs) in a process of its own, which takes in orphans like PID 1 does.
//! One test only: it waits for every child of this process.
#![cfg(target_os = "linux")]

#[allow(dead_code)]
#[path = "../src/init.rs"]
mod init;

use std::process::Command;

extern "C" {
    fn prctl(option: i32, a: usize, b: usize, c: usize, d: usize) -> i32;
}

fn sh(script: &str) -> i32 {
    init::run(Command::new("sh").args(["-c", script])).unwrap()
}

#[test]
fn orphans_are_collected_and_signals_passed_on() {
    // PR_SET_CHILD_SUBREAPER: orphans below this process become its children.
    // SAFETY: a plain system call on this process.
    assert_eq!(unsafe { prctl(36, 1, 0, 0, 0) }, 0);

    // As a health check that ran into its timeout: the shell ends, its child goes on and ends
    // later. Exit code 7 says that the orphan came here, 8 that it stayed a zombie.
    let orphan = "
        o=$(sh -c 'sleep 1 >/dev/null & echo $!')
        sleep 0.2
        grep -q \"^PPid:[[:space:]]*$PPID\\$\" /proc/$o/status || exit 6
        sleep 2
        [ -e /proc/$o ] && exit 8
        exit 7";
    assert_eq!(sh(orphan), 7);

    // `docker stop` reaches the child, which ends in its own way.
    assert_eq!(
        sh("trap 'exit 9' TERM; kill -TERM $PPID; sleep 5 & wait; exit 1"),
        9
    );

    // A child that is killed: the usual 128 + signal.
    assert_eq!(sh("kill -KILL $$"), 137);
}
