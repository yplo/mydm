// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `mydmctl`: manage a MyDM server from the command line through the
//! admin API (`/api/v1`).
//!
//! It is a client of the public API only, exactly like the web console (PLAN.md, "Web console":
//! the console uses only the public API), so everything it does is checked by the server's RBAC,
//! scoped to the caller's device groups and written to the audit log under the caller's name.
//! See `docs/ADMIN-CLI.md` for the user guide.

mod cli;
mod client;
mod config;
mod csv;
mod output;

use clap::Parser;
use std::process::ExitCode;

/// Exit codes: 0 done, 1 failed, 2 wrong usage (clap), 3 not signed in or not allowed,
/// 4 not found.
fn exit_code(e: &anyhow::Error) -> u8 {
    if e.is::<mdm_keytool::Usage>() {
        return 2;
    }
    match e.downcast_ref::<client::ApiError>() {
        Some(a) if a.status.as_u16() == 401 || a.status.as_u16() == 403 => 3,
        Some(a) if a.status.as_u16() == 404 => 4,
        _ => 1,
    }
}

/// On a thread of its own: the command tree needs more than the 1 MB of stack Windows gives the
/// main thread (unoptimised builds ran out of it).
fn main() -> ExitCode {
    match std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(start)
        .map(std::thread::JoinHandle::join)
    {
        Ok(Ok(code)) => code,
        // It panicked and said so already.
        Ok(Err(_)) => ExitCode::from(101),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

fn start() -> ExitCode {
    let args = cli::Cli::parse();
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    match rt.block_on(cli::run(args)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e.is::<mdm_keytool::Usage>() => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(exit_code(&e))
        }
    }
}
