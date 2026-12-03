// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `mdm-keytool`: compatibility alias of `mydmctl keytool` for scripts written before the
//! offline commands moved into the admin command line.

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match mdm_keytool::run(&args) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) if e.is::<mdm_keytool::Usage>() => {
            eprintln!("{e}");
            std::process::ExitCode::from(2)
        }
        Err(e) => {
            eprintln!("error: {e:#}");
            std::process::ExitCode::from(1)
        }
    }
}
