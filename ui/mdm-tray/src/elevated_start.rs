// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `mydm-tray --start-elevated <program> [arguments]`: MyDM's launcher, which Windows starts in
//! place of a program the policy lets start as administrator (`windows.app_elevation@1`;
//! docs/design/app-elevation.md, contract §87). **Security-relevant** (owner's review). It grants
//! nothing itself:
//! - running without rights, it asks the agent (`start_elevated`, which checks everything and
//!   starts the program); when the agent refuses or can't be reached, it asks Windows to start the
//!   program as usual (`runas`), so the person sees Windows' own prompt;
//! - running elevated (after that prompt, or for an administrator), it starts the program with its
//!   arguments as a debugger would and lets go at once, so the redirect doesn't send it back here.

use std::process::ExitCode;

pub fn run(argv: Vec<String>) -> ExitCode {
    let Some(program) = argv.first().cloned() else {
        return ExitCode::FAILURE;
    };
    if is_elevated() {
        return match start_past_redirect(&argv) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{program}: {e}");
                ExitCode::FAILURE
            }
        };
    }
    match ask_agent(&program) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("{program}: {why}");
            if crate::win::shell_runas(&argv) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

fn ask_agent(program: &str) -> anyhow::Result<()> {
    let mut c = mdm_ui_core::Client::connect()?;
    let mut req = c.request(mdm_core::local::Op::StartElevated);
    req.program = Some(program.to_string());
    let r = c.send_req(req)?;
    match (r.started, r.error) {
        (Some(_), _) => Ok(()),
        (_, Some(e)) => anyhow::bail!("{}", e.message),
        _ => anyhow::bail!("the agent didn't answer"),
    }
}

fn is_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut t: HANDLE = std::ptr::null_mut();
    // SAFETY: the token handle is closed below; Windows writes at most `size` bytes.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut t) == 0 {
            return false;
        }
        let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut n = 0u32;
        let ok = GetTokenInformation(
            t,
            TokenElevation,
            &mut e as *mut TOKEN_ELEVATION as *mut std::ffi::c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut n,
        );
        CloseHandle(t);
        ok != 0 && e.TokenIsElevated != 0
    }
}

fn start_past_redirect(argv: &[String]) -> std::io::Result<()> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Diagnostics::Debug::{
        DebugActiveProcessStop, DebugSetProcessKillOnExit,
    };
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, DEBUG_ONLY_THIS_PROCESS, PROCESS_INFORMATION, STARTUPINFOW,
    };
    let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let app = wide(&argv[0]);
    let mut cmd = wide(
        &argv
            .iter()
            .map(|a| crate::win::quote_arg(a))
            .collect::<Vec<_>>()
            .join(" "),
    );
    let dir = argv[0].rsplit_once('\\').map(|(d, _)| {
        if d.len() == 2 {
            format!("{d}\\")
        } else {
            d.to_string()
        }
    });
    let dir = dir.as_deref().map(wide);
    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: NUL-ended strings that live through the call; both handles are closed.
    unsafe {
        if CreateProcessW(
            app.as_ptr(),
            cmd.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            DEBUG_ONLY_THIS_PROCESS,
            std::ptr::null(),
            dir.as_ref().map(|d| d.as_ptr()).unwrap_or(std::ptr::null()),
            &si,
            &mut pi,
        ) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        DebugSetProcessKillOnExit(0);
        DebugActiveProcessStop(pi.dwProcessId);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    Ok(())
}
