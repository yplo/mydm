// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The tray icon on every device with a desktop (owner, 15 Dec 2026; agent/README.md "Tray icon").
//!
//! - [`has_desktop`]: whether people sign in to a graphical desktop on this Linux machine. The
//!   same rule as `has_desktop` in `install.sh`; an update installs the desktop add-on there
//!   (`crate::update`).
//! - [`start_once`]: the tray starts by itself at sign-in (the Run key, XDG autostart). After an
//!   install or an update people are already signed in, so the service starts it for them, once per
//!   agent version: a person who closed the tray doesn't get it back at every restart. It runs as
//!   the person, without administrator rights, and leaves at once where one runs already.
//!   On Windows it leaves out people who switched **MyDM Tray** off under Startup apps.
//! - [`after_failed_update`]: an update that failed and rolled back had closed the tray on
//!   Windows (`update.ps1` stops it before the install): start it again at once.

use crate::sys::Sys;
use mdm_core::Platform;
use std::path::Path;
use std::time::Duration;

/// `install.sh --desktop no` leaves this file in the state folder: no add-on on this machine.
pub const NO_DESKTOP: &str = "no-desktop-addon";
/// The agent version that last started the tray for people already signed in.
const STARTED: &str = "tray-started";
/// How long to wait for the tray: the .rpm of the add-on is unpacked after the agent has started.
const TRIES: u32 = 15;
const WAIT: Duration = Duration::from_secs(20);

/// A display manager, or a desktop session to choose at sign-in. systemd's default target says
/// nothing here: Ubuntu Server boots to `graphical.target` too.
pub fn has_desktop(sys: &dyn Sys) -> bool {
    sys.path_exists(Path::new("/etc/systemd/system/display-manager.service"))
        || ["/usr/share/xsessions", "/usr/share/wayland-sessions"]
            .iter()
            .any(|d| sys.list_dir(Path::new(d)).is_ok_and(|f| !f.is_empty()))
}

/// Starts the tray in the desktops people are signed in to, once per agent version. In its own
/// thread: never holds up the service, and a failure is only logged.
pub fn start_once(state_dir: &Path) {
    let mark = state_dir.join(STARTED);
    if std::fs::read_to_string(&mark).is_ok_and(|v| v.trim() == crate::net::AGENT_VERSION) {
        return;
    }
    std::thread::spawn(move || {
        let sys = crate::sys::OsSys::new();
        for n in 0..TRIES {
            if installed(&sys) {
                break;
            }
            if n + 1 == TRIES {
                return; // no tray here (headless); asked again at the next start
            }
            std::thread::sleep(WAIT);
        }
        start(&sys);
        if let Err(e) = crate::state::write_private(&mark, crate::net::AGENT_VERSION.as_bytes()) {
            tracing::warn!(error = %e, "tray start not written down");
        }
    });
}

/// Windows: the update script closed the trays before an install that failed and rolled back.
/// The agent that runs again may be the version already written down, so start them now.
pub fn after_failed_update() {
    #[cfg(windows)]
    std::thread::spawn(win::start);
}

/// A `StartupApproved\Run` value whose first byte is odd: switched off under Startup apps.
#[cfg_attr(not(windows), allow(dead_code))]
fn switched_off(data: &[u8]) -> bool {
    data.first().is_some_and(|b| b & 1 == 1)
}

fn installed(sys: &dyn Sys) -> bool {
    match sys.platform() {
        Platform::Windows => {
            Path::new(&crate::names::beside_agent(crate::names::TRAY_EXE)).exists()
        }
        _ => crate::names::TRAY_BINS
            .iter()
            .any(|t| sys.path_exists(Path::new(t))),
    }
}

#[cfg(windows)]
fn start(_: &dyn Sys) {
    win::start();
}

/// The tray program with an argument on a person's desktop, as that person: its process handle,
/// which the caller closes.
#[cfg(windows)]
pub fn start_with(
    session: u32,
    arg: &str,
) -> std::io::Result<windows_sys::Win32::Foundation::HANDLE> {
    win::start_with(session, arg, false)
}

#[cfg(not(windows))]
fn start(sys: &dyn Sys) {
    linux_start(sys);
}

/// Linux: as a transient unit of each person's own systemd, which knows their desktop.
#[cfg_attr(windows, allow(dead_code))]
fn linux_start(sys: &dyn Sys) {
    for (uid, name) in crate::schedule::graphical_users(sys) {
        let run = format!("/run/user/{uid}");
        if !sys.path_exists(&Path::new(&run).join("bus")) {
            continue;
        }
        let xdg = format!("XDG_RUNTIME_DIR={run}");
        let bus = format!("DBUS_SESSION_BUS_ADDRESS=unix:path={run}/bus");
        let args = [
            "-u",
            &name,
            "--",
            "env",
            &xdg,
            &bus,
            "systemd-run",
            "--user",
            "--quiet",
            "--collect",
            "--unit=mydm-tray",
            crate::names::TRAY_BINS[0],
        ];
        match sys.run("runuser", &args) {
            Ok(o) if o.ok() => tracing::info!(uid, "tray started"),
            Ok(o) => tracing::info!(uid, "tray not started: {}", o.text()),
            Err(e) => tracing::info!(uid, "tray not started: {e}"),
        }
    }
}

#[cfg(windows)]
mod win {
    use std::collections::BTreeSet;
    use std::ffi::c_void;
    use std::io;
    use std::ptr::{null, null_mut};
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::Environment::{
        CreateEnvironmentBlock, DestroyEnvironmentBlock,
    };
    use windows_sys::Win32::System::RemoteDesktop::WTSQueryUserToken;
    use windows_sys::Win32::System::Threading::{
        CreateProcessAsUserW, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTUPINFOW,
    };
    use winreg::enums::{HKEY_LOCAL_MACHINE, HKEY_USERS};
    use winreg::RegKey;

    const APPROVED: &str =
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
    /// The MSI's value under `Run` (agent/packaging/mdm-agent.wxs).
    const NAME: &str = "MyDM Tray";

    /// Switched off under Startup apps, for the machine or (`sid`) for one person.
    fn off(sid: Option<&str>) -> bool {
        let (root, path) = match sid {
            Some(sid) => (RegKey::predef(HKEY_USERS), format!(r"{sid}\{APPROVED}")),
            None => (RegKey::predef(HKEY_LOCAL_MACHINE), APPROVED.to_string()),
        };
        root.open_subkey(path)
            .and_then(|k| k.get_raw_value(NAME))
            .is_ok_and(|v| super::switched_off(&v.bytes))
    }

    /// Sessions where the program runs.
    fn sessions_of(s: &System, exe: &str) -> BTreeSet<u32> {
        s.processes()
            .values()
            .filter(|p| p.name().eq_ignore_ascii_case(exe))
            .filter_map(|p| p.session_id().map(|i| i.as_u32()))
            .collect()
    }

    /// In every session with Explorer (so not on Server Core or in a single-app kiosk) and
    /// without a tray.
    pub fn start() {
        if off(None) {
            tracing::info!("tray switched off under Startup apps");
            return;
        }
        let mut s = System::new();
        s.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing());
        let running = sessions_of(&s, crate::names::TRAY_EXE);
        for session in sessions_of(&s, "explorer.exe") {
            if session == 0 || running.contains(&session) {
                continue;
            }
            match start_in(session) {
                Ok(()) => tracing::info!(session, "tray started"),
                Err(e) => tracing::info!(session, "tray not started: {e}"),
            }
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    /// With the person's ordinary token (for an administrator the one without those rights).
    fn start_in(session: u32) -> io::Result<()> {
        let process = start_with(session, "", true)?;
        unsafe { CloseHandle(process) };
        Ok(())
    }

    /// `tray`: the tray itself, which the person may have switched off.
    pub fn start_with(session: u32, arg: &str, tray: bool) -> io::Result<HANDLE> {
        let exe = crate::names::beside_agent(crate::names::TRAY_EXE);
        let app = wide(&exe);
        let mut cmd = wide(format!("\"{exe}\" {arg}").trim_end());
        let mut desktop = wide("winsta0\\default");
        unsafe {
            let mut token: HANDLE = null_mut();
            if WTSQueryUserToken(session, &mut token) == 0 {
                return Err(io::Error::last_os_error());
            }
            if tray && crate::script_exec::token_sid(token).is_some_and(|sid| off(Some(&sid))) {
                CloseHandle(token);
                return Err(io::Error::other("switched off under Startup apps"));
            }
            let mut env: *mut c_void = null_mut();
            if CreateEnvironmentBlock(&mut env, token, 0) == 0 {
                let e = io::Error::last_os_error();
                CloseHandle(token);
                return Err(e);
            }
            let mut si: STARTUPINFOW = std::mem::zeroed();
            si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
            si.lpDesktop = desktop.as_mut_ptr();
            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
            let ok = CreateProcessAsUserW(
                token,
                app.as_ptr(),
                cmd.as_mut_ptr(),
                null(),
                null(),
                0,
                CREATE_UNICODE_ENVIRONMENT,
                env,
                null(),
                &si,
                &mut pi,
            );
            let e = io::Error::last_os_error();
            DestroyEnvironmentBlock(env);
            CloseHandle(token);
            if ok == 0 {
                return Err(e);
            }
            CloseHandle(pi.hThread);
            Ok(pi.hProcess)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    #[test]
    fn startup_apps_switch() {
        assert!(!switched_off(&[]));
        assert!(!switched_off(&[2, 0, 0]));
        assert!(!switched_off(&[6, 0]));
        assert!(switched_off(&[3, 0, 0]));
        assert!(switched_off(&[1]));
    }

    #[test]
    fn a_display_manager_or_a_session_is_a_desktop() {
        let sys = FakeSys::new(Platform::Linux);
        assert!(!has_desktop(&sys));
        sys.put(
            "/usr/share/wayland-sessions/gnome.desktop",
            "[Desktop Entry]\n",
        );
        assert!(has_desktop(&sys));
        let dm = FakeSys::new(Platform::Linux);
        dm.put("/etc/systemd/system/display-manager.service", "[Unit]\n");
        assert!(has_desktop(&dm));
    }

    #[test]
    fn linux_starts_it_as_the_person() {
        let sys = FakeSys::new(Platform::Linux);
        sys.answer(
            "loginctl list-sessions",
            0,
            "2 1000 anna seat0 tty2\n7 1001 ben - pts/0\n",
        );
        sys.answer(
            "loginctl show-session 2 ",
            0,
            "Type=wayland\nRemote=no\nActive=yes\nClass=user\nIdleHint=no\nUser=1000\nName=anna\n",
        );
        sys.answer(
            "loginctl show-session 7 ",
            0,
            "Type=tty\nRemote=yes\nActive=yes\nClass=user\nIdleHint=no\nUser=1001\nName=ben\n",
        );
        sys.put("/run/user/1000/bus", "");
        linux_start(&sys);
        let runs: Vec<String> = sys
            .ran()
            .into_iter()
            .filter(|c| c.starts_with("runuser"))
            .collect();
        assert_eq!(runs.len(), 1, "{runs:?}");
        assert!(runs[0].starts_with("runuser -u anna -- env XDG_RUNTIME_DIR=/run/user/1000 "));
        assert!(runs[0].ends_with("--unit=mydm-tray /usr/bin/mydm-tray"));
    }
}
