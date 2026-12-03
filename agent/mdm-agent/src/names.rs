// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-2.1-only
//! The names the agent's packages, files and service carry on a device (AGENTS.md "Names on
//! devices"): everything a person sees is `mydm-…`. Up to 2 Dec 2026 they were `mdm-…`; the new
//! packages replace the old ones, and this agent still recognises the old names wherever an
//! older install or an older update script can leave them behind:
//!
//! - Linux packages `mdm-agent` / `mdm-agent-desktop` (now `mydm-agent` / `mydm-agent-desktop`),
//!   binaries `/usr/bin/mdm-agent` (now a link to `mydm-agent`) and `mdm-tray`, the unit
//!   `mdm-agent.service` (now `mydm-agent.service`; [`crate::service::install`] takes the old one
//!   out). Static installs updated by an older agent keep the old file and unit names.
//! - Windows `mdm-agent.exe`, `mdm-tray.exe`, `mdm-credprov.dll` in `C:\Program Files\MyDM` (now
//!   `mydm-…`). The service was always `MyDMAgent`, the MSI's UpgradeCode never changes.
//!
//! What stays `mdm`: state and log folders (`/var/lib/mdm`, `C:\ProgramData\MDM`), the local
//! socket, setting types and wire names. An older agent restored by a rollback must find its
//! state where it left it.

use std::path::{Path, PathBuf};

pub const PACKAGE: &str = "mydm-agent";
pub const OLD_PACKAGE: &str = "mdm-agent";
pub const DESKTOP_PACKAGE: &str = "mydm-agent-desktop";
pub const OLD_DESKTOP_PACKAGE: &str = "mdm-agent-desktop";
/// Agent packages, new name first.
pub const PACKAGES: [&str; 2] = [PACKAGE, OLD_PACKAGE];
pub const DESKTOP_PACKAGES: [&str; 2] = [DESKTOP_PACKAGE, OLD_DESKTOP_PACKAGE];

pub const UNIT: &str = "mydm-agent.service";
pub const OLD_UNIT: &str = "mdm-agent.service";

pub const BIN: &str = "/usr/bin/mydm-agent";
pub const OLD_BIN: &str = "/usr/bin/mdm-agent";
pub const STATIC_BIN: &str = "/usr/local/bin/mydm-agent";
pub const OLD_STATIC_BIN: &str = "/usr/local/bin/mdm-agent";
pub const TRAY_BINS: [&str; 2] = ["/usr/bin/mydm-tray", "/usr/bin/mdm-tray"];

pub const WIN_DIR: &str = r"C:\Program Files\MyDM";
pub const AGENT_EXE: &str = "mydm-agent.exe";
pub const OLD_AGENT_EXE: &str = "mdm-agent.exe";
pub const TRAY_EXE: &str = "mydm-tray.exe";
pub const OLD_TRAY_EXE: &str = "mdm-tray.exe";
pub const CREDPROV_DLL: &str = "mydm-credprov.dll";
pub const OLD_CREDPROV_DLL: &str = "mdm-credprov.dll";

/// A file installed beside the running agent (Windows install folder): the new name, or the old
/// one when only that is there (an agent from before the rename running from the same folder).
pub fn beside_agent(new: &str, old: &str) -> String {
    let dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from(WIN_DIR));
    pick(&dir, new, old).to_string_lossy().into_owned()
}

fn pick(dir: &Path, new: &str, old: &str) -> PathBuf {
    let n = dir.join(new);
    let o = dir.join(old);
    if !n.exists() && o.exists() {
        o
    } else {
        n
    }
}

/// The agent's own file under its old name beside `exe`, when this agent runs under the new one.
fn old_sibling(exe: &Path) -> Option<PathBuf> {
    let name = exe.file_name()?.to_str()?;
    let old = match name {
        "mydm-agent" => "mdm-agent",
        "mydm-agent.exe" => OLD_AGENT_EXE,
        _ => return None,
    };
    Some(exe.with_file_name(old))
}

/// Whether an older agent's update script rolled this version back and put its binary back
/// under the old name beside us: that script restores only `mdm-agent` / `mdm-agent.exe` and
/// restarts the service, which since the rename starts this binary again. The old binary is a
/// regular file there (the packages make `/usr/bin/mdm-agent` a link; the MSI has no
/// `mdm-agent.exe`) and either the script's result names our version, or (once the older agent
/// has read that result, after a restart) the state lists our version as a failed update.
pub fn rolled_back_to(
    exe: &Path,
    update_dir: &Path,
    version: &str,
    recorded_failed: bool,
) -> Option<PathBuf> {
    let old = old_sibling(exe)?;
    let meta = std::fs::symlink_metadata(&old).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    if recorded_failed {
        return Some(old);
    }
    let result = std::fs::read_to_string(update_dir.join("result")).ok()?;
    (result.trim() == format!("rolled-back {version}")).then_some(old)
}

/// Whether the state lists this version as an update that failed (rolled back).
fn recorded_failed(state_dir: &Path) -> bool {
    crate::state::Store::new(state_dir)
        .load()
        .ok()
        .flatten()
        .is_some_and(|s| {
            s.update
                .failed
                .iter()
                .any(|v| v == crate::net::AGENT_VERSION)
        })
}

/// Look for a rollback to hand over to every 30 seconds: the older agent's script writes its
/// result while this agent keeps running (it doesn't restart the renamed unit).
pub fn watch_for_rollback(state_dir: PathBuf) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            hand_over_after_rollback(&state_dir);
        }
    });
}

/// Hand the service over to the rolled-back older agent (see [`rolled_back_to`]), so a rollback
/// across the rename works as before it. Linux: replace this process with the old binary
/// (`run`, the same unit). Windows: point the MyDMAgent service at the old exe and restart it.
/// Returns only when there is nothing to hand over (or the hand-over failed).
pub fn hand_over_after_rollback(state_dir: &Path) {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let update_dir = crate::update::dir(state_dir);
    // Cheap first: nothing to do unless an old-name regular file sits beside us.
    if !old_sibling(&exe)
        .and_then(|o| std::fs::symlink_metadata(o).ok())
        .is_some_and(|m| m.file_type().is_file())
    {
        return;
    }
    let failed = recorded_failed(state_dir);
    let Some(old) = rolled_back_to(&exe, &update_dir, crate::net::AGENT_VERSION, failed) else {
        return;
    };
    tracing::warn!(
        old = %old.display(),
        "this version was rolled back by the older agent's update script: handing over to it"
    );
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let e = std::process::Command::new(&old).arg("run").exec();
        tracing::error!(error = %e, "could not start the rolled-back agent");
    }
    #[cfg(windows)]
    {
        let bin = format!("\"{}\" service", old.display());
        let ok = std::process::Command::new("sc.exe")
            .args([
                "config",
                crate::service::SERVICE_NAME,
                "binPath=",
                bin.as_str(),
            ])
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            tracing::error!("could not point the service at the rolled-back agent");
            return;
        }
        // Started a few seconds after this process has gone, outside the service.
        let restart = format!(
            "Start-Sleep -Seconds 5; Start-Service {}",
            crate::service::SERVICE_NAME
        );
        let _ = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &restart])
            .spawn();
        std::process::exit(1);
    }
}

/// After an update that worked, an old-name binary left by an earlier rollback is stale: remove
/// it (Windows; on Linux the package puts its link back). Never while an update is pending: the
/// older agent's script restores its binary and starts the service before it writes its result
/// (found on the Windows 11 lab VM, 3 Dec 2026), so at that start nothing says "rolled back" yet.
pub fn remove_stale_old_binary(state_dir: &Path) {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let Some(old) = old_sibling(&exe) else {
        return;
    };
    let settled = crate::state::Store::new(state_dir)
        .load()
        .ok()
        .flatten()
        .is_some_and(|s| s.update.pending.is_none());
    if cfg!(windows)
        && settled
        && old.is_file()
        && rolled_back_to(
            &exe,
            &crate::update::dir(state_dir),
            crate::net::AGENT_VERSION,
            recorded_failed(state_dir),
        )
        .is_none()
    {
        let _ = std::fs::remove_file(&old);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rollback_needs_an_old_regular_file_and_the_script_result() {
        let d = std::env::temp_dir().join(format!("mydm-names-{}", uuid::Uuid::new_v4()));
        let up = d.join("update");
        std::fs::create_dir_all(&up).unwrap();
        let exe = d.join("mydm-agent");
        std::fs::write(&exe, b"new").unwrap();
        // No old binary: nothing to hand over.
        std::fs::write(up.join("result"), "rolled-back 26.12.3\n").unwrap();
        assert_eq!(rolled_back_to(&exe, &up, "26.12.3", false), None);
        std::fs::write(d.join("mdm-agent"), b"old").unwrap();
        assert_eq!(
            rolled_back_to(&exe, &up, "26.12.3", false),
            Some(d.join("mdm-agent"))
        );
        // Another version's result, or a healthy update: stay.
        assert_eq!(rolled_back_to(&exe, &up, "26.12.4", false), None);
        std::fs::write(up.join("result"), "ok 26.12.3\n").unwrap();
        assert_eq!(rolled_back_to(&exe, &up, "26.12.3", false), None);
        // The older agent has read the result and recorded the failure: still hand over.
        assert_eq!(
            rolled_back_to(&exe, &up, "26.12.3", true),
            Some(d.join("mdm-agent"))
        );
        // Running under the old name (static install updated by an older agent): never.
        std::fs::write(up.join("result"), "rolled-back 26.12.3\n").unwrap();
        assert_eq!(
            rolled_back_to(&d.join("mdm-agent"), &up, "26.12.3", true),
            None
        );
        #[cfg(unix)]
        {
            // The package's link is not a rolled-back binary.
            std::fs::remove_file(d.join("mdm-agent")).unwrap();
            std::os::unix::fs::symlink("mydm-agent", d.join("mdm-agent")).unwrap();
            assert_eq!(rolled_back_to(&exe, &up, "26.12.3", false), None);
        }
        let win = d.join("mydm-agent.exe");
        std::fs::write(&win, b"new").unwrap();
        std::fs::write(d.join("mdm-agent.exe"), b"old").unwrap();
        assert_eq!(
            rolled_back_to(&win, &up, "26.12.3", false),
            Some(d.join("mdm-agent.exe"))
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn files_beside_the_agent_prefer_the_new_name() {
        let d = std::env::temp_dir().join(format!("mydm-names-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        assert_eq!(pick(&d, TRAY_EXE, OLD_TRAY_EXE), d.join(TRAY_EXE));
        std::fs::write(d.join(OLD_TRAY_EXE), b"").unwrap();
        assert_eq!(pick(&d, TRAY_EXE, OLD_TRAY_EXE), d.join(OLD_TRAY_EXE));
        std::fs::write(d.join(TRAY_EXE), b"").unwrap();
        assert_eq!(pick(&d, TRAY_EXE, OLD_TRAY_EXE), d.join(TRAY_EXE));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
