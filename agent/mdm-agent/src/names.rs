// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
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
//! - State and log folders `/var/lib/mdm`, `/var/log/mdm`, `C:\ProgramData\MDM` (now `mydm` /
//!   `MyDM`): the service moves them at start ([`migrate_dirs`]) and leaves a link (a junction on
//!   Windows) under the old name, so an older agent restored by a rollback, an older update script
//!   still running, and paths written into settings (the taskbar layout file) find everything.
//!
//! What stays `mdm`: the local sockets (`/run/mdm`), setting types and wire names.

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

/// Whether this process may move the machine's folders: the installed service under its new
/// name (`mydm-agent run`, `mydm-agent.exe service`), on the machine's own folders. Not a lab copy
/// with `--dir` / `MDM_AGENT_DIR`, not a CLI command run next to the service, and not a static
/// install still named `mdm-agent` that an older agent updated (its old unit names the old
/// folders as `StateDirectory`).
pub fn may_migrate_dirs(args: &[String]) -> bool {
    let Some(cmd) = args.get(1) else {
        return false;
    };
    let exe_new = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .is_some_and(|n| n == "mydm-agent" || n == AGENT_EXE);
    exe_new
        && matches!(cmd.as_str(), "run" | "service")
        && std::env::var_os("MDM_AGENT_DIR").is_none_or(|d| d.is_empty())
        && !args.iter().any(|a| a == "--dir" || a.starts_with("--dir="))
}

/// Move the state folder (and on Linux the log folder) from its old name to the new one, and
/// leave a link under the old name. Called once at the service's start, before anything opens a
/// file there; returns what happened, for the log (the logger starts later). A failed move
/// (Windows refuses while a file in the folder is open) is tried again at the next start;
/// meanwhile `state::machine_dir` keeps using the old folder.
pub fn migrate_dirs() -> Vec<String> {
    let mut pairs = vec![crate::state::machine_dirs()];
    if !cfg!(windows) {
        pairs.push(crate::state::machine_log_dirs());
    }
    let mut notes = Vec::new();
    for (new, old) in pairs {
        match migrate_dir(&new, &old) {
            Ok(true) => notes.push(format!("moved {} to {}", old.display(), new.display())),
            Ok(false) => {}
            Err(e) => notes.push(format!(
                "could not move {} to {} (tried again at the next start): {e:#}",
                old.display(),
                new.display()
            )),
        }
    }
    notes
}

/// Returns whether anything moved. `old` must be a real folder (not already a link); `new` may
/// exist (systemd's `StateDirectory`/`LogsDirectory` create it, the install script writes its log
/// there): then the old folder's entries move into it one by one, never over an entry `new`
/// already has, and an old entry that can't move keeps the old folder (no link then).
pub fn migrate_dir(new: &Path, old: &Path) -> anyhow::Result<bool> {
    use anyhow::Context;
    if !crate::state::is_real_dir(old) {
        return Ok(false);
    }
    if !new.exists() {
        std::fs::rename(old, new)
            .with_context(|| format!("renaming {} to {}", old.display(), new.display()))?;
    } else {
        let mut left = 0;
        for e in std::fs::read_dir(old)? {
            let e = e?;
            let to = new.join(e.file_name());
            if to.exists() {
                left += 1;
                continue;
            }
            std::fs::rename(e.path(), &to)
                .with_context(|| format!("moving {} to {}", e.path().display(), to.display()))?;
        }
        if left > 0 {
            anyhow::bail!(
                "{left} entries exist under both names; kept {}",
                old.display()
            );
        }
        std::fs::remove_dir(old).with_context(|| format!("removing {}", old.display()))?;
    }
    link_dir(new, old)?;
    Ok(true)
}

/// A link at `old` pointing at `new`: a symbolic link on Unix, a junction on Windows (no
/// privilege needed, and every program follows it).
fn link_dir(new: &Path, old: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(new, old)
            .map_err(|e| anyhow::anyhow!("linking {} to {}: {e}", old.display(), new.display()))
    }
    #[cfg(windows)]
    {
        let o = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(old)
            .arg(new)
            .output()?;
        anyhow::ensure!(
            o.status.success(),
            "mklink /J {}: {}",
            old.display(),
            String::from_utf8_lossy(&o.stdout).trim()
        );
        Ok(())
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
    fn folders_move_to_the_new_name_and_keep_a_link() {
        let d = std::env::temp_dir().join(format!("mydm-dirs-{}", uuid::Uuid::new_v4()));
        let (new, old) = (d.join("mydm"), d.join("mdm"));
        std::fs::create_dir_all(old.join("update")).unwrap();
        std::fs::write(old.join(crate::state::STATE_FILE), b"{}").unwrap();
        // Before the move the old folder holds the enrollment, even when the new one exists.
        std::fs::create_dir_all(&new).unwrap();
        std::fs::write(new.join("enroll.log"), b"log").unwrap();
        assert_eq!(crate::state::pick_dir(new.clone(), old.clone()), old);
        assert!(migrate_dir(&new, &old).unwrap());
        assert!(new.join(crate::state::STATE_FILE).exists());
        assert!(new.join("update").is_dir() && new.join("enroll.log").exists());
        // The old name is a link now: it leads to the same files and isn't moved again.
        assert!(!crate::state::is_real_dir(&old));
        assert!(old.join(crate::state::STATE_FILE).exists());
        assert!(!migrate_dir(&new, &old).unwrap());
        assert_eq!(crate::state::pick_dir(new.clone(), old.clone()), new);
        // A plain rename when the new folder doesn't exist yet.
        let (new2, old2) = (d.join("b-mydm"), d.join("b-mdm"));
        std::fs::create_dir_all(&old2).unwrap();
        std::fs::write(old2.join("x"), b"1").unwrap();
        assert!(migrate_dir(&new2, &old2).unwrap());
        assert!(new2.join("x").exists() && old2.join("x").exists());
        // An entry under both names keeps the old folder.
        let (new3, old3) = (d.join("c-mydm"), d.join("c-mdm"));
        std::fs::create_dir_all(&old3).unwrap();
        std::fs::create_dir_all(&new3).unwrap();
        std::fs::write(old3.join("agent.log"), b"old").unwrap();
        std::fs::write(new3.join("agent.log"), b"new").unwrap();
        assert!(migrate_dir(&new3, &old3).is_err());
        assert!(crate::state::is_real_dir(&old3));
        for l in [&old, &old2] {
            #[cfg(windows)]
            let _ = std::fs::remove_dir(l);
            #[cfg(unix)]
            let _ = std::fs::remove_file(l);
        }
        let _ = std::fs::remove_dir_all(&d);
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
