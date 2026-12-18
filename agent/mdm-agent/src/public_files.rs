// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Files the agent writes for other people to read: wallpapers, the desktop's settings database,
//! browser policies, icons. The service runs with umask 077 (its own state is secret), so
//! `Sys::write` opens the folders it makes for such files and the programs the agent runs get an
//! ordinary umask ([`ordinary_umask`]). Agents up to 26.12.16 did neither: GNOME couldn't read
//! its settings or the wallpaper. [`repair`] opens what they left closed, at the end of every
//! round; secrets are never on its lists.

use crate::sys::Sys;
use mdm_core::Platform;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Command;

/// What an ordinary administrator's shell has: others may read, not write.
#[cfg(unix)]
const UMASK: u16 = 0o022;

/// A program started by the agent makes files with the rights it would give them when an
/// administrator runs it: `dconf update` keeps the umask, so under the service's 077 the
/// database it builds is readable by root only.
#[cfg(unix)]
pub fn ordinary_umask(c: &mut Command) -> &mut Command {
    use std::os::unix::process::CommandExt;
    #[cfg(target_os = "freebsd")]
    type Mode = u16;
    #[cfg(not(target_os = "freebsd"))]
    type Mode = u32;
    extern "C" {
        fn umask(mask: Mode) -> Mode;
    }
    // SAFETY: runs in the child between fork and exec; umask is async-signal-safe.
    unsafe {
        c.pre_exec(|| {
            umask(Mode::from(UMASK));
            Ok(())
        })
    }
}

/// Make `dir` and its missing parents; `public`: everyone may enter the ones made here.
pub fn make_dirs(dir: &Path, public: bool) -> std::io::Result<()> {
    if dir.as_os_str().is_empty() || dir.is_dir() {
        return Ok(());
    }
    if let Some(up) = dir.parent() {
        make_dirs(up, public)?;
    }
    match std::fs::create_dir(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(()),
        r => r?,
    }
    #[cfg(unix)]
    if public {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))?;
    }
    let _ = public;
    Ok(())
}

/// Folders the agent makes for files others read, below a folder that is always there.
const DIRS: &[(&str, &str)] = &[
    ("/usr/share", "mydm/branding"),
    ("/usr/share", "wayland-sessions"),
    ("/usr/local/lib", "mydm"),
    ("/etc", "dconf/profile"),
    ("/etc", "dconf/db/local.d/locks"),
    ("/etc", "lightdm/lightdm-gtk-greeter.conf.d"),
    ("/etc", "opt/chrome/policies/managed"),
    ("/etc", "opt/edge/policies/managed"),
    ("/etc", "chromium/policies/managed"),
    ("/etc", "chromium-browser/policies/managed"),
    ("/etc", "security/pwquality.conf.d"),
    ("/etc", "himmelblau"),
    ("/etc", "xdg"),
    (TIMESYNCD.0, TIMESYNCD.1),
];
/// Read by the time service under its own account.
const TIMESYNCD: (&str, &str) = ("/etc/systemd", "timesyncd.conf.d");
const ICONS: &str = "/usr/share/icons/hicolor";
const DCONF: &str = "/etc/dconf";
/// Files that programs run by the agent made for everyone.
const FILES: &[&str] = &[
    "/etc/dconf/db/local",
    "/usr/share/applications/mimeinfo.cache",
    "/usr/share/icons/hicolor/icon-theme.cache",
    "/etc/login.conf.db",
];
/// Web app icons, which the Start menu reads as the person. The rest of the folder is closed to
/// them (crate::protection).
const WIN_ICONS: &str = r"C:\ProgramData\MyDM\WebApps";

/// `root/a`, `root/a/b`, ... for `("root", "a/b")`, outermost first.
fn steps(root: &str, below: &str) -> Vec<PathBuf> {
    let mut at = root.to_string();
    below
        .split('/')
        .map(|part| {
            at = format!("{at}/{part}");
            PathBuf::from(&at)
        })
        .collect()
}

/// Open what an earlier agent left readable by root only. Only an exact 0700 folder or 0600 file
/// is touched: that is what umask 077 makes, and it can't be told from an administrator's own
/// 0700 or 0600, which these public paths don't keep. Any other mode stays as it is.
pub fn repair(sys: &dyn Sys) {
    if sys.platform() == Platform::Windows {
        return repair_windows(sys);
    }
    let icons = mdm_core::web_apps::PNG_SIZES
        .iter()
        .flat_map(|px| steps(ICONS, &format!("{px}x{px}/apps")));
    let all = DIRS
        .iter()
        .flat_map(|(root, below)| steps(root, below))
        .chain(icons)
        .chain(FILES.iter().map(PathBuf::from));
    let (mut dconf, mut time) = (false, false);
    for p in all {
        match sys.open_to_everyone(&p) {
            Ok(false) => {}
            Ok(true) => {
                tracing::info!(path = %p.display(), "was readable by root only; opened for everyone");
                dconf |= p.starts_with(DCONF);
                time |= p.ends_with(TIMESYNCD.1);
            }
            Err(e) => tracing::warn!(path = %p.display(), error = %e, "opening for everyone"),
        }
    }
    if dconf {
        // Builds the database again and tells running desktops, which then read it.
        if let Err(e) = sys.run("dconf", &["update"]) {
            tracing::warn!(error = %e, "dconf update");
        }
    }
    if time {
        let _ = sys.run("systemctl", &["try-restart", "systemd-timesyncd"]);
    }
}

/// Users may read the icons; Windows lets them through the closed folder above by itself
/// (everyone holds "bypass traverse checking").
fn repair_windows(sys: &dyn Sys) {
    // Every round, since the folder may have been deleted and made again; granting a right that
    // is there already changes nothing.
    if !sys.path_exists(Path::new(WIN_ICONS)) {
        return;
    }
    match sys.run(
        "icacls.exe",
        &[WIN_ICONS, "/grant", "*S-1-5-32-545:(OI)(CI)RX"],
    ) {
        Ok(o) if o.ok() => {}
        Ok(o) => tracing::warn!(error = %o.text(), "opening the web app icons"),
        Err(e) => tracing::warn!(error = %e, "opening the web app icons"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    #[test]
    fn every_folder_on_the_way_is_opened() {
        assert_eq!(
            steps("/etc", "dconf/db/local.d"),
            ["/etc/dconf", "/etc/dconf/db", "/etc/dconf/db/local.d"].map(PathBuf::from)
        );
    }

    #[test]
    fn closed_settings_are_opened_and_the_desktop_told() {
        let sys = FakeSys::new(Platform::Linux);
        repair(&sys);
        assert!(sys.ran().is_empty(), "nothing to repair");
        for p in [
            "/usr/share/mydm",
            "/etc/dconf/db/local",
            "/etc/systemd/timesyncd.conf.d",
            "/var/lib/mydm",
        ] {
            sys.closed.lock().unwrap().insert(p.into());
        }
        repair(&sys);
        assert_eq!(
            sys.ran(),
            ["dconf update", "systemctl try-restart systemd-timesyncd"]
        );
        let left: Vec<_> = sys.closed.lock().unwrap().iter().cloned().collect();
        assert_eq!(
            left,
            [PathBuf::from("/var/lib/mydm")],
            "secrets stay closed"
        );
        repair(&sys);
        assert_eq!(sys.ran().len(), 2, "only once");
    }

    #[test]
    fn nothing_secret_is_on_the_lists() {
        for p in DIRS
            .iter()
            .map(|(r, b)| format!("{r}/{b}"))
            .chain(FILES.iter().map(|f| f.to_string()))
        {
            for secret in [
                "/var/",
                "shadow",
                "sudoers",
                "sssd",
                "NetworkManager",
                "rancher",
                "crypttab",
                "ssl",
                "broker",
            ] {
                assert!(!p.contains(secret), "{p}");
            }
        }
    }

    #[test]
    fn windows_users_may_read_web_app_icons() {
        let sys = FakeSys::new(Platform::Windows);
        repair(&sys);
        assert!(sys.ran().is_empty());
        sys.put(WIN_ICONS, "");
        repair(&sys);
        assert_eq!(
            sys.ran(),
            [format!(
                "icacls.exe {WIN_ICONS} /grant *S-1-5-32-545:(OI)(CI)RX"
            )]
        );
    }

    /// The service's umask is 077. The umask belongs to the whole process, so the check runs in
    /// this test program started again under a shell that sets it.
    #[cfg(unix)]
    #[test]
    fn files_for_everyone_under_the_services_umask() {
        let o = Command::new("sh")
            .args(["-c", "umask 077; exec \"$0\" --exact public_files::tests::under_umask_077 --ignored --nocapture"])
            .arg(std::env::current_exe().unwrap())
            .output()
            .unwrap();
        let out = String::from_utf8_lossy(&o.stdout);
        assert!(
            o.status.success() && out.contains("1 passed"),
            "{out}\n{}",
            String::from_utf8_lossy(&o.stderr)
        );
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "run by files_for_everyone_under_the_services_umask"]
    fn under_umask_077() {
        use crate::sys::OsSys;
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("mydm-public-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&d).unwrap();
        let sys = OsSys { root: d.clone() };
        let mode = |p: &str| {
            let m = std::fs::metadata(d.join(p)).unwrap();
            m.permissions().mode() & 0o777
        };
        sys.write(Path::new("/usr/share/mydm/branding/w.png"), b"x", 0o644)
            .unwrap();
        assert_eq!(mode("usr/share/mydm/branding/w.png"), 0o644);
        assert_eq!(mode("usr/share/mydm/branding"), 0o755);
        assert_eq!(mode("usr"), 0o755);
        // A secret's folder stays the agent's alone, and so does one that was there before.
        sys.write(Path::new("/var/lib/secret/k"), b"x", 0o600)
            .unwrap();
        assert_eq!(
            (mode("var/lib/secret/k"), mode("var/lib/secret")),
            (0o600, 0o700)
        );
        sys.write(Path::new("/var/lib/secret/open"), b"x", 0o644)
            .unwrap();
        assert_eq!(mode("var/lib/secret"), 0o700);
        // Programs: an ordinary umask, whichever way they are started.
        let made = |n: &str| d.join(n).to_string_lossy().into_owned();
        sys.run("touch", &[&made("a")]).unwrap();
        sys.run_env("touch", &[&made("b")], &[("X", "1")]).unwrap();
        sys.run_input("tee", &[&made("c")], b"x").unwrap();
        sys.run_spawning("touch", &[&made("d")]).unwrap();
        assert_eq!(["a", "b", "c", "d"].map(mode), [0o644; 4]);
        // Repair: what umask 077 left, and nothing else.
        std::fs::create_dir_all(d.join("etc/dconf/db/local.d")).unwrap();
        std::fs::write(d.join("etc/dconf/db/local"), "x").unwrap();
        assert_eq!(
            (mode("etc/dconf/db"), mode("etc/dconf/db/local")),
            (0o700, 0o600)
        );
        let chosen = d.join("etc/dconf/db/local.d");
        std::fs::set_permissions(&chosen, std::fs::Permissions::from_mode(0o750)).unwrap();
        repair(&sys);
        assert_eq!(
            (mode("etc/dconf/db"), mode("etc/dconf/db/local")),
            (0o755, 0o644)
        );
        assert_eq!(
            mode("etc/dconf/db/local.d"),
            0o750,
            "an administrator's choice"
        );
        assert_eq!(mode("var/lib/secret"), 0o700);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
