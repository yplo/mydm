// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Turning BPF LSM on at boot (`desktop.app_control@1` `linux.ebpf_boot`,
//! docs/design/linux-enforcement-with-ebpf.md "Turning BPF LSM on"): `bpf` is added to the
//! kernel's `lsm=` list, keeping every module that runs now in its order, through the
//! distribution's own tools (a GRUB drop-in and `update-grub` on Debian and Ubuntu, `grubby` on the
//! Red Hat family). The restart is asked of the update schedule, so it waits for an allowed time.
//! Never done without the field; taken out again when no setting asks, effective at the next
//! restart. Security path: it changes how the machine starts.

use crate::plugins::directory_signin::family;
use crate::sys::Sys;
use mdm_core::directory_signin::Family;
use serde::{Deserialize, Serialize};
use std::path::Path;

const DROP_IN: &str = "/etc/default/grub.d/90-mydm-ebpf.cfg";
const RECORD: &str = "ebpf-boot.json";
const HEADER: &str = "# Managed by the MyDM agent (desktop.app_control@1 linux.ebpf_boot)";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Boot {
    Debian,
    Rhel,
}

/// What the agent changed, so it can take it out again.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Done {
    boot: Boot,
    /// The whole argument, `lsm=…,bpf`.
    arg: String,
}

/// `lsm=` for this list with `bpf` added at the end; None when a name isn't a plain module name
/// (nothing odd ever reaches a boot configuration) or `bpf` is there already.
pub fn lsm_arg(active: &[String]) -> Option<String> {
    let plain = |m: &String| {
        !m.is_empty()
            && m.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    };
    if !active.iter().all(plain) || active.iter().any(|m| m == "bpf") {
        return None;
    }
    let mut l: Vec<&str> = active.iter().map(String::as_str).collect();
    l.push("bpf");
    Some(format!("lsm={}", l.join(",")))
}

fn boot_of(sys: &dyn Sys) -> Option<Boot> {
    let has = |p: &str| sys.path_exists(Path::new(p));
    if !has("/etc/default/grub") {
        return None;
    }
    match family(sys) {
        Family::Debian if has("/usr/sbin/update-grub") => Some(Boot::Debian),
        Family::Rhel if has("/usr/sbin/grubby") || has("/sbin/grubby") => Some(Boot::Rhel),
        _ => None,
    }
}

fn ok(sys: &dyn Sys, program: &str, args: &[&str]) -> Result<(), String> {
    match sys.run(program, args) {
        Ok(o) if o.ok() => Ok(()),
        Ok(o) => Err(format!("{program}: {}", o.text().trim())),
        Err(e) => Err(format!("{program}: {e}")),
    }
}

fn load(sys: &dyn Sys, dir: &Path) -> Option<Done> {
    sys.read_string(&dir.join(RECORD))
        .ok()
        .flatten()
        .and_then(|t| serde_json::from_str(&t).ok())
}

/// Bring the boot configuration in line with `want`. Returns a problem to report, if any.
/// `active` is the kernel's LSM list now (None: securityfs not readable).
pub fn apply(sys: &dyn Sys, dir: &Path, want: bool, active: Option<&[String]>) -> Option<String> {
    let done = load(sys, dir);
    match (want, done) {
        (true, Some(_)) | (false, None) => None,
        (true, None) => {
            let active = active?;
            // Running with bpf already (the Red Hat family by default): nothing to do.
            let arg = lsm_arg(active)?;
            let Some(boot) = boot_of(sys) else {
                return Some(
                    "BPF LSM can't be turned on here: no GRUB managed by update-grub or grubby"
                        .into(),
                );
            };
            // Written down first, so a crash halfway still takes it out again.
            let d = Done {
                boot,
                arg: arg.clone(),
            };
            let rec = serde_json::to_vec(&d).unwrap_or_default();
            if let Err(e) = sys.write(&dir.join(RECORD), &rec, 0o600) {
                return Some(format!("BPF LSM at boot: {e}"));
            }
            let r = match boot {
                Boot::Debian => sys
                    .write(
                        Path::new(DROP_IN),
                        format!("{HEADER}\nGRUB_CMDLINE_LINUX=\"$GRUB_CMDLINE_LINUX {arg}\"\n")
                            .as_bytes(),
                        0o644,
                    )
                    .map_err(|e| e.to_string())
                    .and_then(|_| ok(sys, "update-grub", &[])),
                Boot::Rhel => ok(
                    sys,
                    "grubby",
                    &["--update-kernel=ALL", &format!("--args={arg}")],
                ),
            };
            match r {
                Ok(()) => {
                    crate::schedule::request_restart(dir, chrono::Utc::now());
                    tracing::info!(%arg, "BPF LSM turned on for the next allowed restart");
                    None
                }
                Err(e) => Some(format!("BPF LSM at boot: {e}")),
            }
        }
        (false, Some(d)) => {
            let r = match d.boot {
                Boot::Debian => {
                    let _ = sys.remove(Path::new(DROP_IN));
                    ok(sys, "update-grub", &[])
                }
                Boot::Rhel => ok(
                    sys,
                    "grubby",
                    &["--update-kernel=ALL", &format!("--remove-args={}", d.arg)],
                ),
            };
            match r {
                Ok(()) => {
                    let _ = sys.remove(&dir.join(RECORD));
                    None
                }
                Err(e) => Some(format!("BPF LSM at boot, taking it out: {e}")),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;
    use mdm_core::Platform;

    fn l(s: &str) -> Vec<String> {
        s.split(',').map(String::from).collect()
    }

    #[test]
    fn lsm_list_keeps_the_order_and_refuses_odd_names() {
        assert_eq!(
            lsm_arg(&l("lockdown,capability,landlock,yama,apparmor")).as_deref(),
            Some("lsm=lockdown,capability,landlock,yama,apparmor,bpf")
        );
        assert_eq!(lsm_arg(&l("capability,selinux,bpf")), None);
        assert_eq!(lsm_arg(&l("apparmor quiet")), None);
        assert_eq!(lsm_arg(&l("apparmor\"")), None);
    }

    #[test]
    fn ubuntu_gets_a_drop_in_a_restart_request_and_loses_both_again() {
        let sys = FakeSys::new(Platform::Linux);
        let dir = std::env::temp_dir().join(format!("mydm-ebpf-boot-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        sys.put("/etc/os-release", "ID=ubuntu\nID_LIKE=debian\n");
        sys.put("/etc/default/grub", "GRUB_CMDLINE_LINUX=\"\"\n");
        sys.put("/usr/sbin/update-grub", "");
        let active = l("lockdown,capability,landlock,yama,apparmor");
        assert_eq!(apply(&sys, &dir, false, Some(&active)), None);
        assert!(sys.read_string(Path::new(DROP_IN)).unwrap().is_none());
        assert_eq!(apply(&sys, &dir, true, Some(&active)), None);
        let drop_in = sys.read_string(Path::new(DROP_IN)).unwrap().unwrap();
        assert!(drop_in.contains("lsm=lockdown,capability,landlock,yama,apparmor,bpf"));
        assert!(crate::schedule::restart_state(&dir).requested_at.is_some());
        // Asked again: nothing more.
        let runs = sys.ran().len();
        assert_eq!(apply(&sys, &dir, true, Some(&active)), None);
        assert_eq!(sys.ran().len(), runs);
        assert_eq!(apply(&sys, &dir, false, Some(&active)), None);
        assert!(sys.read_string(Path::new(DROP_IN)).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bpf_already_running_needs_nothing() {
        let sys = FakeSys::new(Platform::Linux);
        let dir = std::env::temp_dir().join(format!("mydm-ebpf-boot2-{}", std::process::id()));
        assert_eq!(
            apply(&sys, &dir, true, Some(&l("capability,selinux,bpf"))),
            None
        );
        assert!(sys.ran().is_empty());
    }
}
