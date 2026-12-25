// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `desktop.driver_package@1`: one driver package from a feed on Linux or FreeBSD, installed
//! where the device has hardware it serves, or held for a block
//! (docs/design/driver-updates-on-every-platform.md).
//!
//! The decisions are those of Windows drivers, in the same order (`mdm_core::drivers`): the
//! package must fit hardware this device reports (the platform's own IDs, matched as modprobe
//! matches modaliases); a working driver that didn't come from the operating system or MyDM
//! (DKMS, akmod, a maker's installer, or one whose origin is unknown) is kept; then only a newer
//! version than the one installed goes on. Installing is the app plugin's (`desktop.applications`
//! with the same package fields), after the install plan and business hours agree.
//!
//! Secure Boot: a kernel module the firmware doesn't trust doesn't load, and MyDM never enrols a
//! key or turns Secure Boot off. A package not marked `signed_for_secure_boot` waits (pending) on
//! a device with Secure Boot on, and nothing is installed.
//!
//! `hold` (a block): the package manager holds the package (`apt-mark hold`, `dnf versionlock
//! exclude`, `zypper addlock`, `pkg lock`), so a normal upgrade leaves it where it is; removing the
//! setting lifts the hold. A kernel module is never blacklisted: that can stop a machine starting.
//!
//! Removing an install setting leaves the package as it is (a missing display or network driver
//! is worse than an old one); `remove` rolls back, only a package MyDM installed.

use super::applications::{detect, probe, Applications};
use super::{Applied, Plugin};
use crate::sys::Sys;
use mdm_core::drivers::{
    compare_package_versions, keeps_own_package_driver, match_rank, PackageStyle, PnpDevice,
};
use mdm_core::policy::SettingState;
use mdm_core::Platform;
use serde_json::{json, Value};
use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::path::Path;

pub struct DriverPackages;

/// The setting type name.
pub const NAME: &str = "desktop.driver_package";

const SECURE_BOOT: &str =
    "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";

fn style(format: &str) -> Option<PackageStyle> {
    match format {
        "deb" => Some(PackageStyle::Deb),
        "rpm" => Some(PackageStyle::Rpm),
        "pkg" => Some(PackageStyle::Pkg),
        _ => None,
    }
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn pending(detail: String, record: Option<Value>) -> Applied {
    Applied {
        state: SettingState::Pending,
        detail: Some(detail),
        record,
    }
}

fn kept(detail: String, record: Option<Value>) -> Applied {
    let mut r = Applied::ok(false, record);
    r.detail = Some(detail);
    r
}

/// The devices read this round (the inventory's, or read now).
fn hardware(sys: &dyn Sys) -> Vec<PnpDevice> {
    crate::drivers::last_read()
        .or_else(|| crate::drivers::collect(sys))
        .map(|d| d.devices)
        .unwrap_or_default()
}

fn secure_boot_on(sys: &dyn Sys) -> bool {
    sys.read(Path::new(SECURE_BOOT))
        .ok()
        .flatten()
        .and_then(|v| v.last().copied())
        == Some(1)
}

/// Whether the content cache should fetch the setting's package here: an install, and hardware
/// on this device that it serves (most approved drivers fit few devices). Hardware is read as the
/// Windows driver plugin's files are chosen (`crate::drivers::ensure_read`).
pub fn wanted_here(value: &Value) -> bool {
    if value["action"].as_str().unwrap_or("install") != "install" {
        return false;
    }
    let patterns = strings(&value["hardware"]);
    crate::drivers::last_read()
        .is_some_and(|d| d.devices.iter().any(|x| match_rank(x, &patterns).is_some()))
}

// ---- the record of packages MyDM installed (crate::drivers_unix::RECORD) ----

fn record_path() -> std::path::PathBuf {
    crate::state::machine_dir().join(crate::drivers_unix::RECORD)
}

fn note_ours(sys: &dyn Sys, add: &[String], drop: &[String]) {
    let mut ours: BTreeSet<String> = crate::drivers_unix::installed_by_mydm(sys);
    let before = ours.clone();
    ours.extend(add.iter().cloned());
    for d in drop {
        ours.remove(d);
    }
    if ours != before {
        let text = json!({"packages": ours}).to_string();
        let _ = sys.write(&record_path(), text.as_bytes(), 0o600);
    }
}

// ---- holds ----

fn run_ok(sys: &dyn Sys, prog: &str, args: &[&str]) -> Result<(), String> {
    match sys.run(prog, args) {
        Ok(o) if o.ok() => Ok(()),
        Ok(o) => Err(format!(
            "{prog} {}: {}",
            args.join(" "),
            o.stderr.trim().lines().last().unwrap_or("failed")
        )),
        Err(e) => Err(format!("{prog}: {e}")),
    }
}

fn has(sys: &dyn Sys, prog: &str) -> bool {
    sys.run(prog, &["--version"]).is_ok_and(|o| o.ok())
}

const VERSIONLOCK_MISSING: &str = "holding an rpm package needs dnf's versionlock plugin \
     (python3-dnf-plugin-versionlock): install it, or allow Automatic setup of what settings need \
     (recipe dnf-versionlock)";

/// The words of the recipe `dnf-versionlock` while automatic setup waits to add it (approval,
/// business hours, a restart); `None` when it isn't waiting.
fn waiting_for_versionlock() -> Option<String> {
    use mdm_core::device_setup::State;
    crate::device_setup::open_of(NAME)
        .into_iter()
        .find(|o| {
            o.id == "dnf-versionlock"
                && matches!(
                    o.state,
                    State::WaitingApproval | State::WaitingTime | State::WaitingRestart
                )
        })
        .map(|o| o.detail)
}

/// Whether dnf has its `versionlock` command: built into dnf 5, a plugin for dnf 4 (the same
/// files the recipe `dnf-versionlock` looks for).
fn has_versionlock(sys: &dyn Sys) -> bool {
    mdm_core::device_setup::recipe("dnf-versionlock").is_some_and(|r| {
        r.files
            .iter()
            .any(|f| sys.path_exists(std::path::Path::new(f)))
    })
}

/// Hold `package` where the package manager can: `Ok(false)` when it isn't installed (FreeBSD's
/// lock needs an installed package; MyDM itself never installs a blocked one).
fn hold(sys: &dyn Sys, format: &str, package: &str) -> Result<bool, String> {
    match format {
        "deb" => run_ok(sys, "apt-mark", &["hold", package]).map(|_| true),
        "rpm" if has(sys, "zypper") => {
            run_ok(sys, "zypper", &["--non-interactive", "addlock", package]).map(|_| true)
        }
        "rpm" if !has_versionlock(sys) => Err(VERSIONLOCK_MISSING.into()),
        "rpm" => run_ok(sys, "dnf", &["-y", "-q", "versionlock", "exclude", package]).map(|_| true),
        "pkg" => {
            let installed = sys
                .run("pkg", &["info", "-e", package])
                .is_ok_and(|o| o.ok());
            if !installed {
                return Ok(false);
            }
            run_ok(sys, "pkg", &["lock", "-y", "-q", package]).map(|_| true)
        }
        f => Err(format!("unknown format {f:?}")),
    }
}

fn unhold(sys: &dyn Sys, format: &str, package: &str) -> Result<(), String> {
    match format {
        "deb" => run_ok(sys, "apt-mark", &["unhold", package]),
        "rpm" if has(sys, "zypper") => {
            run_ok(sys, "zypper", &["--non-interactive", "removelock", package])
        }
        // Without the versionlock command nothing could have been held: nothing to undo.
        "rpm" if !has_versionlock(sys) => Ok(()),
        "rpm" => run_ok(sys, "dnf", &["-y", "-q", "versionlock", "delete", package]),
        "pkg" => run_ok(sys, "pkg", &["unlock", "-y", "-q", package]),
        f => Err(format!("unknown format {f:?}")),
    }
}

/// Whether the package manager holds `package` now (drift of a hold).
fn held_now(sys: &dyn Sys, format: &str, package: &str) -> Option<bool> {
    let out = match format {
        "deb" => sys.run("apt-mark", &["showhold"]).ok()?,
        "rpm" if has(sys, "zypper") => sys.run("zypper", &["--non-interactive", "locks"]).ok()?,
        // Without the versionlock command nothing can be held.
        "rpm" if !has_versionlock(sys) => return Some(false),
        "rpm" => sys.run("dnf", &["-q", "versionlock", "list"]).ok()?,
        "pkg" => sys.run("pkg", &["lock", "-l", "-q"]).ok()?,
        _ => return None,
    };
    if !out.ok() {
        return None;
    }
    // dnf lists `!name-0:*`, zypper a table, pkg `name-version`: a whole word is enough.
    Some(out.stdout.lines().any(|l| {
        l.split(|c: char| c.is_whitespace() || c == '|' || c == '!')
            .any(|w| w == package || w.starts_with(&format!("{package}-")))
    }))
}

impl Plugin for DriverPackages {
    fn name(&self) -> &'static str {
        NAME
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux, Platform::Freebsd]
    }

    fn apply(&self, sys: &dyn Sys, id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let format = value["format"].as_str().unwrap_or_default();
        let Some(st) = style(format) else {
            return Applied::failed(format!("unknown format {format:?}"), prev.cloned());
        };
        if (format == "pkg") != (sys.platform() == Platform::Freebsd) {
            let mut r = Applied::ok(false, prev.cloned());
            r.state = SettingState::Unsupported;
            r.detail = Some(format!("a {format} package is not for this system"));
            return r;
        }
        let Some(package) = value["package_name"].as_str().filter(|p| !p.is_empty()) else {
            return Applied::failed("`package_name` is missing", prev.cloned());
        };
        let action = value["action"].as_str().unwrap_or("install");
        // A setting that held a package and now asks for something else lifts the hold first
        // (a server that reused the hold's setting ID for the install that followed it).
        if action != "hold" {
            if let Some(prev) = prev {
                if let (Some(p), Some(f)) = (prev["hold"].as_str(), prev["format"].as_str()) {
                    if held_now(sys, f, p) == Some(true) {
                        if let Err(e) = unhold(sys, f, p) {
                            return Applied::failed(e, Some(prev.clone()));
                        }
                    }
                }
            }
        }
        match action {
            "hold" => {
                let rec = json!({"hold": package, "format": format});
                if held_now(sys, format, package) == Some(true) {
                    return Applied::ok(false, Some(rec));
                }
                match hold(sys, format, package) {
                    Ok(true) => Applied::ok(true, Some(rec)),
                    Ok(false) => kept(
                        format!("{package} is not installed; MyDM won't install it"),
                        Some(rec),
                    ),
                    Err(e) => match waiting_for_versionlock() {
                        // Automatic setup will add the plugin once its approval or time comes.
                        Some(words) => pending(words, Some(rec)),
                        None => Applied::failed(e, Some(rec)),
                    },
                }
            }
            "remove" => {
                if !crate::drivers_unix::installed_by_mydm(sys).contains(package) {
                    return kept(
                        format!("{package} wasn't installed by MyDM; left as it is"),
                        prev.cloned(),
                    );
                }
                let mut v = value.clone();
                v["action"] = json!("remove");
                let r = Applications.apply(sys, id, &v, prev);
                if matches!(r.state, SettingState::Applied | SettingState::Compliant) {
                    note_ours(sys, &[], &[package.to_string()]);
                }
                r
            }
            "install" => self.install(sys, id, value, prev, format, st, package),
            a => Applied::failed(format!("unknown action {a:?}"), prev.cloned()),
        }
    }

    /// Only a hold is undone; an installed driver stays (see the module notes).
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        match (record["hold"].as_str(), record["format"].as_str()) {
            (Some(p), Some(f)) => unhold(sys, f, p),
            _ => Ok(()),
        }
    }
}

impl DriverPackages {
    #[allow(clippy::too_many_arguments)]
    fn install(
        &self,
        sys: &dyn Sys,
        id: &str,
        value: &Value,
        prev: Option<&Value>,
        format: &str,
        st: PackageStyle,
        package: &str,
    ) -> Applied {
        let patterns = strings(&value["hardware"]);
        let version = value["version"].as_str().unwrap_or_default();
        // A package built for another release of the distribution is never installed here.
        if let Some(r) = value["release"].as_str() {
            if format != "pkg"
                && !super::applications::package_set::releases(sys)
                    .iter()
                    .any(|x| x == r)
            {
                return kept(format!("built for {r}, not this release"), prev.cloned());
            }
        }
        let devices = hardware(sys);
        let fits: Vec<&PnpDevice> = devices
            .iter()
            .filter(|d| match_rank(d, &patterns).is_some())
            .collect();
        if fits.is_empty() {
            return kept(
                "no hardware on this device that the driver serves".into(),
                prev.cloned(),
            );
        }
        let installed = detect(sys, &probe(format, None, Some(package.into()), None, false));
        // A working driver from elsewhere stays, whatever its version.
        if let Some(d) = fits
            .iter()
            .find(|d| keeps_own_package_driver(d, &patterns, st, version, installed.as_deref()))
        {
            let module = d
                .driver
                .as_ref()
                .and_then(|x| x.module.clone())
                .unwrap_or_else(|| "its driver".into());
            return kept(
                format!(
                    "kept: {} uses {module}, which didn't come from the operating system or MyDM",
                    d.instance_id
                ),
                prev.cloned(),
            );
        }
        if let Some(i) = installed.as_deref() {
            if compare_package_versions(st, version, i) != Ordering::Greater {
                let mut r = Applied::ok(false, prev.cloned());
                if compare_package_versions(st, version, i) == Ordering::Less {
                    r.detail = Some(format!("{package} {i} is newer than {version}"));
                }
                return r;
            }
        }
        if secure_boot_on(sys) && value["signed_for_secure_boot"].as_bool() != Some(true) {
            return pending(
                format!(
                    "Secure Boot is on and {package}'s modules aren't marked as signed with a key \
                     the firmware trusts; MyDM never enrols a key"
                ),
                prev.cloned(),
            );
        }
        // The same ID the plan request names (install_plan::named_items).
        let item = mdm_core::install_plan::driver_package_item(value)
            .unwrap_or_else(|| format!("pkg:{package}:{version}"));
        if let Some(why) = crate::install_plan::held(mdm_core::install_plan::Kind::Driver, &item) {
            return pending(why, prev.cloned());
        }
        let d = crate::schedule::check(mdm_core::update_schedule::Kind::Driver, &item, false);
        if !d.goes() {
            return pending(d.detail().unwrap_or_default(), prev.cloned());
        }
        let mut v = value.clone();
        v["action"] = json!("install");
        v["uninstall_on_removal"] = json!(false);
        let r = Applications.apply(sys, id, &v, prev);
        if r.state == SettingState::Applied {
            note_ours(sys, &[package.to_string()], &[]);
        }
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;
    use mdm_core::drivers::{DriverInUse, DriverOrigin, PnpDevices};

    const NIC: &str = "pci:v000010ECd00008125sv00001043sd000087D7bc02sc00i00";

    fn setting(action: &str) -> Value {
        json!({
            "name": "kmod-r8125", "action": action, "format": "rpm", "version": "9.015.00-1.el10_0",
            "package_name": "kmod-r8125",
            "hardware": ["pci:v000010ECd00008125sv*sd*bc*sc*i*"],
        })
    }

    fn with_nic(driver: Option<DriverInUse>) {
        crate::drivers::set_last_read(Some(PnpDevices {
            devices: vec![PnpDevice {
                instance_id: "pci/0000:03:00.0".into(),
                hardware_ids: vec![NIC.into()],
                driver,
                ..Default::default()
            }],
        }));
    }

    fn fake() -> FakeSys {
        let s = FakeSys::new(Platform::Linux);
        s.answer("rpm -q", 1, "package kmod-r8125 is not installed");
        s
    }

    #[test]
    fn only_where_the_hardware_is() {
        let _g = crate::drivers::TEST_LOCK.lock().unwrap();
        crate::drivers::set_last_read(Some(PnpDevices::default()));
        let s = fake();
        let r = DriverPackages.apply(&s, "a", &setting("install"), None);
        assert_eq!(r.state, SettingState::Compliant, "{:?}", r.detail);
        assert!(r.detail.unwrap().contains("no hardware"));
        assert!(!s.ran().iter().any(|c| c.starts_with("dnf install")));
    }

    #[test]
    fn a_driver_from_elsewhere_is_kept() {
        let _g = crate::drivers::TEST_LOCK.lock().unwrap();
        with_nic(Some(DriverInUse {
            module: Some("r8125".into()),
            origin: Some(DriverOrigin::Other),
            ..Default::default()
        }));
        let s = fake();
        let r = DriverPackages.apply(&s, "a", &setting("install"), None);
        assert_eq!(r.state, SettingState::Compliant);
        assert!(
            r.detail.unwrap().contains("kept"),
            "the maker's driver stays"
        );
    }

    #[test]
    fn secure_boot_waits_for_signed_modules() {
        let _g = crate::drivers::TEST_LOCK.lock().unwrap();
        with_nic(Some(DriverInUse {
            module: Some("r8169".into()),
            origin: Some(DriverOrigin::Os),
            ..Default::default()
        }));
        let s = fake();
        s.put(SECURE_BOOT, "\u{6}\0\0\0\u{1}");
        let r = DriverPackages.apply(&s, "a", &setting("install"), None);
        assert_eq!(r.state, SettingState::Pending, "{:?}", r.detail);
        assert!(r.detail.unwrap().contains("Secure Boot"));
    }

    #[test]
    fn newer_installed_is_left_alone() {
        let _g = crate::drivers::TEST_LOCK.lock().unwrap();
        with_nic(Some(DriverInUse {
            module: Some("r8125".into()),
            package: Some("kmod-r8125".into()),
            origin: Some(DriverOrigin::Mydm),
            ..Default::default()
        }));
        let s = FakeSys::new(Platform::Linux);
        s.answer("rpm -q", 0, "9.016.00-1.el10_0");
        let r = DriverPackages.apply(&s, "a", &setting("install"), None);
        assert_eq!(r.state, SettingState::Compliant, "{:?}", r.detail);
        assert!(r.detail.unwrap_or_default().contains("newer"));
    }

    #[test]
    fn holds_and_lifts() {
        let s = FakeSys::new(Platform::Linux);
        s.answer("zypper --version", 1, "");
        let mut v = setting("hold");
        v["format"] = json!("deb");
        let r = DriverPackages.apply(&s, "a", &v, None);
        assert_eq!(r.state, SettingState::Applied, "{:?}", r.detail);
        assert!(
            s.ran().iter().any(|c| c == "apt-mark hold kmod-r8125"),
            "{:?}",
            s.ran()
        );
        DriverPackages
            .remove(&s, r.record.as_ref().unwrap())
            .unwrap();
        assert!(s.ran().iter().any(|c| c == "apt-mark unhold kmod-r8125"));
        // Never a blacklist.
        assert!(!s
            .ran()
            .iter()
            .any(|c| c.contains("blacklist") || c.contains("modprobe")));
    }

    #[test]
    fn an_rpm_hold_needs_the_versionlock_plugin() {
        let s = FakeSys::new(Platform::Linux);
        s.answer("zypper --version", 1, "");
        let r = DriverPackages.apply(&s, "a", &setting("hold"), None);
        assert_eq!(r.state, SettingState::Failed, "{:?}", r.detail);
        assert!(r.detail.unwrap().contains("dnf-versionlock"));
        assert!(
            !s.ran().iter().any(|c| c.contains("versionlock")),
            "{:?}",
            s.ran()
        );
        // Nothing was held, so dropping the setting has nothing to undo (no retry every round).
        DriverPackages
            .remove(&s, &json!({"hold": "kmod-r8125", "format": "rpm"}))
            .unwrap();
        assert!(!s.ran().iter().any(|c| c.contains("versionlock")));

        s.put("/etc/dnf/plugins/versionlock.conf", "[main]\nenabled = 1\n");
        let r = DriverPackages.apply(&s, "a", &setting("hold"), None);
        assert_eq!(r.state, SettingState::Applied, "{:?}", r.detail);
        assert!(s
            .ran()
            .iter()
            .any(|c| c == "dnf -y -q versionlock exclude kmod-r8125"));
    }

    #[test]
    fn a_hold_whose_setting_becomes_an_install_is_lifted() {
        let s = FakeSys::new(Platform::Linux);
        s.answer("zypper --version", 1, "");
        s.answer("apt-mark showhold", 0, "kmod-r8125\n");
        let prev = json!({"hold": "kmod-r8125", "format": "deb"});
        let mut v = setting("install");
        v["format"] = json!("deb");
        DriverPackages.apply(&s, "a", &v, Some(&prev));
        assert!(
            s.ran().iter().any(|c| c == "apt-mark unhold kmod-r8125"),
            "{:?}",
            s.ran()
        );
    }

    #[test]
    fn rollback_only_what_mydm_installed() {
        let s = FakeSys::new(Platform::Linux);
        let r = DriverPackages.apply(&s, "a", &setting("remove"), None);
        assert_eq!(r.state, SettingState::Compliant);
        assert!(r.detail.unwrap().contains("wasn't installed by MyDM"));
        assert!(!s
            .ran()
            .iter()
            .any(|c| c.contains("remove") || c.contains("erase")));
    }

    #[test]
    fn a_freebsd_package_is_not_for_linux() {
        let s = FakeSys::new(Platform::Linux);
        let mut v = setting("install");
        v["format"] = json!("pkg");
        assert_eq!(
            DriverPackages.apply(&s, "a", &v, None).state,
            SettingState::Unsupported
        );
    }
}
