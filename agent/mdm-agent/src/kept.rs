// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Unenroll that keeps the hardening (docs/contracts/v1.md §21; PLAN.md, Unenrollment, mode
//! "Release"): the `unenroll` command with `params.settings: "keep"` leaves the security settings
//! in place and removes only what works while the device is managed. The undo records of the kept
//! settings (the values found before the agent first changed them) go to `kept-settings.json` in
//! the state folder, which outlives the enrollment and the package, so `mdm-agent
//! restore-settings` can still put the originals back later, with no server and no network.
//!
//! The file holds one generation per keep-unenroll, newest last. Restoring undoes the newest
//! generation first, so after several enroll / keep-unenroll cycles the device ends where it was
//! before the first enrollment.

use crate::plugins::{self, Plugin};
use crate::sys::Sys;
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// The file in the state folder.
pub const FILE: &str = "kept-settings.json";

/// Setting types that stay on the device with `keep` (hardening). Everything else is removed as
/// in a normal unenroll: settings that point at the MDM (`windows.update_source`), grant trust or
/// access (`desktop.ca_certificates`, `desktop.temporary_admin`), carry secrets
/// (`desktop.network`) or are not hardening (applications). A plugin added later is removed
/// unless it is added here on purpose.
pub const KEEP_ON_UNENROLL: &[&str] = &[
    "desktop.password",
    "desktop.screen_lock",
    "desktop.firewall",
    "desktop.time",
    "desktop.compliance_profile",
    "linux.sysctl",
    "linux.systemd_unit",
    "windows.registry",
    "windows.group_policy",
    "windows.admin_templates",
    "windows.security_policy",
    "windows.service",
    "windows.pinned_apps",
    "windows.remove_apps",
];

/// What the unenroll command asked for (`params.settings`). Missing or unknown values mean
/// `Remove`, the direction that never leaves the MDM's settings behind by surprise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsMode {
    Remove,
    Keep,
}

impl SettingsMode {
    pub fn from_params(params: &Value) -> Self {
        match params.get("settings").and_then(|v| v.as_str()) {
            Some("keep") => SettingsMode::Keep,
            _ => SettingsMode::Remove,
        }
    }
}

/// Whether a setting (`type#id` key of the applied map) is kept with `keep`.
pub fn is_kept(key: &str) -> bool {
    let name = key.split('#').next().unwrap_or_default();
    KEEP_ON_UNENROLL.contains(&name)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KeptFile {
    #[serde(default = "one")]
    pub format: u32,
    #[serde(default)]
    pub generations: Vec<Generation>,
}

fn one() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Generation {
    /// The unenroll command that kept these (a repeated command replaces its own generation).
    pub command_id: Uuid,
    pub device_id: Uuid,
    pub kept_at: DateTime<Utc>,
    /// Undo records by `type#id`, exactly as the plugins wrote them.
    pub records: BTreeMap<String, Value>,
}

pub fn path(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

pub fn load(dir: &Path) -> Result<Option<KeptFile>> {
    match std::fs::read(path(dir)) {
        Ok(b) => Ok(Some(
            serde_json::from_slice(&b).context("reading the kept settings file")?,
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).context("reading the kept settings file"),
    }
}

fn save(dir: &Path, f: &KeptFile) -> Result<()> {
    crate::state::write_private(&path(dir), &serde_json::to_vec_pretty(f)?)
}

/// Unenroll with `keep`: move the kept settings' records out of `applied` into the file (written
/// first, so a crash never loses them), then undo everything else. Returns the kept setting keys
/// and the errors of the undo.
pub fn keep_and_remove_rest(
    dir: &Path,
    plugins: &[Box<dyn Plugin>],
    sys: &dyn Sys,
    applied: &mut BTreeMap<String, Value>,
    command_id: Uuid,
    device_id: Uuid,
) -> Result<(Vec<String>, Vec<String>)> {
    let records: BTreeMap<String, Value> = applied
        .iter()
        .filter(|(k, _)| is_kept(k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let kept: Vec<String> = records.keys().cloned().collect();
    if !records.is_empty() {
        let mut f = load(dir)?.unwrap_or_default();
        f.format = 1;
        f.generations.retain(|g| g.command_id != command_id);
        f.generations.push(Generation {
            command_id,
            device_id,
            kept_at: Utc::now(),
            records,
        });
        save(dir, &f)?;
    }
    applied.retain(|k, _| !is_kept(k));
    let errors = plugins::remove_all(plugins, sys, applied);
    Ok((kept, errors))
}

/// `mdm-agent restore-settings`: undo every kept generation, newest first. Generations that undo
/// completely leave the file; what failed stays for another try. Returns (undone keys, errors).
pub fn restore(
    dir: &Path,
    plugins: &[Box<dyn Plugin>],
    sys: &dyn Sys,
) -> Result<(Vec<String>, Vec<String>)> {
    let Some(mut f) = load(dir)? else {
        return Ok((vec![], vec![]));
    };
    let mut undone = vec![];
    let mut errors = vec![];
    let mut left = vec![];
    while let Some(mut g) = f.generations.pop() {
        let before: Vec<String> = g.records.keys().cloned().collect();
        let errs = plugins::remove_all(plugins, sys, &mut g.records);
        undone.extend(before.into_iter().filter(|k| !g.records.contains_key(k)));
        errors.extend(errs);
        if !g.records.is_empty() {
            left.push(g);
            // An older generation restored over a newer one that failed would leave a mix;
            // stop here and keep the rest for the next try.
            break;
        }
    }
    left.reverse();
    f.generations.extend(left);
    if f.generations.is_empty() {
        match std::fs::remove_file(path(dir)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).context("removing the kept settings file"),
        }
    } else {
        save(dir, &f)?;
    }
    Ok((undone, errors))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugins::all;
    use crate::sys::FakeSys;
    use crate::sys::RegValue;
    use mdm_core::Platform;
    use serde_json::json;

    struct Tmp(PathBuf);
    impl Tmp {
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn tmp() -> Tmp {
        let d = std::env::temp_dir().join(format!("mdm-kept-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&d).unwrap();
        Tmp(d)
    }

    #[test]
    fn mode_defaults_to_remove() {
        assert_eq!(SettingsMode::from_params(&json!({})), SettingsMode::Remove);
        assert_eq!(
            SettingsMode::from_params(&json!({"settings": "remove"})),
            SettingsMode::Remove
        );
        assert_eq!(
            SettingsMode::from_params(&json!({"settings": "KEEP"})),
            SettingsMode::Remove
        );
        assert_eq!(
            SettingsMode::from_params(&json!({"settings": 1})),
            SettingsMode::Remove
        );
        assert_eq!(
            SettingsMode::from_params(&json!({"settings": "keep"})),
            SettingsMode::Keep
        );
    }

    #[test]
    fn keep_list_names_real_plugins_and_leaves_managed_only_ones_out() {
        let names: Vec<&str> = all().iter().map(|p| p.name()).collect();
        for k in KEEP_ON_UNENROLL {
            assert!(names.contains(k), "{k} is not a plugin");
        }
        for always in [
            "windows.update_source",
            "desktop.ca_certificates",
            "desktop.network",
            "desktop.temporary_admin",
            "desktop.applications",
        ] {
            assert!(!is_kept(&format!("{always}#default")), "{always}");
        }
        assert!(is_kept("linux.sysctl#hardening"));
    }

    #[test]
    fn keeps_sysctl_removes_the_rest_and_restores_later() {
        let dir = tmp();
        let sys = FakeSys::new(Platform::Linux);
        let plugins = all();
        sys.put("/proc/sys/kernel/kptr_restrict", "0\n");
        let sysctl = plugins.iter().find(|p| p.name() == "linux.sysctl").unwrap();
        let a = sysctl.apply(
            &sys,
            "hardening",
            &json!({"values": {"kernel.kptr_restrict": 2}}),
            None,
        );
        let file = "/etc/sysctl.d/90-mydm-hardening.conf";
        assert!(sys.file(file).is_some());
        let mut applied = BTreeMap::new();
        applied.insert("linux.sysctl#hardening".to_string(), a.record.unwrap());
        // A setting outside the keep list (a CA the agent added): removed.
        sys.put("/usr/local/share/ca-certificates/mydm-x.crt", "PEM");
        applied.insert(
            "desktop.ca_certificates#corp".to_string(),
            json!({"files": ["/usr/local/share/ca-certificates/mydm-x.crt"]}),
        );
        let cmd = Uuid::now_v7();
        let dev = Uuid::now_v7();
        let (kept, errors) =
            keep_and_remove_rest(dir.path(), &plugins, &sys, &mut applied, cmd, dev).unwrap();
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(kept, vec!["linux.sysctl#hardening".to_string()]);
        assert!(applied.is_empty());
        assert!(sys.file(file).is_some(), "the hardening stays");
        let f = load(dir.path()).unwrap().unwrap();
        assert_eq!(f.generations.len(), 1);
        assert_eq!(
            f.generations[0].records["linux.sysctl#hardening"]["before"]["kernel.kptr_restrict"],
            "0"
        );

        // The same command again (a crash before the ack) replaces its own generation.
        let mut again = BTreeMap::new();
        again.insert(
            "linux.sysctl#hardening".to_string(),
            f.generations[0].records["linux.sysctl#hardening"].clone(),
        );
        keep_and_remove_rest(dir.path(), &plugins, &sys, &mut again, cmd, dev).unwrap();
        assert_eq!(load(dir.path()).unwrap().unwrap().generations.len(), 1);

        // Later, offline: the original value comes back and the file goes.
        let (undone, errors) = restore(dir.path(), &plugins, &sys).unwrap();
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(undone, vec!["linux.sysctl#hardening".to_string()]);
        assert!(sys.file(file).is_none());
        assert!(sys
            .ran()
            .contains(&"sysctl -w kernel.kptr_restrict=0".to_string()));
        assert!(load(dir.path()).unwrap().is_none());
        // Nothing left: a second restore does nothing.
        assert_eq!(restore(dir.path(), &plugins, &sys).unwrap().0.len(), 0);
    }

    #[test]
    fn restores_newest_generation_first() {
        let dir = tmp();
        let sys = FakeSys::new(Platform::Windows);
        let plugins = all();
        let reg = plugins
            .iter()
            .find(|p| p.name() == "windows.registry")
            .unwrap();
        let k = r"HKLM\SOFTWARE\Policies\MyDMTest";
        // First enrollment: the value was absent, the policy set 1; kept.
        // Second enrollment: found 1, the policy set 2; kept again.
        for data in [1, 2] {
            let v = json!({"values": [{"key": k, "name": "V", "type": "dword", "data": data}]});
            let a = reg.apply(&sys, "default", &v, None);
            let mut applied = BTreeMap::new();
            applied.insert("windows.registry#default".to_string(), a.record.unwrap());
            keep_and_remove_rest(
                dir.path(),
                &plugins,
                &sys,
                &mut applied,
                Uuid::now_v7(),
                Uuid::now_v7(),
            )
            .unwrap();
        }
        assert_eq!(sys.reg_get(k, "V").unwrap(), Some(RegValue::Dword(2)));
        assert_eq!(load(dir.path()).unwrap().unwrap().generations.len(), 2);
        let (undone, errors) = restore(dir.path(), &plugins, &sys).unwrap();
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(undone.len(), 2);
        // Newest first (back to 1), then the oldest (deleted): as before the first enrollment.
        assert_eq!(sys.reg_get(k, "V").unwrap(), None);
        assert!(load(dir.path()).unwrap().is_none());
    }
}
