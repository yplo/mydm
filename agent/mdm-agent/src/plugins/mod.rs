// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Setting plugins (PLAN.md, "Everything is a plugin"). Each plugin owns one setting type, knows
//! which majors and platforms it handles, applies a value idempotently (so re-applying is also the
//! drift check), and records what it changed so the setting can be undone when a later policy
//! drops it. A type or major no plugin knows is reported `unsupported`, never half-applied.

use crate::sys::Sys;
use mdm_core::api::SettingReport;
use mdm_core::policy::{MergedPolicy, SettingState};
use mdm_core::Platform;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub mod admin_templates;
pub mod agent_config;
pub mod applications;
pub mod archive_apps;
pub mod branding;
pub mod ca_certificates;
pub mod conf;
pub mod container_update;
pub mod device_sso;
pub mod directory_signin;
pub mod driver_packages;
pub mod driver_updates;
pub mod firewall;
pub mod firmware_updates;
pub mod freebsd;
pub mod group_policy;
pub mod helm_release;
pub mod hosts_entries;
pub mod k3s;
pub mod kiosk;
pub mod mapped_drives;
pub mod msix_apps;
pub mod network;
pub mod password;
pub mod pinned_apps;
pub mod port_exceptions;
pub mod registry;
pub mod regpol;
pub mod remove_apps;
pub mod runtimes;
pub mod screen_lock;
pub mod security_policy;
pub mod serial_console;
pub mod server_access;
pub mod services;
pub mod shortcuts;
pub mod signin_factor;
pub mod sysctl;
pub mod systemd_units;
pub mod time;
pub mod update_source;
pub mod user_signin;
pub mod vm_tools;
pub mod web_apps;
pub mod windows_updates;

pub struct Applied {
    pub state: SettingState,
    pub detail: Option<String>,
    /// What to keep for undo (merged with the previous record by the plugin itself).
    pub record: Option<Value>,
}

impl Applied {
    pub fn ok(changed: bool, record: Option<Value>) -> Self {
        Applied {
            state: if changed {
                SettingState::Applied
            } else {
                SettingState::Compliant
            },
            detail: None,
            record,
        }
    }
    pub fn failed(detail: impl Into<String>, record: Option<Value>) -> Self {
        Applied {
            state: SettingState::Failed,
            detail: Some(detail.into()),
            record,
        }
    }
}

pub trait Plugin: Send + Sync {
    /// Setting type without the major, e.g. `desktop.password`.
    fn name(&self) -> &'static str;
    fn majors(&self) -> &'static [u32];
    fn platforms(&self) -> &'static [Platform];
    /// Bring the device to `value`. `id` is the setting's id within its type (several instances
    /// can coexist); `prev` is this setting's record from the last run.
    fn apply(&self, sys: &dyn Sys, id: &str, value: &Value, prev: Option<&Value>) -> Applied;
    /// Undo everything `record` says this plugin changed.
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String>;
    /// Why this device can't carry the setting out although its platform matches (an older
    /// Windows, `crate::winver`), reported `unsupported`; `None` where it can.
    fn unavailable(&self, _sys: &dyn Sys) -> Option<String> {
        None
    }
}

/// The setting types (`type@major`) this agent can carry out on this device, sent in the `mdm`
/// inventory section so the console can tell which settings a device can't run. A type the
/// server knows and the list leaves out is one this device reports `unsupported`.
pub fn supported_types(plugins: &[Box<dyn Plugin>], sys: &dyn Sys) -> Vec<String> {
    let platform = sys.platform();
    let mut out: Vec<String> = plugins
        .iter()
        .filter(|p| p.platforms().contains(&platform) && p.unavailable(sys).is_none())
        .flat_map(|p| p.majors().iter().map(move |m| format!("{}@{m}", p.name())))
        .collect();
    out.sort();
    out.dedup();
    out
}

pub fn all() -> Vec<Box<dyn Plugin>> {
    vec![
        Box::new(agent_config::AgentConfig),
        Box::new(agent_config::AgentUi),
        Box::new(agent_config::Helpdesk),
        Box::new(agent_config::RemovalRequests),
        Box::new(agent_config::DeviceNaming),
        Box::new(crate::schedule::UpdateSchedulePlugin),
        Box::new(crate::install_prompts::InstallPromptsPlugin),
        Box::new(crate::store_restart::StoreRestartPlugin),
        Box::new(agent_config::ContentSources),
        Box::new(agent_config::AgentStorage),
        Box::new(server_access::ServerAccessPlugin),
        Box::new(server_access::NetworkRecoveryPlugin),
        Box::new(password::Password),
        Box::new(screen_lock::ScreenLock),
        Box::new(sysctl::Sysctl),
        Box::new(freebsd::Sysctl),
        Box::new(freebsd::RcConf),
        Box::new(freebsd::Pf),
        Box::new(freebsd::Updates),
        Box::new(registry::Registry),
        Box::new(firewall::Firewall),
        Box::new(port_exceptions::PortExceptions),
        Box::new(ca_certificates::CaCertificates),
        Box::new(ca_certificates::CodeSigningTrust),
        Box::new(ca_certificates::UntrustedCertificates),
        Box::new(applications::Applications),
        Box::new(applications::ApkPackages),
        Box::new(applications::PkgPackages),
        Box::new(applications::StoreApps),
        Box::new(applications::AppUpgrade),
        Box::new(runtimes::Runtimes),
        Box::new(k3s::K3s),
        Box::new(k3s::K3sApp),
        Box::new(helm_release::HelmRelease),
        Box::new(container_update::ContainerUpdate),
        Box::new(applications::VmGuestApp),
        Box::new(archive_apps::ArchiveApps),
        Box::new(msix_apps::MsixApps),
        Box::new(driver_packages::DriverPackages),
        Box::new(time::Time),
        Box::new(hosts_entries::HostsEntries),
        Box::new(crate::app_elevation::AppElevation),
        Box::new(network::Network),
        Box::new(group_policy::GroupPolicy),
        Box::new(admin_templates::AdminTemplates),
        Box::new(security_policy::SecurityPolicy),
        Box::new(services::Services),
        Box::new(systemd_units::SystemdUnits),
        Box::new(crate::protection::AgentProtectionPlugin),
        Box::new(windows_updates::WindowsUpdates),
        Box::new(update_source::UpdateSource),
        Box::new(driver_updates::DriverUpdates),
        Box::new(crate::driver_store::DriverCleanup),
        Box::new(firmware_updates::FirmwareUpdates),
        Box::new(remove_apps::RemoveApps),
        Box::new(pinned_apps::PinnedApps),
        Box::new(shortcuts::Shortcuts),
        Box::new(mapped_drives::MappedDrives),
        Box::new(branding::Branding),
        Box::new(web_apps::WebApps),
        Box::new(user_signin::UserSignin),
        Box::new(directory_signin::DirectorySignin),
        Box::new(signin_factor::SigninFactor),
        Box::new(device_sso::DeviceSso),
        Box::new(kiosk::WindowsKiosk),
        Box::new(kiosk::LinuxKiosk),
        Box::new(crate::kiosk_unlock::OfflineCodes),
        Box::new(crate::clock::SignedTime),
        Box::new(crate::contact_loss::ContactLoss),
        Box::new(crate::install_plan::Setting),
        Box::new(crate::device_setup::DeviceSetupPlugin),
        Box::new(vm_tools::VmGuestTools),
        Box::new(serial_console::SerialConsolePlugin),
        Box::new(crate::credentials::CredentialRotation),
        Box::new(crate::bitlocker::BitLocker),
        Box::new(crate::disk_encryption::DiskEncryption),
        Box::new(crate::admin_access::TemporaryAdmin),
        Box::new(crate::compliance_profile::ComplianceProfile),
        Box::new(crate::app_control::AppControl { dir: None }),
        Box::new(crate::usb_control::UsbControl),
        Box::new(crate::ransomware::RansomwareProtection),
        Box::new(crate::scripts::ScriptPlugin),
    ]
}

/// Apply the merged policy; undo settings no longer in it. `applied` is the persisted undo map.
pub fn apply_all(
    plugins: &[Box<dyn Plugin>],
    sys: &dyn Sys,
    merged: &MergedPolicy,
    applied: &mut BTreeMap<String, Value>,
) -> Vec<SettingReport> {
    let platform = sys.platform();
    let mut reports = vec![];
    let mut current = BTreeSet::new();
    // Compliance profiles last: they test the device, so in the round that changes the policy
    // they must see what the other settings of the same policy have just applied (found on the
    // Windows 11 lab VM with the CIS templates: tested first, a fresh policy reported its own
    // settings as failing until the next scheduled test). The order of the reports doesn't matter.
    let is_profile = |m: &&mdm_core::policy::MergedSetting| {
        m.setting.type_name() == mdm_core::compliance::setting::SETTING_NAME
    };
    // MyDM connection first: the allow list it writes is read by MyDM's firewall settings in the
    // same round (docs/design/server-access-policy.md).
    let is_access =
        |m: &&mdm_core::policy::MergedSetting| m.setting.type_name() == "mdm.server_access";
    let ordered = merged
        .settings
        .iter()
        .filter(is_access)
        .chain(
            merged
                .settings
                .iter()
                .filter(|m| !is_profile(m) && !is_access(m)),
        )
        .chain(merged.settings.iter().filter(is_profile));
    for m in ordered {
        let s = &m.setting;
        let key = format!("{}#{}", s.type_name(), s.id);
        let plugin = plugins.iter().find(|p| p.name() == s.type_name());
        let report = |state, detail: Option<String>| SettingReport {
            setting_type: s.setting_type.clone(),
            id: s.id.clone(),
            scope: s.scope,
            state,
            detail,
        };
        let Some(p) = plugin else {
            reports.push(report(
                SettingState::Unsupported,
                Some("no plugin for this setting type".into()),
            ));
            continue;
        };
        if !s.major().is_some_and(|m| p.majors().contains(&m)) {
            reports.push(report(
                SettingState::Unsupported,
                Some(format!(
                    "this agent knows {} majors {:?}",
                    p.name(),
                    p.majors()
                )),
            ));
            continue;
        }
        if !p.platforms().contains(&platform) {
            reports.push(report(
                SettingState::Unsupported,
                Some(format!("not available on {}", platform.as_str())),
            ));
            continue;
        }
        if let Some(why) = p.unavailable(sys) {
            reports.push(report(SettingState::Unsupported, Some(why)));
            continue;
        }
        current.insert(key.clone());
        // Install plans (docs/contracts/v1.md §38): a new version the server holds is not
        // installed; what is installed stays (its record is kept, so nothing is undone).
        // Guest tools of another hypervisor aren't going to be installed, so nothing is held.
        let for_this_machine = s.type_name() != mdm_core::virtualization::APP_SETTING
            || crate::virtualization::not_for_this_machine(
                crate::virtualization::vm_host(sys),
                &s.value,
            )
            .is_none();
        if let Some(why) =
            crate::install_plan::held_setting(s.type_name(), &s.id).filter(|_| for_this_machine)
        {
            reports.push(report(SettingState::Pending, Some(why)));
            continue;
        }
        // Automatic setup (contract §48): what the setting needs waits for an approval, the
        // allowed hours or a restart.
        if let Some(why) = crate::device_setup::held_setting(s.type_name()) {
            reports.push(report(SettingState::Pending, Some(why)));
            continue;
        }
        crate::store_restart::starts(&key);
        let _turn = crate::progress::turn(&key);
        let a = p.apply(sys, &s.id, &s.value, applied.get(&key));
        crate::store_restart::ended(&key, a.state, a.detail.as_deref());
        match a.record {
            Some(r) => {
                applied.insert(key, r);
            }
            None => {
                applied.remove(&key);
            }
        }
        reports.push(report(a.state, a.detail));
    }
    // Undo what a later policy dropped.
    let dropped = undo_order(
        applied
            .keys()
            .filter(|k| !current.contains(*k))
            .cloned()
            .collect(),
    );
    for key in dropped {
        let name = key.split('#').next().unwrap_or_default();
        match plugins.iter().find(|p| p.name() == name) {
            Some(p) => match p.remove(sys, &applied[&key]) {
                Ok(()) => {
                    applied.remove(&key);
                }
                Err(e) => {
                    tracing::warn!(setting = %key, error = %e, "could not undo a dropped setting; will retry")
                }
            },
            None => {
                applied.remove(&key);
            }
        }
    }
    crate::public_files::repair(sys);
    reports
}

/// The required apps and Windows updates that are missing here, by the key of their setting: what
/// a start of the computer installs before the sign-in (`desktop.startup_install@1`). Drivers and
/// firmware install in the same round, but don't make anyone wait.
pub fn due(
    sys: &dyn Sys,
    merged: &MergedPolicy,
    applied: &BTreeMap<String, Value>,
) -> BTreeMap<String, crate::store_restart::Item> {
    let mut out = BTreeMap::new();
    for m in &merged.settings {
        let s = &m.setting;
        let key = format!("{}#{}", s.type_name(), s.id);
        let prev = applied.get(&key);
        let tag = match s.type_name() {
            "desktop.applications" => applications::due(sys, &s.value, prev),
            "windows.archive_app" => archive_apps::due(sys, &s.value),
            "windows.updates" => windows_updates::due(&s.value, prev, chrono::Utc::now()),
            _ => None,
        };
        let Some(tag) = tag else { continue };
        let sha256 = s.value.pointer("/mdm/sha256").and_then(Value::as_str);
        let name = match s.type_name() {
            "windows.updates" => "Windows updates",
            _ => s.value["name"].as_str().unwrap_or(&s.id),
        };
        let item = crate::store_restart::Item {
            name: name.chars().take(100).collect(),
            sha256: sha256.map(String::from),
            tag: format!("{tag} {}", sha256.unwrap_or_default()),
        };
        out.insert(key, item);
    }
    out
}

/// The cluster goes last: the apps on it can only be uninstalled while it runs.
fn undo_order(mut keys: Vec<String>) -> Vec<String> {
    keys.sort_by_key(|k| k.split('#').next() == Some(mdm_core::k3s::TYPE_NAME));
    keys
}

/// Undo everything (unenroll).
pub fn remove_all(
    plugins: &[Box<dyn Plugin>],
    sys: &dyn Sys,
    applied: &mut BTreeMap<String, Value>,
) -> Vec<String> {
    let mut errors = vec![];
    for key in undo_order(applied.keys().cloned().collect()) {
        let name = key.split('#').next().unwrap_or_default();
        if let Some(p) = plugins.iter().find(|p| p.name() == name) {
            if let Err(e) = p.remove(sys, &applied[&key]) {
                errors.push(format!("{key}: {e}"));
                continue;
            }
        }
        applied.remove(&key);
    }
    errors
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;
    use mdm_core::policy::{MergedSetting, Scope, Setting};
    use std::sync::{Arc, Mutex};

    struct Recorder(&'static str, Arc<Mutex<Vec<&'static str>>>);
    impl Plugin for Recorder {
        fn name(&self) -> &'static str {
            self.0
        }
        fn majors(&self) -> &'static [u32] {
            &[1]
        }
        fn platforms(&self) -> &'static [Platform] {
            &[Platform::Windows, Platform::Linux]
        }
        fn apply(&self, _: &dyn Sys, _: &str, _: &Value, _: Option<&Value>) -> Applied {
            self.1.lock().unwrap().push(self.0);
            Applied::ok(true, None)
        }
        fn remove(&self, _: &dyn Sys, _: &Value) -> Result<(), String> {
            Ok(())
        }
    }

    /// A compliance profile is tested after every other setting of the round, whatever the merge
    /// order, so it sees what the same policy just applied.
    #[test]
    fn compliance_profiles_apply_last() {
        let seen = Arc::new(Mutex::new(vec![]));
        let plugins: Vec<Box<dyn Plugin>> = [
            "desktop.compliance_profile",
            "linux.sysctl",
            "windows.registry",
        ]
        .into_iter()
        .map(|n| Box::new(Recorder(n, seen.clone())) as Box<dyn Plugin>)
        .collect();
        let mk = |ty: &str| MergedSetting {
            setting: Setting {
                setting_type: ty.into(),
                id: "cis".into(),
                scope: Scope::Device,
                platforms: vec![],
                value: Value::Null,
            },
            policy_id: uuid::Uuid::nil(),
            policy_version: 1,
            priority: 0,
        };
        let merged = MergedPolicy {
            settings: vec![
                mk("desktop.compliance_profile@1"),
                mk("linux.sysctl@1"),
                mk("windows.registry@1"),
            ],
            overridden: vec![],
        };
        let reports = apply_all(
            &plugins,
            &FakeSys::new(Platform::Linux),
            &merged,
            &mut BTreeMap::new(),
        );
        assert_eq!(reports.len(), 3);
        assert_eq!(
            *seen.lock().unwrap(),
            vec![
                "linux.sysctl",
                "windows.registry",
                "desktop.compliance_profile"
            ]
        );
    }
}
