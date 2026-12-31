// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The desktop app store (PLAN.md, "App lifecycle and internal app store"; "Optional settings
//! view and app store (Windows and Linux)").
//!
//! The admin offers an app with `desktop.store_app@1`, a setting type of its own so agents that
//! predate the store report it `unsupported` and stay compliant (owner's rule: new features never
//! break compliance on older agents, PLAN.md "Versioned APIs and backward compatibility"). The agent does
//! not install it until someone on the device asks for it over the local socket
//! (`agent_local@1` `install_app`). A request only names the setting id of an app the held,
//! verified policy offers; it is kept in `<state dir>/app_requests.json`, a file of its own so the
//! socket never writes the agent's state while a round holds it. The next round marks the
//! requested settings (`value.mdm.requested`, agent-side only), downloads their packages and the
//! applications plugin installs them like required apps. A request ends after the round that
//! tried it, whatever the outcome, unless the package is still downloading; a failed install shows
//! in the store and can be asked for again. Offered apps that are installed are left alone: an
//! offered newer version is shown as an update, installed when asked for.
//!
//! An install that needs a restart keeps its request ([`note_restarts`]): the store says so, the
//! package stays in the cache, and the first round after the restart carries on
//! ([`restarted`], `crate::store_restart`, docs/design/restarts-for-app-store-installs.md). So
//! does one the computer went off in the middle of. An installer that never gets done is given up
//! after [`MAX_STARTS`] starts of the computer, so it can't restart a device for ever.
//!
//! The store also lists the apps the policy installs by itself ([`list_required`]; owner, 26 Dec
//! 2026: "apps in policy should still be listed"), so people see every app they get from their
//! organization in one place. Nobody can ask for those, except to update one whose updates the
//! policy leaves to people (`when_older: offer`, docs/design/app-version-choices.md): that one is
//! listed like an offer while its update waits, so every client shows its Update button. It is
//! marked `policy_update`, and **Install all updates** asks for all of them at once
//! (`mdm_core::store::waits_for_person`, docs/design/store-update-all.md).

use crate::plugins::applications::choice;
use crate::state::State;
use chrono::{DateTime, Utc};
use mdm_core::api::SettingReport;
use mdm_core::local::{
    InstallPhase, InstallProgress, InstallWait, StoreApp, StoreRestart, StoreState,
};
use mdm_core::policy::{MergedPolicy, SettingState};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const TYPE: &str = "desktop.store_app";
/// Optional driver updates (`windows.driver_updates@1` items with action `optional`) are offered
/// in the store too, under the id `driver:<update id>`, but only those that fit this PC's hardware
/// and are newer than its driver (PLAN.md, "Driver updates from Windows Update").
pub const DRIVERS: &str = "windows.driver_updates";
const DRIVER: &str = "driver:";
/// Optional firmware (`linux.firmware_updates@1`), under `firmware:<release id>`.
const FIRMWARE: &str = "firmware:";
/// Longest setting id a request may name.
const MAX_ID: usize = 200;

fn file(dir: &Path) -> PathBuf {
    dir.join("app_requests.json")
}

/// Starts of the computer in which an installer may run for one request.
const MAX_STARTS: usize = 3;

/// One request: when and by whom (`uid:<n>` on Linux, `session:<n>` on Windows).
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct Request {
    pub at: DateTime<Utc>,
    #[serde(default)]
    pub by: String,
    /// It waits for a restart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart: Option<StoreRestart>,
    /// The starts of the computer (`Sys::boot_id`) in which its installer ran.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub starts: Vec<String>,
    /// It didn't get done in [`MAX_STARTS`] of them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub gave_up: bool,
}

/// Setting id → its request.
pub type Requests = BTreeMap<String, Request>;

/// The socket and the sync round both write the file: one writer at a time.
static WRITE: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn load(dir: &Path) -> Requests {
    std::fs::read(file(dir))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save(dir: &Path, r: &Requests) -> std::io::Result<()> {
    let body = serde_json::to_vec(r).map_err(std::io::Error::other)?;
    crate::state::write_private(&file(dir), &body).map_err(std::io::Error::other)
}

/// Whether a setting type offers its app in the store.
pub fn is_offer(type_name: &str) -> bool {
    type_name == TYPE
}

/// Apps of this kind the merged policy offers: (setting id, value). Packages built for another
/// processor (`mdm.architectures`, `crate::cpu`) or, on Linux, in another distribution family's
/// package format (an `.rpm` on Ubuntu) are left out: people never see an app that can't run
/// on their PC, and can't ask for one.
pub fn offered(merged: &MergedPolicy) -> Vec<(&str, &Value)> {
    let native = native_format();
    merged
        .settings
        .iter()
        .filter(|m| {
            is_offer(m.setting.type_name())
                && crate::cpu::fits_here(&m.setting.value)
                && format_fits(&m.setting.value, native)
        })
        .map(|m| (m.setting.id.as_str(), &m.setting.value))
        .collect()
}

/// This Linux device's own package format (`deb`, `rpm`, `apk`) from its os-release `ID`
/// (`mdm_core::store::linux_package_format`); `None` elsewhere or when unknown.
fn native_format() -> Option<&'static str> {
    static F: std::sync::OnceLock<Option<&'static str>> = std::sync::OnceLock::new();
    *F.get_or_init(|| {
        if crate::sys::this_platform() != mdm_core::Platform::Linux {
            return None;
        }
        sysinfo::System::distribution_id_like()
            .into_iter()
            .chain(std::iter::once(sysinfo::System::distribution_id()))
            .rev()
            .find_map(|d| mdm_core::store::linux_package_format(&d))
    })
}

/// Whether an offered app's package format installs on a device of `native` format.
fn format_fits(value: &Value, native: Option<&str>) -> bool {
    mdm_core::store::linux_format_fits(value["format"].as_str().unwrap_or(""), native)
}

/// Optional drivers that fit this PC: (store id, driver item).
pub fn driver_offers(merged: &MergedPolicy) -> Vec<(String, Value)> {
    let Some(devices) = crate::drivers::last_read() else {
        return vec![];
    };
    let mut out = vec![];
    for m in merged
        .settings
        .iter()
        .filter(|m| m.setting.type_name() == DRIVERS)
    {
        for d in m.setting.value["drivers"].as_array().into_iter().flatten() {
            let one = serde_json::json!({ "drivers": [d.clone()] });
            let Some(item) = crate::plugins::driver_updates::items(&one)
                .into_iter()
                .next()
            else {
                continue;
            };
            if item.optional
                && crate::plugins::driver_updates::target(&item, &devices.devices).is_some()
            {
                out.push((format!("{DRIVER}{}", item.update_id), d.clone()));
            }
        }
    }
    out
}

/// The icon of a driver of the policy, by its class.
pub fn driver_icon(d: &Value) -> &'static str {
    let name = d["title"].as_str().unwrap_or_default();
    mdm_core::store_icons::kind_for_driver(d["class"].as_str(), name)
}

/// Optional firmware that fits this PC: (store id, firmware, version it runs).
fn firmware_offers(merged: &MergedPolicy) -> Vec<(String, mdm_core::fwupd::Item, String)> {
    let Some(devices) = crate::fwupd::last_read() else {
        return vec![];
    };
    merged
        .settings
        .iter()
        .filter(|m| m.setting.type_name() == mdm_core::fwupd::TYPE_NAME)
        .flat_map(|m| crate::plugins::firmware_updates::offers(&m.setting.value, &devices))
        .map(|(i, from)| (format!("{FIRMWARE}{}", i.release_id), i, from))
        .collect()
}

/// Every app a person may ask for: (setting type, setting id, value). The offers, and the apps
/// the policy installs or upgrades whose updates it leaves to people.
pub fn askable(merged: &MergedPolicy) -> Vec<(&str, &str, &Value)> {
    let mut out: Vec<(&str, &str, &Value)> = offered(merged)
        .into_iter()
        .map(|(id, v)| (TYPE, id, v))
        .collect();
    let native = native_format();
    for m in &merged.settings {
        let (t, id, v) = (
            m.setting.type_name(),
            m.setting.id.as_str(),
            &m.setting.value,
        );
        if REQUIRED.contains(&t)
            && t != crate::plugins::applications::PKG_TYPE
            && choice::by_people(v)
            && crate::cpu::fits_here(v)
            && format_fits(v, native)
            && !out.iter().any(|(_, i, _)| *i == id)
        {
            out.push((t, id, v));
        }
    }
    out
}

/// Where nobody can press Update, the app updates by itself: without the App Store (FreeBSD has
/// none, and a policy can turn it off) `when_older: offer` counts as not chosen.
pub fn without_store(merged: &mut MergedPolicy, platform: mdm_core::Platform) {
    if platform != mdm_core::Platform::Freebsd && crate::local::ui_options(merged).show_app_store {
        return;
    }
    for m in &mut merged.settings {
        if REQUIRED.contains(&m.setting.type_name()) && choice::by_people(&m.setting.value) {
            if let Some(o) = m.setting.value.as_object_mut() {
                o.remove(mdm_core::app_choices::WHEN_OLDER);
            }
        }
    }
}

/// Offers that change their version by themselves once somebody has them: their package is
/// fetched when the version that is there, as the last round found it, isn't the policy's.
pub fn mark_updates(merged: &mut MergedPolicy, applied: &BTreeMap<String, Value>) {
    for m in &mut merged.settings {
        if !is_offer(m.setting.type_name()) {
            continue;
        }
        let Some(rec) = applied.get(&format!("{TYPE}#{}", m.setting.id)) else {
            continue;
        };
        let v = &mut m.setting.value;
        let there = rec["installed_version"].as_str().unwrap_or_default();
        let want = v["version"].as_str().unwrap_or_default();
        if there.is_empty() || want.is_empty() || !choice::moves_by_itself(v, there, want) {
            continue;
        }
        if let Some(mdm) = v["mdm"].as_object_mut() {
            mdm.insert(FETCH.into(), Value::Bool(true));
        }
    }
}

/// Agent-side only, in `mdm` of an offer: fetch the package though nobody asked for it.
pub const FETCH: &str = "fetch";

/// Every id the store offers: apps, then fitting optional drivers and firmware.
fn offer_ids(merged: &MergedPolicy) -> Vec<String> {
    askable(merged)
        .into_iter()
        .map(|(_, i, _)| i.to_string())
        .chain(driver_offers(merged).into_iter().map(|(i, _)| i))
        .chain(firmware_offers(merged).into_iter().map(|(i, _, _)| i))
        .collect()
}

/// Record a request for an offered app by `by`. False when it was already asked for.
pub fn request(
    dir: &Path,
    merged: &MergedPolicy,
    id: &str,
    by: &str,
) -> Result<bool, &'static str> {
    if id.is_empty() || id.len() > MAX_ID {
        return Err("not an app id");
    }
    let ids = offer_ids(merged);
    if !ids.iter().any(|i| i == id) {
        return Err("this app isn't offered on this device");
    }
    let _w = WRITE.lock().unwrap_or_else(|e| e.into_inner());
    let mut r = load(dir);
    if r.get(id).is_some_and(|x| !x.gave_up) {
        return Ok(false);
    }
    // Only offered ids are kept, so the file stays as small as the store.
    r.retain(|k, _| ids.contains(k));
    r.insert(
        id.to_string(),
        Request {
            at: Utc::now(),
            by: by.chars().take(40).collect(),
            ..Default::default()
        },
    );
    save(dir, &r).map_err(|_| "the request couldn't be saved")?;
    Ok(true)
}

/// When the agent starts: requests that waited for a restart, or whose installer was cut short by
/// one, go on now that the computer has restarted. Returns their ids.
pub fn restarted(dir: &Path, boot: &str) -> Vec<String> {
    let _w = WRITE.lock().unwrap_or_else(|e| e.into_inner());
    let mut r = load(dir);
    let mut out = vec![];
    for (id, req) in r.iter_mut() {
        // Only the agent itself restarted, or a request that never got as far as its installer.
        if req.gave_up || req.starts.last().is_none_or(|s| s == boot) {
            continue;
        }
        req.restart = None;
        out.push(id.clone());
    }
    if !out.is_empty() {
        tracing::info!(apps = ?out, "app store installs go on after the restart");
        let _ = save(dir, &r);
    }
    out
}

/// Just before the settings are applied, with the packages attached: remembers which installers
/// run in this start of the computer, before they do, since one may restart it. A request that
/// had its starts is given up and unmarked.
pub fn starting(dir: &Path, merged: &mut MergedPolicy, marked: &[String], boot: &str) {
    if marked.is_empty() {
        return;
    }
    let _w = WRITE.lock().unwrap_or_else(|e| e.into_inner());
    let mut r = load(dir);
    let mut changed = false;
    let ask = asked_settings(merged);
    for m in merged.settings.iter_mut() {
        let id = m.setting.id.clone();
        if !ask.contains(&(m.setting.type_name().to_string(), id.clone()))
            || !marked.contains(&id)
            || m.setting.value.pointer("/mdm/local_path").is_none()
        {
            continue;
        }
        let Some(req) = r.get_mut(&id) else { continue };
        if req.starts.last().is_some_and(|s| s == boot) {
            continue;
        }
        changed = true;
        if req.starts.len() >= MAX_STARTS {
            tracing::warn!(app = %id, "app store install given up after several restarts");
            req.gave_up = true;
            if let Some(o) = m.setting.value["mdm"].as_object_mut() {
                o.remove("requested");
            }
        } else {
            req.starts.push(boot.to_string());
        }
    }
    if changed {
        let _ = save(dir, &r);
    }
}

/// The settings a request can name, by type and id.
fn asked_settings(merged: &MergedPolicy) -> Vec<(String, String)> {
    askable(merged)
        .into_iter()
        .map(|(t, id, _)| (t.to_string(), id.to_string()))
        .collect()
}

/// After the settings were applied: which of the marked apps now wait for a restart, from the
/// records the applications plugin left. Returns whether one came new.
pub fn note_restarts(dir: &Path, applied: &BTreeMap<String, Value>, marked: &[String]) -> bool {
    use crate::plugins::applications::{FINISH, RESTART, RETRY};
    let _w = WRITE.lock().unwrap_or_else(|e| e.into_inner());
    let mut r = load(dir);
    let mut new = false;
    for id in marked {
        let Some(req) = r.get_mut(id).filter(|x| !x.gave_up) else {
            continue;
        };
        let found = std::iter::once(TYPE)
            .chain(REQUIRED)
            .filter_map(|t| applied.get(&format!("{t}#{id}")))
            .find_map(|rec| rec[RESTART].as_str());
        let wait = match found {
            Some(FINISH) => StoreRestart::Finish,
            Some(RETRY) => StoreRestart::Retry,
            _ => continue,
        };
        tracing::info!(app = %id, ?wait, "app store install waits for a restart");
        req.restart = Some(wait);
        new = true;
    }
    if new {
        let _ = save(dir, &r);
    }
    new
}

/// Whether an app waits for a restart.
pub fn restart_waits(dir: &Path) -> bool {
    load(dir).values().any(|r| r.restart.is_some())
}

/// Mark requested offers so the content cache fetches them and the plugin installs them. Returns
/// the ids marked, which `settle` then ends; requests that arrive during the round wait for the
/// next one.
pub fn mark(dir: &Path, merged: &mut MergedPolicy) -> Vec<String> {
    let r = load(dir);
    let mut marked = vec![];
    if r.is_empty() {
        return marked;
    }
    let ask = asked_settings(merged);
    for m in merged.settings.iter_mut() {
        if m.setting.type_name() == DRIVERS {
            for d in m
                .setting
                .value
                .get_mut("drivers")
                .and_then(Value::as_array_mut)
                .into_iter()
                .flatten()
            {
                let id = format!("{DRIVER}{}", d["update_id"].as_str().unwrap_or_default());
                if d["action"] == "optional" && r.contains_key(&id) {
                    if let Some(o) = d.as_object_mut() {
                        o.insert("requested".into(), Value::Bool(true));
                        marked.push(id);
                    }
                }
            }
            continue;
        }
        if m.setting.type_name() == mdm_core::fwupd::TYPE_NAME {
            for f in m
                .setting
                .value
                .get_mut("firmware")
                .and_then(Value::as_array_mut)
                .into_iter()
                .flatten()
            {
                let id = format!("{FIRMWARE}{}", f["release_id"].as_str().unwrap_or_default());
                if f["action"] == "optional" && r.contains_key(&id) {
                    if let Some(o) = f.as_object_mut() {
                        o.insert("requested".into(), Value::Bool(true));
                        marked.push(id);
                    }
                }
            }
            continue;
        }
        if !ask.contains(&(m.setting.type_name().to_string(), m.setting.id.clone())) {
            continue;
        }
        let Some(req) = r.get(&m.setting.id).filter(|x| !x.gave_up) else {
            continue;
        };
        if let Some(o) = m.setting.value.as_object_mut() {
            let mdm = o
                .entry("mdm")
                .or_insert_with(|| Value::Object(Default::default()));
            if let Some(mdm) = mdm.as_object_mut() {
                if req.restart.is_some() {
                    // Nothing to do before the restart but to keep the package.
                    mdm.insert("keep".into(), Value::Bool(true));
                    continue;
                }
                mdm.insert("requested".into(), Value::Bool(true));
                marked.push(m.setting.id.clone());
            }
        }
    }
    marked
}

/// After a round: end the requests it tried (those it marked, unless still waiting for their
/// package), and those no longer offered. Requests made during the round are kept.
pub fn settle(dir: &Path, merged: &MergedPolicy, reports: &[SettingReport], marked: &[String]) {
    let _w = WRITE.lock().unwrap_or_else(|e| e.into_inner());
    let mut r = load(dir);
    if r.is_empty() {
        return;
    }
    let before = r.len();
    let offers = offer_ids(merged);
    let ask = asked_settings(merged);
    r.retain(|id, req| {
        // A driver that no longer fits (installed meanwhile) is no longer offered: done.
        if !offers.contains(id) {
            return false;
        }
        if !marked.contains(id) || req.restart.is_some() || req.gave_up {
            return true;
        }
        let (kind, sid) = if id.starts_with(DRIVER) {
            (DRIVERS, None)
        } else if id.starts_with(FIRMWARE) {
            (mdm_core::fwupd::TYPE_NAME, None)
        } else {
            let t = ask.iter().find(|(_, i)| i == id).map(|(t, _)| t.as_str());
            (t.unwrap_or(TYPE), Some(id.as_str()))
        };
        let pending = reports
            .iter()
            .find(|x| {
                x.setting_type.split('@').next() == Some(kind) && sid.is_none_or(|s| x.id == s)
            })
            .is_none_or(|x| x.state == SettingState::Pending);
        if !pending {
            tracing::info!(app = %id, by = %req.by, "app store request done");
        }
        pending
    });
    if r.len() != before {
        let _ = save(dir, &r);
    }
}

/// The store as the user's apps see it.
pub fn list(st: &State, merged: &MergedPolicy, requests: &Requests) -> Vec<StoreApp> {
    let mut apps = list_apps(st, merged, requests);
    apps.extend(list_drivers(st, merged, requests));
    apps.extend(list_firmware(st, merged, requests));
    apps
}

/// Optional firmware that fits this PC, shown as an update of what the device runs.
fn list_firmware(st: &State, merged: &MergedPolicy, requests: &Requests) -> Vec<StoreApp> {
    let report = st.last_settings.iter().find(|x| {
        x.setting_type.split('@').next() == Some(mdm_core::fwupd::TYPE_NAME)
            && x.state == SettingState::Failed
    });
    firmware_offers(merged)
        .into_iter()
        .map(|(id, i, from)| {
            let name: String = i
                .name
                .clone()
                .unwrap_or_else(|| "Firmware update".into())
                .chars()
                .take(100)
                .collect();
            // The plugin's detail names a failed firmware by its name and version.
            let why = report
                .and_then(|x| x.detail.as_deref())
                .filter(|t| t.contains(&format!("{name} {}:", i.version)));
            let state = if requests.contains_key(&id) {
                StoreState::Installing
            } else if why.is_some() {
                StoreState::Failed
            } else {
                StoreState::UpdateAvailable
            };
            StoreApp {
                name,
                publisher: i.vendor,
                version: Some(i.version),
                installed_version: Some(from),
                progress: (state == StoreState::Installing)
                    .then(|| step(st, requests, &id, &id, Some(&i.sha256), None)),
                detail: why.map(|t| t.chars().take(200).collect()),
                state,
                kind: Some("firmware".into()),
                has_icon: true,
                id,
                ..Default::default()
            }
        })
        .collect()
}

/// Optional drivers that fit this PC, shown as updates of the driver the device runs.
fn list_drivers(st: &State, merged: &MergedPolicy, requests: &Requests) -> Vec<StoreApp> {
    let report = st
        .last_settings
        .iter()
        .find(|x| x.setting_type.split('@').next() == Some(DRIVERS));
    let current = crate::drivers::last_read();
    driver_offers(merged)
        .into_iter()
        .map(|(id, d)| {
            let update_id = id.trim_start_matches(DRIVER).to_string();
            let failed = report.is_some_and(|x| {
                x.state == SettingState::Failed
                    && x.detail.as_deref().is_some_and(|t| t.contains(&update_id))
            });
            let state = if requests.contains_key(&id) {
                StoreState::Installing
            } else if failed {
                StoreState::Failed
            } else {
                StoreState::UpdateAvailable
            };
            let one = serde_json::json!({ "drivers": [d.clone()] });
            let installed = current.as_ref().and_then(|c| {
                let item = crate::plugins::driver_updates::items(&one)
                    .into_iter()
                    .next()?;
                crate::plugins::driver_updates::target(&item, &c.devices)?
                    .driver
                    .as_ref()?
                    .version
                    .clone()
            });
            StoreApp {
                name: d["title"]
                    .as_str()
                    .unwrap_or("Driver update")
                    .chars()
                    .take(100)
                    .collect(),
                version: d["version"].as_str().map(String::from),
                installed_version: installed,
                progress: (state == StoreState::Installing)
                    .then(|| step(st, requests, &id, &id, d["sha256"].as_str(), None)),
                detail: if failed {
                    report
                        .and_then(|x| x.detail.as_ref())
                        .map(|t| t.chars().take(200).collect())
                } else {
                    None
                },
                state,
                kind: Some("driver".into()),
                has_icon: true,
                id,
                ..Default::default()
            }
        })
        .collect()
}

/// Setting types that install an app without anyone asking, the one that names it best first.
const REQUIRED: [&str; 7] = [
    "desktop.applications",
    "windows.archive_app",
    "windows.msix_app",
    "linux.apk_package",
    "freebsd.pkg_package",
    // These only act where the app is, or on the hosts they are for: listed once it is there.
    "desktop.app_upgrade",
    "windows.vm_guest_app",
];
const ONLY_WHERE_INSTALLED: [&str; 2] = ["desktop.app_upgrade", "windows.vm_guest_app"];

fn app_id_of(v: &Value) -> Option<&str> {
    v.pointer("/mdm/app_id").and_then(Value::as_str)
}

/// Whether the store lists the apps of this setting type: offers, and what the policy installs.
pub fn is_listed(type_name: &str) -> bool {
    is_offer(type_name) || REQUIRED.contains(&type_name)
}

/// The version the last round found of the app of a setting.
fn found<'a>(st: &'a State, type_name: &str, id: &str) -> Option<&'a str> {
    st.applied.get(&format!("{type_name}#{id}"))?["installed_version"].as_str()
}

/// Apps the policy installs by itself: (setting type, setting id, value), each app once and none
/// that the store offers as well. Left out like offers: packages that can't run on this device.
fn required<'a>(st: &State, merged: &'a MergedPolicy) -> Vec<(&'static str, &'a str, &'a Value)> {
    let native = native_format();
    // An app is told by its catalogue ID; setting ids are the store's ids, so they count too.
    let mut seen: Vec<&str> = offered(merged)
        .into_iter()
        .flat_map(|(id, v)| [Some(id), app_id_of(v)])
        .flatten()
        .collect();
    let mut out = vec![];
    for t in REQUIRED {
        for m in &merged.settings {
            let (id, v) = (m.setting.id.as_str(), &m.setting.value);
            if m.setting.type_name() != t
                || v["action"] == "remove"
                || !crate::cpu::fits_here(v)
                || !format_fits(v, native)
                || seen.contains(&id)
                || app_id_of(v).is_some_and(|a| seen.contains(&a))
                || (ONLY_WHERE_INSTALLED.contains(&t) && found(st, t, id).is_none())
            {
                continue;
            }
            seen.push(id);
            seen.extend(app_id_of(v));
            out.push((t, id, v));
        }
    }
    out
}

/// How far an app, driver or firmware is that somebody asked for, or what it waits for. `key` is
/// its name in crate::progress.
fn step(
    st: &State,
    requests: &Requests,
    id: &str,
    key: &str,
    sha: Option<&str>,
    report: Option<&SettingReport>,
) -> InstallProgress {
    if let Some(p) = crate::progress::of(key)
        .or_else(|| sha.and_then(crate::progress::get))
        .or_else(|| crate::progress::asked(key))
    {
        return p;
    }
    // Between two rounds. Asked for a moment ago: the round it woke is about to begin.
    let new = requests
        .get(id)
        .is_some_and(|r| (Utc::now() - r.at).num_seconds() < 15);
    let detail = report
        .filter(|r| r.state == SettingState::Pending)
        .map(|r| r.detail.as_deref().unwrap_or_default());
    let waits = if new {
        None
    } else if (st.last_error.as_deref()).is_some_and(|e| e.contains("cannot reach")) {
        Some(InstallWait::Network)
    } else if detail.is_some_and(|d| d.contains(crate::content::ITS_TURN)) {
        Some(InstallWait::Server)
    } else {
        (detail.is_some() || st.last_error.is_some()).then_some(InstallWait::Retry)
    };
    InstallProgress {
        phase: if waits.is_some() {
            InstallPhase::Queued
        } else {
            InstallPhase::Starting
        },
        waits,
        ..Default::default()
    }
}

/// The apps the policy installs by itself, as the store shows them (`store_list` only: the
/// status, and the tray's notifications that come from it, stay with what is offered).
pub fn list_required(st: &State, merged: &MergedPolicy, dir: &Path) -> Vec<StoreApp> {
    let history = crate::store_history::entries(dir, true);
    let requests = load(dir);
    required(st, merged)
        .into_iter()
        .map(|(t, id, v)| {
            let rec = st.applied.get(&format!("{t}#{id}"));
            let report = st
                .last_settings
                .iter()
                .find(|x| x.setting_type.split('@').next() == Some(t) && x.id == id);
            let is = |s: SettingState| report.is_some_and(|x| x.state == s);
            let version = v["version"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(String::from);
            // Compliant without a version found: it is there all the same.
            let installed = found(st, t, id)
                .or(is(SettingState::Compliant).then_some(""))
                .map(String::from);
            // Only while the agent works on it; waiting for the allowed hours isn't installing.
            let progress = crate::progress::of(&format!("{t}#{id}")).or_else(|| {
                v.pointer("/mdm/sha256")
                    .and_then(Value::as_str)
                    .and_then(crate::progress::get)
            });
            // The next try waits, so the last report no longer says that one failed.
            let retry = (progress.is_none() && is(SettingState::Pending))
                .then(|| crate::store_history::last_failure(&history, id, version.as_deref()))
                .flatten();
            // An update that people start: listed like an offer while it waits.
            let waits = choice::by_people(v)
                && t != crate::plugins::applications::PKG_TYPE
                && rec
                    .zip(version.as_deref())
                    .is_some_and(|(r, w)| choice::update_waiting(v, r, w));
            let request = requests.get(id).filter(|r| waits && !r.gave_up);
            let state = if progress.is_some() || request.is_some() {
                StoreState::Installing
            } else if is(SettingState::Failed) || retry.is_some() {
                StoreState::Failed
            } else if installed.is_none() {
                StoreState::Available
            } else if rec
                .zip(version.as_deref())
                .is_some_and(|(r, w)| choice::update_waiting(v, r, w))
            {
                StoreState::UpdateAvailable
            } else {
                StoreState::Installed
            };
            StoreApp {
                id: id.to_string(),
                name: v["name"].as_str().unwrap_or(id).chars().take(100).collect(),
                version,
                detail: match retry {
                    Some(e) => e.detail.clone(),
                    None => (state == StoreState::Failed)
                        .then(|| report?.detail.as_ref())
                        .flatten()
                        .map(|d| d.chars().take(200).collect()),
                },
                retry_waits: retry.is_some(),
                has_icon: icon_of(v).is_some() || installed.is_some() && own_icon(dir, v).is_some(),
                installed_version: installed,
                state,
                restart: request.and_then(|r| r.restart),
                progress: progress.or(request
                    .filter(|r| r.restart.is_none())
                    .map(|_| Default::default())),
                publisher: short(&v["publisher"], 100),
                app_id: app_id_of(v).map(|a| a.chars().take(64).collect()),
                required: !waits,
                // What Install all updates asks for (docs/design/store-update-all.md).
                policy_update: waits,
                ..Default::default()
            }
        })
        .collect()
}

/// The icon the installed app itself has (crate::app_icons), found by what the setting names.
fn own_icon(dir: &Path, v: &Value) -> Option<Vec<u8>> {
    let names: Vec<&str> = [
        &v["display_name"],
        &v["detect"]["display_names"][0],
        &v["name"],
    ]
    .into_iter()
    .filter_map(Value::as_str)
    .collect();
    let key = v["product_code"].as_str().or(v["package_name"].as_str());
    crate::app_icons::installed(dir, key, &names)
}

/// The icon of an app the policy installs by itself: the catalogue's, which the policy names, so it
/// is there before the app is; else the installed app's own, else the one for apps of its kind.
pub fn required_icon(
    dir: &Path,
    st: &State,
    merged: &MergedPolicy,
    id: &str,
    set: &str,
) -> Option<(String, Vec<u8>)> {
    let (_, _, v) = required(st, merged)
        .into_iter()
        .find(|(_, i, _)| *i == id)?;
    Some(
        match cached_icon(dir, v).or_else(|| Some(("image/png".into(), own_icon(dir, v)?))) {
            Some(icon) => icon,
            None => {
                let name = v["name"].as_str().unwrap_or_default();
                let picture = mdm_core::store_icons::picture_for_app(name, None);
                kind_icon(dir, merged, picture, set)
            }
        },
    )
}

fn list_apps(st: &State, merged: &MergedPolicy, requests: &Requests) -> Vec<StoreApp> {
    offered(merged)
        .into_iter()
        .map(|(id, v)| {
            let rec = st.applied.get(&format!("{TYPE}#{id}"));
            let installed = rec
                .and_then(|r| r.get("installed_version"))
                .and_then(|v| v.as_str())
                .map(String::from);
            let report = st
                .last_settings
                .iter()
                .find(|x| x.setting_type.split('@').next() == Some(TYPE) && x.id == id);
            let version = v["version"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(String::from);
            let request = requests.get(id);
            let gave_up = request.is_some_and(|r| r.gave_up);
            let failed = report.is_some_and(|x| x.state == SettingState::Failed);
            let state = if request.is_some_and(|r| !r.gave_up)
                || report.is_some_and(|x| x.state == SettingState::Pending) && !gave_up
            {
                StoreState::Installing
            } else if failed || gave_up && installed.is_none() {
                StoreState::Failed
            } else {
                match (&installed, &version) {
                    (None, _) => StoreState::Available,
                    (Some(_), Some(w)) if rec.is_some_and(|r| choice::update_waiting(v, r, w)) => {
                        StoreState::UpdateAvailable
                    }
                    (Some(_), _) => StoreState::Installed,
                }
            };
            StoreApp {
                id: id.to_string(),
                name: v["name"].as_str().unwrap_or(id).chars().take(100).collect(),
                version,
                installed_version: installed,
                restart: request.and_then(|r| r.restart),
                progress: if request.is_some_and(|r| r.restart.is_some()) {
                    None
                } else if state == StoreState::Installing {
                    let sha = v.pointer("/mdm/sha256").and_then(Value::as_str);
                    let key = format!("{TYPE}#{id}");
                    Some(step(st, requests, id, &key, sha, report))
                } else {
                    None
                },
                state,
                detail: if failed {
                    report
                        .and_then(|x| x.detail.as_ref())
                        .map(|d| d.chars().take(200).collect())
                } else if state == StoreState::Failed {
                    Some("it wasn't done after several restarts".into())
                } else {
                    None
                },
                reason: None,
                retry_waits: false,
                kind: None,
                category: v["category"]
                    .as_str()
                    .and_then(mdm_core::store::clean_category),
                publisher: short(&v["publisher"], 100),
                description: short(&v["description"], mdm_core::store::MAX_DESCRIPTION),
                website: None,
                has_icon: icon_of(v).is_some(),
                app_id: v
                    .pointer("/mdm/app_id")
                    .and_then(Value::as_str)
                    .map(|s| s.chars().take(64).collect()),
                required: false,
                policy_update: false,
            }
        })
        .collect()
}

/// Unapproved apps from the server's feed catalogues (`GET /device/v1/store/catalog`), without
/// those the store already offers (`offered`: their `mdm.app_id`). An older server answers 404:
/// then there are none. Errors are plain words for the user's app.
pub async fn catalog(
    client: &crate::net::Client,
    query: &str,
    offset: u32,
    limit: u32,
    offered: &std::collections::HashSet<String>,
) -> Result<mdm_core::store::CatalogPage, String> {
    let path = format!(
        "/device/v1/store/catalog?q={}&offset={offset}&limit={limit}",
        encode_query(query)
    );
    let r = client
        .get(&path, None)
        .await
        .map_err(|_| "the server can't be reached".to_string())?;
    if r.status == reqwest::StatusCode::NOT_FOUND {
        return Ok(Default::default());
    }
    if !r.status.is_success() {
        return Err(format!("the server answered {}", r.status.as_u16()));
    }
    let mut page: mdm_core::store::CatalogPage = r
        .json()
        .map_err(|_| "the server's answer can't be read".to_string())?;
    page.items
        .retain(|i| !i.app_id.is_some_and(|a| offered.contains(&a.to_string())));
    page.items.truncate(mdm_core::store::MAX_PAGE as usize);
    Ok(page)
}

/// Send a request for an unapproved app (`POST /device/v1/store/requests`).
pub async fn send_request(
    client: &crate::net::Client,
    body: &mdm_core::store::StoreRequest,
) -> Result<mdm_core::store::RequestStatus, String> {
    let r = client
        .post("/device/v1/store/requests", body)
        .await
        .map_err(|_| "the server can't be reached".to_string())?;
    if r.status == reqwest::StatusCode::NOT_FOUND {
        return Err("the server doesn't take app requests".into());
    }
    if !r.status.is_success() {
        let msg = r
            .json::<Value>()
            .ok()
            .and_then(|v| {
                v.pointer("/error/message")
                    .and_then(Value::as_str)
                    .map(String::from)
            })
            .unwrap_or_else(|| format!("the server answered {}", r.status.as_u16()));
        return Err(msg.chars().take(200).collect());
    }
    r.json()
        .map_err(|_| "the server's answer can't be read".to_string())
}

/// Percent-encode a query value (RFC 3986 unreserved characters kept).
fn encode_query(q: &str) -> String {
    let mut out = String::new();
    for b in q.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A text field of a setting, cut to `max` characters, control characters dropped.
fn short(v: &Value, max: usize) -> Option<String> {
    v.as_str()
        .map(|t| {
            t.chars()
                .filter(|c| !c.is_control() || *c == '\n')
                .take(max)
                .collect::<String>()
        })
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
}

/// The icon a store app carries (`mdm.icon`: sha256 and media type, filled in by the server at
/// publish from the app catalogue).
pub fn icon_of(v: &Value) -> Option<(String, String)> {
    let i = v.pointer("/mdm/icon")?;
    let sha = i["sha256"].as_str()?;
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let ty = match i["media_type"].as_str().unwrap_or("image/png") {
        t @ ("image/png" | "image/jpeg" | "image/gif" | "image/webp" | "image/x-icon") => t,
        _ => return None,
    };
    Some((sha.to_ascii_lowercase(), ty.to_string()))
}

/// The admin's own picture for an icon kind (`mdm.agent_ui@1` `store_icon_overrides`, owner
/// 5 Dec 2026), read from the content cache: (media type, bytes). None when the policy has none
/// for `kind`, it isn't downloaded yet, is larger than 512 KB or isn't a PNG or JPEG.
pub fn icon_override(dir: &Path, merged: &MergedPolicy, kind: &str) -> Option<(String, Vec<u8>)> {
    let ui = merged
        .settings
        .iter()
        .find(|s| s.setting.type_name() == "mdm.agent_ui")?;
    let image = &ui.setting.value["store_icon_overrides"]
        .as_array()?
        .iter()
        .find(|o| o["kind"].as_str() == Some(kind))?["image"];
    let bytes = crate::content::read_image(dir, image, 512 * 1024)?;
    let ty = if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        "image/png"
    } else if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        "image/jpeg"
    } else {
        return None;
    };
    Some((ty.to_string(), bytes))
}

/// The picture of `kind` in the admin's own icon package (`mdm.agent_ui@1` `store_icon_pack`,
/// a `.mdmicons` file from the content cache; owner, 5 Dec 2026). The package read last is kept
/// in memory by its hash, so the tray's menu and the stores don't read it again for every icon.
pub fn pack_icon(dir: &Path, merged: &MergedPolicy, kind: &str) -> Option<(String, Vec<u8>)> {
    use std::sync::{Arc, Mutex};
    type Held = Option<(String, Arc<Vec<u8>>, mdm_core::icon_pack::Index)>;
    static HELD: Mutex<Held> = Mutex::new(None);
    let ui = merged
        .settings
        .iter()
        .find(|s| s.setting.type_name() == "mdm.agent_ui")?;
    let entry = &ui.setting.value["store_icon_pack"];
    let sha = entry["sha256"].as_str()?.to_ascii_lowercase();
    let mut held = HELD.lock().unwrap_or_else(|e| e.into_inner());
    if held.as_ref().map(|h| h.0.as_str()) != Some(sha.as_str()) {
        let bytes = crate::content::read_image(dir, entry, mdm_core::icon_pack::MAX as u64)?;
        let index = mdm_core::icon_pack::parse(&bytes)?;
        *held = Some((sha, Arc::new(bytes), index));
    }
    let (_, bytes, index) = held.as_ref()?;
    let p = index.get(bytes, kind)?;
    Some((mdm_core::icon_pack::media_type(p)?.to_string(), p.to_vec()))
}

/// An icon by kind (`store_icon` with id `kind:<name>`): the admin's own picture, else their own
/// package's, else the set's. For an exact picture of an app also the admin's for its category
/// (`mdm_core::store_icons::Picture`).
pub fn kind_icon(
    dir: &Path,
    merged: &MergedPolicy,
    picture: impl Into<mdm_core::store_icons::Picture>,
    set: &str,
) -> (String, Vec<u8>) {
    let picture = picture.into();
    picture
        .own(|kind| icon_override(dir, merged, kind).or_else(|| pack_icon(dir, merged, kind)))
        .unwrap_or_else(|| {
            (
                "image/png".into(),
                mdm_core::store_icons::png_in(set, picture.kind).to_vec(),
            )
        })
}

/// The icon the policy names for an app, once it is in the content cache: (media type, bytes).
fn cached_icon(dir: &Path, v: &Value) -> Option<(String, Vec<u8>)> {
    let (sha, ty) = icon_of(v)?;
    let bytes = crate::content::read_cached(dir, &sha)?;
    (bytes.len() <= 512 * 1024).then_some((ty, bytes))
}

/// The icon of an offered app, read from the content cache: (media type, bytes). None when the
/// app has none, isn't offered here or its icon isn't downloaded yet.
pub fn icon(dir: &Path, merged: &MergedPolicy, id: &str, set: &str) -> Option<(String, Vec<u8>)> {
    // Drivers and firmware have no logo: a picture of what they are for.
    let generic = if id.starts_with(DRIVER) {
        let found = driver_offers(merged).into_iter().find(|(i, _)| i == id);
        Some(driver_icon(&found?.1))
    } else if id.starts_with(FIRMWARE) {
        let found = firmware_offers(merged)
            .into_iter()
            .find(|(i, _, _)| i == id);
        let name = found?.1.name.unwrap_or_default();
        Some(mdm_core::store_icons::kind_for_firmware(&name))
    } else {
        None
    };
    if let Some(kind) = generic {
        return Some(kind_icon(dir, merged, kind, set));
    }
    let (_, v) = offered(merged).into_iter().find(|(i, _)| *i == id)?;
    let own = cached_icon(dir, v);
    // No icon of its own (or not downloaded yet): its category's, or by its
    // name (mdm_core::store_icons).
    Some(own.unwrap_or_else(|| {
        let category = v["category"]
            .as_str()
            .and_then(mdm_core::store::clean_category);
        let name = v["name"].as_str().unwrap_or_default();
        let picture = mdm_core::store_icons::picture_for_app(name, category.as_deref());
        kind_icon(dir, merged, picture, set)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    use mdm_core::policy::{MergedSetting, Setting};
    use serde_json::json;

    #[test]
    fn linux_packages_of_another_family_are_not_offered() {
        let rpm = json!({"name": "Firefox", "format": "rpm"});
        let deb = json!({"name": "Firefox", "format": "deb"});
        let msi = json!({"name": "7-Zip", "format": "msi"});
        assert!(!format_fits(&rpm, Some("deb")));
        assert!(format_fits(&deb, Some("deb")));
        assert!(format_fits(&rpm, None));
        assert!(format_fits(&msi, Some("rpm")));
    }

    fn merged(values: &[(&str, &str, Value)]) -> MergedPolicy {
        MergedPolicy {
            settings: values
                .iter()
                .map(|(t, id, v)| MergedSetting {
                    setting: serde_json::from_value::<Setting>(
                        json!({"type": t, "id": id, "value": v}),
                    )
                    .unwrap(),
                    policy_id: uuid::Uuid::nil(),
                    policy_version: 1,
                    priority: 0,
                })
                .collect(),
            overridden: vec![],
        }
    }

    #[test]
    fn updates_left_to_people_are_offered_where_there_is_a_store() {
        let v = json!({"name": "7-Zip", "format": "msi", "action": "install", "version": "2.0", "when_older": "offer"});
        let auto = json!({"name": "Git", "format": "msi", "action": "install", "version": "2.0"});
        let m = merged(&[
            ("desktop.applications@1", "zip", v.clone()),
            ("desktop.applications@1", "git", auto),
        ]);
        let ids = |m: &MergedPolicy| -> Vec<String> {
            askable(m).iter().map(|(_, i, _)| i.to_string()).collect()
        };
        assert_eq!(ids(&m), ["zip"]);
        let mut windows = m.clone();
        without_store(&mut windows, mdm_core::Platform::Windows);
        assert_eq!(ids(&windows), ["zip"]);
        // Nobody can press Update there.
        let mut freebsd = m.clone();
        without_store(&mut freebsd, mdm_core::Platform::Freebsd);
        assert!(ids(&freebsd).is_empty());
        assert!(freebsd.settings[0].setting.value["when_older"].is_null());
        let mut off = merged(&[
            ("desktop.applications@1", "zip", v),
            ("mdm.agent_ui@1", "ui", json!({"show_app_store": false})),
        ]);
        without_store(&mut off, mdm_core::Platform::Windows);
        assert!(ids(&off).is_empty());
    }

    #[test]
    fn an_offer_that_updates_itself_fetches_its_package_once_it_is_there() {
        let v = json!({"name": "7-Zip", "format": "msi", "version": "2.0", "when_older": "update",
            "mdm": {"sha256": "a".repeat(64)}});
        let fetches = |v: &Value, there: Option<&str>| {
            let mut m = merged(&[(TYPE, "zip", v.clone())]);
            let applied = there
                .map(|x| (format!("{TYPE}#zip"), json!({"installed_version": x})))
                .into_iter()
                .collect();
            mark_updates(&mut m, &applied);
            m.settings[0].setting.value["mdm"][FETCH] == true
        };
        assert!(fetches(&v, Some("1.0")));
        assert!(!fetches(&v, Some("2.0")));
        assert!(!fetches(&v, None));
        let mut asks = v.clone();
        asks["when_older"] = json!("offer");
        assert!(!fetches(&asks, Some("1.0")));
    }

    struct TmpDir(std::path::PathBuf);
    impl TmpDir {
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TmpDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_policys_own_icon_replaces_the_sets() {
        let d = TmpDir(std::env::temp_dir().join(format!("mydm-iconover-{}", std::process::id())));
        let sha = "ab".repeat(32);
        std::fs::create_dir_all(crate::content::dir(d.path())).unwrap();
        let png = [&b"\x89PNG\r\n\x1a\n"[..], b"rest of a picture"].concat();
        std::fs::write(
            crate::content::dir(d.path()).join(format!("{sha}.png")),
            &png,
        )
        .unwrap();
        let m = merged(&[(
            "mdm.agent_ui@1",
            "ui",
            json!({"store_icon_overrides": [
                {"kind": "office", "image": {"sha256": sha, "size": png.len(), "name": "ours.png"}},
                {"kind": "games", "image": {"sha256": "cd".repeat(32), "name": "missing.png"}}
            ]}),
        )]);
        // The override, by kind.
        assert_eq!(
            kind_icon(d.path(), &m, "office", "windows11"),
            ("image/png".into(), png)
        );
        // Not downloaded yet, or none: the set's picture.
        assert_eq!(
            kind_icon(d.path(), &m, "games", "windows11").1,
            mdm_core::store_icons::png_in("windows11", "games")
        );
        assert_eq!(
            kind_icon(d.path(), &m, "store", "win31").1,
            mdm_core::store_icons::png_in("win31", "store")
        );
        // The admin's own package: used for kinds without a single picture of their own.
        let pack_sha = "ef".repeat(32);
        let jpg = [0xffu8, 0xd8, 0xff, 0xe0, 7].to_vec();
        let pack = mdm_core::icon_pack::build("ours", &[("games", &jpg[..]), ("store", &jpg[..])]);
        std::fs::write(
            crate::content::dir(d.path()).join(format!("{pack_sha}.mdmicons")),
            &pack,
        )
        .unwrap();
        let m2 = merged(&[(
            "mdm.agent_ui@1",
            "ui",
            json!({
                "store_icon_overrides": [
                    {"kind": "office", "image": {"sha256": sha, "name": "ours.png"}}
                ],
                "store_icon_pack": {"sha256": pack_sha, "name": "ours.mdmicons"}
            }),
        )]);
        assert_eq!(kind_icon(d.path(), &m2, "games", "ios").1, jpg);
        assert_eq!(
            kind_icon(d.path(), &m2, "office", "ios").0,
            "image/png",
            "the picture wins"
        );
        assert_eq!(
            kind_icon(d.path(), &m2, "mail", "ios").1,
            mdm_core::store_icons::png_in("ios", "mail"),
            "not in the package: the set's"
        );
        // An app's exact picture gives way to the admin's own of its category, never to one of
        // another; the icon by itself (the tray's menu) stays.
        let gmail = |category| mdm_core::store_icons::picture_for_app("Gmail", Some(category));
        assert_eq!(kind_icon(d.path(), &m2, gmail("Games"), "ios").1, jpg);
        assert_eq!(
            kind_icon(d.path(), &m2, gmail("Communication"), "ios").1,
            mdm_core::store_icons::png_in("ios", "mail")
        );
        // Not a picture: ignored.
        std::fs::write(
            crate::content::dir(d.path()).join(format!("{sha}.png")),
            b"<svg/>",
        )
        .unwrap();
        assert!(icon_override(d.path(), &m, "office").is_none());
    }

    #[test]
    fn optional_drivers_that_fit_are_offered() {
        let _l = crate::drivers::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // The drivers of VMware's network adapter and display, as VMware Tools 13 brings them.
        crate::drivers::set_last_read(Some(mdm_core::drivers::PnpDevices {
            devices: vec![mdm_core::drivers::PnpDevice {
                instance_id: "PCI\\VEN_15AD&DEV_07B0\\1".into(),
                hardware_ids: vec!["PCI\\VEN_15AD&DEV_07B0".into()],
                driver: Some(mdm_core::drivers::DriverInUse {
                    version: Some("1.9.14.0".into()),
                    ..Default::default()
                }),
                ..Default::default()
            }],
        }));
        let tmp = std::env::temp_dir().join(format!("mdm-appstore-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let dir = TmpDir(tmp);
        let d = |id: &str, action: &str, hw: &str| {
            json!({"update_id": id, "title": "vmxnet3 Ethernet Adapter", "version": "1.9.21.0", "action": action, "class": "Net",
                   "hardware_ids": [hw], "sha256": "ab".repeat(32)})
        };
        let fits = "11111111-aaaa-4bbb-8ccc-000000000001";
        let other = "11111111-aaaa-4bbb-8ccc-000000000002";
        let required = "11111111-aaaa-4bbb-8ccc-000000000003";
        let mut m = merged(&[(
            "windows.driver_updates@1",
            "default",
            json!({"drivers": [
                d(fits, "optional", "PCI\\VEN_15AD&DEV_07B0"),
                d(other, "optional", "PCI\\VEN_15AD&DEV_0405"),
                d(required, "install", "PCI\\VEN_15AD&DEV_07B0"),
            ]}),
        )]);
        let offers = driver_offers(&m);
        assert_eq!(offers.len(), 1, "only the optional driver that fits");
        let id = format!("driver:{fits}");
        assert_eq!(offers[0].0, id);
        assert!(request(dir.path(), &m, &format!("driver:{other}"), "session:1").is_err());
        assert!(request(dir.path(), &m, &format!("driver:{required}"), "session:1").is_err());
        assert_eq!(request(dir.path(), &m, &id, "session:1"), Ok(true));

        let st = State::default_for_tests();
        let listed = list(&st, &m, &load(dir.path()));
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].kind.as_deref(), Some("driver"));
        assert_eq!(listed[0].state, StoreState::Installing);
        assert_eq!(listed[0].installed_version.as_deref(), Some("1.9.14.0"));
        assert_eq!(listed[0].version.as_deref(), Some("1.9.21.0"));
        // It has no logo: the picture of its category.
        let (_, picture) = icon(dir.path(), &m, &id, "windows11").unwrap();
        let network = mdm_core::store_icons::png_in("windows11", "network");
        assert_eq!(picture, network);
        let not_here = format!("driver:{other}");
        assert!(icon(dir.path(), &m, &not_here, "windows11").is_none());

        let marked = mark(dir.path(), &mut m);
        assert_eq!(marked, vec![id.clone()]);
        assert_eq!(m.settings[0].setting.value["drivers"][0]["requested"], true);
        assert!(m.settings[0].setting.value["drivers"][1]
            .get("requested")
            .is_none());
        // The round installed it: the request ends.
        let done = SettingReport {
            setting_type: "windows.driver_updates@1".into(),
            id: "default".into(),
            scope: Default::default(),
            state: SettingState::Applied,
            detail: None,
        };
        settle(dir.path(), &m, &[done], &marked);
        assert!(load(dir.path()).is_empty());
        let listed = list(&st, &m, &load(dir.path()));
        assert_eq!(listed[0].state, StoreState::UpdateAvailable);
        crate::drivers::set_last_read(None);
    }

    #[test]
    fn apps_without_an_icon_get_their_category_icon() {
        let m = merged(&[(
            "desktop.store_app@1",
            "notes",
            json!({"name": "Notes", "format": "msi", "category": "Office"}),
        )]);
        let dir = std::env::temp_dir();
        let (ty, png) = icon(&dir, &m, "notes", "metro").unwrap();
        assert_eq!(ty, "image/png");
        assert_eq!(png, mdm_core::store_icons::png_in("metro", "office"));
        assert!(icon(&dir, &m, "not-offered", "metro").is_none());
    }

    #[test]
    fn apps_for_another_processor_are_not_offered() {
        // Pick an architecture this test machine doesn't run.
        let Some(here) = crate::cpu::this_device().and_then(|d| mdm_core::arch::normalise(&d))
        else {
            return;
        };
        let other = if here == "aarch64" { "i686" } else { "aarch64" };
        if cfg!(windows) && other == "i686" {
            return;
        }
        let m = merged(&[
            (
                "desktop.store_app@1",
                "fits",
                json!({"name": "A", "format": "msi", "mdm": {"architectures": [here]}}),
            ),
            (
                "desktop.store_app@1",
                "other",
                json!({"name": "B", "format": "msi", "mdm": {"architectures": [other]}}),
            ),
            (
                "desktop.store_app@1",
                "any",
                json!({"name": "C", "format": "msi"}),
            ),
        ]);
        let ids: Vec<&str> = offered(&m).into_iter().map(|(i, _)| i).collect();
        assert_eq!(ids, ["fits", "any"]);
        let tmp = std::env::temp_dir().join(format!("mdm-appstore-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let dir = TmpDir(tmp);
        assert!(request(dir.path(), &m, "other", "uid:1000").is_err());
    }

    #[test]
    fn apps_the_policy_installs_are_listed_but_not_offered() {
        let app = |n: &str, id: &str, sha: &str| json!({"name": n, "action": "install", "format": "msi", "version": "2.0", "mdm": {"app_id": id, "sha256": sha}});
        let icon = "ab".repeat(32);
        let m = merged(&[
            (
                "desktop.store_app@1",
                "offer",
                json!({"name": "Both", "format": "msi", "mdm": {"app_id": "both"}}),
            ),
            ("desktop.applications@1", "both", app("Both", "both", "r0")),
            (
                "desktop.app_upgrade@1",
                "up-here",
                app("Here", "here", "r1"),
            ),
            (
                "desktop.app_upgrade@1",
                "up-gone",
                app("Gone", "gone", "r2"),
            ),
            ("desktop.applications@1", "here", app("Here", "here", "r1")),
            ("desktop.applications@1", "old", app("Old", "old", "r3")),
            ("desktop.applications@1", "new", {
                let mut v = app("New", "new", "r4");
                v["mdm"]["icon"] = json!({"sha256": icon, "size": 4, "media_type": "image/png"});
                v
            }),
            ("desktop.applications@1", "busy", app("Busy", "busy", "r5")),
            ("desktop.applications@1", "bad", app("Bad", "bad", "r6")),
            (
                "windows.archive_app@1",
                "zip",
                json!({"name": "Zip", "action": "install", "publisher": "Maker", "mdm": {"app_id": "zip"}}),
            ),
            (
                "desktop.applications@1",
                "off",
                json!({"name": "Off", "action": "remove", "format": "msi"}),
            ),
        ]);
        let mut st = State::default_for_tests();
        for (key, v) in [
            ("desktop.applications#here", "2.0"),
            ("desktop.app_upgrade#up-here", "2.0"),
            ("desktop.applications#old", "1.0"),
            ("windows.archive_app#zip", "3"),
        ] {
            st.applied
                .insert(key.into(), json!({ "installed_version": v }));
        }
        st.applied.insert(
            "desktop.app_upgrade#up-gone".into(),
            json!({"installed_version": null}),
        );
        let rep = |id: &str, state, detail: Option<&str>| SettingReport {
            setting_type: "desktop.applications@1".into(),
            id: id.into(),
            scope: Default::default(),
            state,
            detail: detail.map(String::from),
        };
        st.last_settings = vec![
            rep("new", SettingState::Pending, Some("waits for the evening")),
            rep("busy", SettingState::Pending, None),
            rep("bad", SettingState::Failed, Some("exit code 1603")),
        ];
        crate::progress::installing("r5");
        let dir = std::env::temp_dir().join(format!("mdm-required-{}", uuid::Uuid::new_v4()));
        let all = list_required(&st, &m, &dir);
        crate::progress::clear("r5");
        let got: Vec<_> = all.iter().map(|a| (a.id.as_str(), a.state)).collect();
        assert_eq!(
            got,
            [
                ("here", StoreState::Installed),
                ("old", StoreState::UpdateAvailable),
                ("new", StoreState::Available),
                ("busy", StoreState::Installing),
                ("bad", StoreState::Failed),
                ("zip", StoreState::Installed),
            ]
        );
        assert!(all.iter().all(|a| a.required));
        // Why it waits is the admin's to show (`show_settings`); why it failed is said as for offers.
        assert_eq!(all[2].detail, None);
        assert_eq!(all[4].detail.as_deref(), Some("exit code 1603"));
        assert_eq!(all[5].publisher.as_deref(), Some("Maker"));
        // Nobody can ask for them, and the status lists offers only.
        assert!(request(&dir, &m, "new", "uid:1000").is_err());
        assert_eq!(list(&st, &m, &Default::default()).len(), 1);
        // A picture for each, nothing for what isn't there.
        let kind = required_icon(&dir, &st, &m, "new", "windows11").unwrap();
        assert!(all[2].has_icon && !all[3].has_icon);
        // Its own as soon as the content cache has it, before the app is installed.
        let cache = crate::content::dir(&dir);
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(cache.join(format!("{icon}.icon")), b"icon").unwrap();
        let own = required_icon(&dir, &st, &m, "new", "windows11").unwrap();
        assert_eq!(own, ("image/png".into(), b"icon".to_vec()));
        assert_ne!(own, kind);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(required_icon(&dir, &st, &m, "up-gone", "windows11").is_none());
    }

    #[test]
    fn only_updates_the_policy_leaves_to_people_are_policy_updates() {
        // docs/design/store-update-all.md "Which updates".
        let _d = crate::drivers::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _f = crate::fwupd::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::drivers::set_last_read(Some(mdm_core::drivers::PnpDevices {
            devices: vec![mdm_core::drivers::PnpDevice {
                instance_id: "PCI\\VEN_15AD&DEV_07B0\\1".into(),
                hardware_ids: vec!["PCI\\VEN_15AD&DEV_07B0".into()],
                driver: Some(mdm_core::drivers::DriverInUse {
                    version: Some("1.9.14.0".into()),
                    ..Default::default()
                }),
                ..Default::default()
            }],
        }));
        let g = "2082b5e0-7a64-478a-b1b2-e3404fab6dad";
        crate::fwupd::set_last_read(Some(
            mdm_core::fwupd::parse_devices(
                &json!({"Devices": [{"Name": "Dock", "Guid": [g], "Version": "1.2.3",
                    "VersionFormat": "triplet", "Flags": ["updatable"],
                    "Protocols": ["com.dell.dock"]}]})
                .to_string(),
            )
            .unwrap(),
        ));
        let tmp = std::env::temp_dir().join(format!("mdm-appstore-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let dir = TmpDir(tmp);
        let firmware = format!("{}@1", mdm_core::fwupd::TYPE_NAME);
        let m = merged(&[
            (
                "desktop.applications@1",
                "zip",
                json!({"name": "7-Zip", "format": "msi", "action": "install", "version": "2.0",
                       "when_older": "offer"}),
            ),
            (
                "desktop.applications@1",
                "git",
                json!({"name": "Git", "format": "msi", "action": "install", "version": "2.0"}),
            ),
            (
                TYPE,
                "notes",
                json!({"name": "Notes", "format": "msi", "version": "2.0"}),
            ),
            (
                "windows.driver_updates@1",
                "default",
                json!({"drivers": [{"update_id": "11111111-aaaa-4bbb-8ccc-000000000001",
                    "title": "vmxnet3 Ethernet Adapter", "version": "1.9.21.0", "action": "optional",
                    "class": "Net", "hardware_ids": ["PCI\\VEN_15AD&DEV_07B0"], "sha256": "ab".repeat(32)}]}),
            ),
            (
                firmware.as_str(),
                "default",
                json!({"firmware": [{"release_id": "dock-1", "name": "Dock", "guids": [g],
                    "version": "1.2.4", "version_format": "triplet", "action": "optional",
                    "approval": "a1", "sha256": "ab".repeat(32), "size": 10}]}),
            ),
        ]);
        let mut st = State::default_for_tests();
        for key in [
            "desktop.applications#zip",
            "desktop.applications#git",
            "desktop.store_app#notes",
        ] {
            st.applied
                .insert(key.into(), json!({ "installed_version": "1.0" }));
        }
        let mut all = list(&st, &m, &load(dir.path()));
        all.extend(list_required(&st, &m, dir.path()));
        crate::drivers::set_last_read(None);
        crate::fwupd::set_last_read(None);
        let updates: Vec<_> = all
            .iter()
            .filter(|a| a.state == StoreState::UpdateAvailable)
            .map(|a| (a.id.as_str(), a.policy_update))
            .collect();
        assert_eq!(
            updates,
            [
                ("notes", false),
                ("driver:11111111-aaaa-4bbb-8ccc-000000000001", false),
                ("firmware:dock-1", false),
                ("zip", true),
                ("git", false),
            ]
        );
        let p = mdm_core::store::page(all.clone(), "", None, Default::default(), 0, 1);
        assert_eq!(
            p.policy_updates,
            Some(1),
            "over the whole list, not the page"
        );
        // Asked for: installing, and no longer counted.
        assert_eq!(request(dir.path(), &m, "zip", "uid:1000"), Ok(true));
        let again = list_required(&st, &m, dir.path());
        let zip = again.iter().find(|a| a.id == "zip").unwrap();
        assert_eq!(zip.state, StoreState::Installing);
        assert!(!mdm_core::store::waits_for_person(zip));
    }

    #[test]
    fn requests_only_for_offers_marked_then_settled() {
        let tmp = std::env::temp_dir().join(format!("mdm-appstore-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let dir = TmpDir(tmp);
        let mut m = merged(&[
            (
                "desktop.store_app@1",
                "7zip",
                json!({"name": "7-Zip", "format": "msi", "version": "24.08"}),
            ),
            (
                "desktop.applications@1",
                "vlc",
                json!({"name": "VLC", "action": "install", "format": "msi"}),
            ),
        ]);
        assert!(
            request(dir.path(), &m, "vlc", "uid:1000").is_err(),
            "required apps aren't store apps"
        );
        assert!(request(dir.path(), &m, "nope", "uid:1000").is_err());
        assert_eq!(request(dir.path(), &m, "7zip", "uid:1000"), Ok(true));
        assert_eq!(request(dir.path(), &m, "7zip", "uid:1000"), Ok(false));
        let marked = mark(dir.path(), &mut m);
        assert_eq!(marked, vec!["7zip".to_string()]);
        assert_eq!(load(dir.path())["7zip"].by, "uid:1000");
        assert_eq!(m.settings[0].setting.value["mdm"]["requested"], true);
        assert!(m.settings[1].setting.value.get("mdm").is_none());
        let rep = |state| SettingReport {
            setting_type: "desktop.store_app@1".into(),
            id: "7zip".into(),
            scope: Default::default(),
            state,
            detail: None,
        };
        // Still downloading: kept.
        settle(dir.path(), &m, &[rep(SettingState::Pending)], &marked);
        assert_eq!(load(dir.path()).len(), 1);
        // Not marked in this round (asked for while it ran): kept for the next one.
        settle(dir.path(), &m, &[rep(SettingState::Failed)], &[]);
        assert_eq!(load(dir.path()).len(), 1);
        // Tried: ended, whatever the outcome.
        settle(dir.path(), &m, &[rep(SettingState::Failed)], &marked);
        assert!(load(dir.path()).is_empty());
    }
}
