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

use crate::state::State;
use chrono::{DateTime, Utc};
use mdm_core::api::SettingReport;
use mdm_core::local::{StoreApp, StoreState};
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

/// One request: when and by whom (`uid:<n>` on Linux, `session:<n>` on Windows).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Request {
    pub at: DateTime<Utc>,
    #[serde(default)]
    pub by: String,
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

/// Every id the store offers: apps, then fitting optional drivers and firmware.
fn offer_ids(merged: &MergedPolicy) -> Vec<String> {
    offered(merged)
        .into_iter()
        .map(|(i, _)| i.to_string())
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
    if r.contains_key(id) {
        return Ok(false);
    }
    // Only offered ids are kept, so the file stays as small as the store.
    r.retain(|k, _| ids.contains(k));
    r.insert(
        id.to_string(),
        Request {
            at: Utc::now(),
            by: by.chars().take(40).collect(),
        },
    );
    save(dir, &r).map_err(|_| "the request couldn't be saved")?;
    Ok(true)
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
        if !is_offer(m.setting.type_name()) || !r.contains_key(&m.setting.id) {
            continue;
        }
        if let Some(o) = m.setting.value.as_object_mut() {
            let mdm = o
                .entry("mdm")
                .or_insert_with(|| Value::Object(Default::default()));
            if let Some(mdm) = mdm.as_object_mut() {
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
    r.retain(|id, req| {
        // A driver that no longer fits (installed meanwhile) is no longer offered: done.
        if !offers.contains(id) {
            return false;
        }
        if !marked.contains(id) {
            return true;
        }
        let (kind, sid) = if id.starts_with(DRIVER) {
            (DRIVERS, None)
        } else if id.starts_with(FIRMWARE) {
            (mdm_core::fwupd::TYPE_NAME, None)
        } else {
            (TYPE, Some(id.as_str()))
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
                    .then(|| crate::progress::get(&i.sha256).unwrap_or_default()),
                detail: why.map(|t| t.chars().take(200).collect()),
                state,
                kind: Some("firmware".into()),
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
                progress: (state == StoreState::Installing).then(|| {
                    d["sha256"]
                        .as_str()
                        .and_then(crate::progress::get)
                        .unwrap_or_default()
                }),
                detail: if failed {
                    report
                        .and_then(|x| x.detail.as_ref())
                        .map(|t| t.chars().take(200).collect())
                } else {
                    None
                },
                state,
                kind: Some("driver".into()),
                id,
                ..Default::default()
            }
        })
        .collect()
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
            let failed = report.is_some_and(|x| x.state == SettingState::Failed);
            let state = if requests.contains_key(id)
                || report.is_some_and(|x| x.state == SettingState::Pending)
            {
                StoreState::Installing
            } else if failed {
                StoreState::Failed
            } else {
                match (&installed, &version) {
                    (None, _) => StoreState::Available,
                    (Some(_), Some(w))
                        if rec.is_some_and(|r| {
                            crate::plugins::applications::upgrade_waiting(r, w)
                        }) =>
                    {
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
                progress: if state == StoreState::Installing {
                    // Waiting for the round until the download starts.
                    Some(
                        v.pointer("/mdm/sha256")
                            .and_then(Value::as_str)
                            .and_then(crate::progress::get)
                            .unwrap_or_default(),
                    )
                } else {
                    None
                },
                state,
                detail: if failed {
                    report
                        .and_then(|x| x.detail.as_ref())
                        .map(|d| d.chars().take(200).collect())
                } else {
                    None
                },
                kind: None,
                category: v["category"]
                    .as_str()
                    .and_then(mdm_core::store::clean_category),
                publisher: short(&v["publisher"], 100),
                description: short(&v["description"], 500),
                has_icon: icon_of(v).is_some(),
                app_id: v
                    .pointer("/mdm/app_id")
                    .and_then(Value::as_str)
                    .map(|s| s.chars().take(64).collect()),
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
/// package's, else the set's.
pub fn kind_icon(dir: &Path, merged: &MergedPolicy, kind: &str, set: &str) -> (String, Vec<u8>) {
    icon_override(dir, merged, kind)
        .or_else(|| pack_icon(dir, merged, kind))
        .unwrap_or_else(|| {
            (
                "image/png".into(),
                mdm_core::store_icons::png_in(set, kind).to_vec(),
            )
        })
}

/// The icon of an offered app, read from the content cache: (media type, bytes). None when the
/// app has none, isn't offered here or its icon isn't downloaded yet.
pub fn icon(dir: &Path, merged: &MergedPolicy, id: &str, set: &str) -> Option<(String, Vec<u8>)> {
    let (_, v) = offered(merged).into_iter().find(|(i, _)| *i == id)?;
    let own = icon_of(v).and_then(|(sha, ty)| {
        let bytes = crate::content::read_cached(dir, &sha)?;
        (bytes.len() <= 512 * 1024).then_some((ty, bytes))
    });
    // No icon of its own (or not downloaded yet): its category's, or by its
    // name (mdm_core::store_icons).
    Some(own.unwrap_or_else(|| {
        let category = v["category"]
            .as_str()
            .and_then(mdm_core::store::clean_category);
        let name = v["name"].as_str().unwrap_or_default();
        let kind = mdm_core::store_icons::kind_for_app(name, category.as_deref());
        kind_icon(dir, merged, kind, set)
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
        crate::drivers::set_last_read(Some(mdm_core::drivers::PnpDevices {
            devices: vec![mdm_core::drivers::PnpDevice {
                instance_id: "PCI\\VEN_8086&DEV_15BB\\1".into(),
                hardware_ids: vec!["PCI\\VEN_8086&DEV_15BB".into()],
                driver: Some(mdm_core::drivers::DriverInUse {
                    version: Some("12.19.2.66".into()),
                    ..Default::default()
                }),
                ..Default::default()
            }],
        }));
        let tmp = std::env::temp_dir().join(format!("mdm-appstore-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let dir = TmpDir(tmp);
        let d = |id: &str, action: &str, hw: &str| {
            json!({"update_id": id, "title": format!("Driver {id}"), "version": "12.19.2.68", "action": action,
                   "hardware_ids": [hw], "sha256": "ab".repeat(32)})
        };
        let fits = "11111111-aaaa-4bbb-8ccc-000000000001";
        let other = "11111111-aaaa-4bbb-8ccc-000000000002";
        let required = "11111111-aaaa-4bbb-8ccc-000000000003";
        let mut m = merged(&[(
            "windows.driver_updates@1",
            "default",
            json!({"drivers": [
                d(fits, "optional", "PCI\\VEN_8086&DEV_15BB"),
                d(other, "optional", "PCI\\VEN_1234&DEV_0001"),
                d(required, "install", "PCI\\VEN_8086&DEV_15BB"),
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
        assert_eq!(listed[0].installed_version.as_deref(), Some("12.19.2.66"));
        assert_eq!(listed[0].version.as_deref(), Some("12.19.2.68"));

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
