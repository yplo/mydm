// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Content cache (README phase 5, Core: content cache): packages that desktop, Windows and Linux
//! settings reference
//! by SHA-256 (`value.mdm.sha256`) are downloaded once from `/device/v1/content/{sha256}`, checked
//! against their hash and kept in `<state dir>/content/<sha256>`, so a setting can be enforced
//! again with the server unreachable. Before plugins run, each such setting gets the local file
//! in `value.mdm.local_path` (agent-side only, never sent anywhere); a setting whose file is not
//! there yet gets nothing and its plugin reports that it is waiting for the download. Files no
//! setting references any more are removed.

use crate::net::Client;
use crate::plugins::applications::{components, package_set};
use anyhow::{bail, Context, Result};
use mdm_core::policy::MergedPolicy;
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Driver updates: their `drivers[]` entries carry `sha256` and are cached as `<sha256>.cab`.
const DRIVERS: &str = "windows.driver_updates";

/// The largest package the agent downloads (streamed to disk; graphics drivers and Windows
/// feature updates can be several GB).
pub const MAX_BYTES: u64 = 16 << 30;

/// The cache file name for a setting: `<sha256>`, plus `.<format>` when the setting names a
/// package format (`apt-get`, `dnf` and Windows need the extension to accept the file).
fn file_name(value: &Value) -> Option<(String, String)> {
    let sha = value.pointer("/mdm/sha256")?.as_str()?.to_ascii_lowercase();
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let name = match value["format"].as_str() {
        Some(f)
            if !f.is_empty() && f.len() <= 8 && f.bytes().all(|b| b.is_ascii_alphanumeric()) =>
        {
            format!("{sha}.{f}")
        }
        _ => sha.clone(),
    };
    Some((sha, name))
}

/// The cache file name of a setting's own package: Alpine packages (`linux.apk_package@1`, no
/// `format` field) get `.apk`, which `apk add` needs to take the argument as a file.
fn setting_file(type_name: &str, value: &Value) -> Option<(String, String)> {
    if type_name == crate::plugins::applications::APK_TYPE {
        return file_name(value).map(|(sha, _)| (sha.clone(), format!("{sha}.apk")));
    }
    // FreeBSD packages (`freebsd.pkg_package@1`) likewise get `.pkg` for `pkg add`.
    if type_name == crate::plugins::applications::PKG_TYPE
        || (type_name == crate::plugins::driver_packages::NAME && value["format"] == "pkg")
    {
        return file_name(value).map(|(sha, _)| (sha.clone(), format!("{sha}.pkg")));
    }
    // Windows tells packages and bundles apart by their file name too.
    if type_name == mdm_core::msix_app::TYPE_NAME {
        let ext = match value["kind"].as_str() {
            Some("bundle") => "msixbundle",
            _ => "msix",
        };
        return file_name(value).map(|(sha, _)| (sha.clone(), format!("{sha}.{ext}")));
    }
    file_name(value)
}

/// Keys whose value is one `{sha256, name}` image (`desktop.branding@1`: `wallpaper.image`,
/// `about.logo`, …), cached like a listed file.
/// Also the admin's own icon package (`mdm.agent_ui@1` `store_icon_pack`, a `.mdmicons` file).
const IMAGE_KEYS: &[&str] = &["image", "images_archive", "logo", "store_icon_pack"];

/// Keys whose value is a list of `{sha256, name}` (or `{sha256, format}`) files: `files` (e.g.
/// `windows.updates@1`), and `icons` (the server-made icon set of `desktop.web_app@1`).
const LIST_KEYS: &[&str] = &["files", "icons"];

/// One `{sha256, name}` entry: its hash and cache name `<sha256>.<extension of name>`.
fn file_entry(f: &Value) -> Option<(String, String)> {
    let sha = f["sha256"].as_str()?.to_ascii_lowercase();
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    // The extension of `name`, or `format` for entries without a name (web app icons).
    let ext = f["name"]
        .as_str()
        .and_then(|n| n.rsplit_once('.'))
        .map(|(_, e)| e)
        .or_else(|| f["format"].as_str())
        .filter(|e| !e.is_empty() && e.len() <= 8 && e.bytes().all(|b| b.is_ascii_alphanumeric()));
    let name = match ext {
        Some(e) => format!("{sha}.{}", e.to_ascii_lowercase()),
        None => sha.clone(),
    };
    Some((sha, name))
}

/// Files listed as `{sha256, name}` objects in a `files` array anywhere in a value (e.g.
/// `windows.updates@1` `install[].files[]`), or as one object under an [`IMAGE_KEYS`] key:
/// cached as `<sha256>.<extension of name>`.
fn listed_files(value: &Value, out: &mut Vec<(String, String)>) {
    match value {
        Value::Object(o) => {
            for list in LIST_KEYS {
                if let Some(Value::Array(files)) = o.get(*list) {
                    out.extend(files.iter().filter_map(file_entry));
                }
            }
            for k in IMAGE_KEYS {
                if let Some(f) = o.get(*k).filter(|v| v.is_object()).and_then(file_entry) {
                    out.push(f);
                }
            }
            for (k, v) in o {
                if !LIST_KEYS.contains(&k.as_str()) && !IMAGE_KEYS.contains(&k.as_str()) {
                    listed_files(v, out);
                }
            }
        }
        Value::Array(a) => a.iter().for_each(|v| listed_files(v, out)),
        _ => {}
    }
}

/// The files to fetch in the order of the round: first what somebody waits for in the store, and
/// each app's files together, so that one app after the other gets done.
fn in_order(merged: &MergedPolicy) -> Vec<(String, String)> {
    let asked = |t: &str, id: &str| {
        merged.settings.iter().any(|m| {
            m.setting.setting_type == t
                && m.setting.id == id
                && m.setting.value.pointer("/mdm/requested") == Some(&Value::Bool(true))
        })
    };
    let all = wanted_by_setting(merged);
    let (mut first, rest): (Vec<_>, Vec<_>) =
        all.into_iter().partition(|(t, id, _, _)| asked(t, id));
    first.extend(rest);
    let mut seen = BTreeSet::new();
    first
        .into_iter()
        .map(|(_, _, sha, name)| (sha, name))
        .filter(|f| seen.insert(f.clone()))
        .collect()
}

/// The size the policy gives for a file, wherever it names it.
fn size_of(v: &Value, sha: &str) -> Option<u64> {
    match v {
        Value::Object(o) => o
            .get("sha256")
            .and_then(Value::as_str)
            .filter(|s| s.eq_ignore_ascii_case(sha))
            .and_then(|_| o.get("size")?.as_u64())
            .or_else(|| o.values().find_map(|v| size_of(v, sha))),
        Value::Array(a) => a.iter().find_map(|v| size_of(v, sha)),
        _ => None,
    }
}

/// What the round may download and install, for [`crate::progress`]: apps, runtimes, Windows
/// updates, and each driver and firmware by itself, as the store lists them.
pub fn steps(merged: &MergedPolicy) -> Vec<crate::progress::Item> {
    let mut files: std::collections::BTreeMap<(String, String), Vec<String>> = Default::default();
    for (t, id, sha, name) in wanted_by_setting(merged) {
        if !name.ends_with(".icon") {
            files.entry((t, id)).or_default().push(sha);
        }
    }
    let mut out = vec![];
    for m in &merged.settings {
        let (s, v) = (&m.setting, &m.setting.value);
        let Some(shas) = files.get(&(s.setting_type.clone(), s.id.clone())) else {
            continue;
        };
        let mut item = |key: String, name: &str, shas: Vec<&String>| {
            out.push(crate::progress::Item {
                key,
                name: name.chars().take(100).collect(),
                files: shas
                    .into_iter()
                    .map(|sha| (sha.clone(), size_of(v, sha)))
                    .collect(),
            })
        };
        let single = match s.type_name() {
            DRIVERS => Some(("drivers", "update_id", "title", "driver")),
            mdm_core::fwupd::TYPE_NAME => Some(("firmware", "release_id", "name", "firmware")),
            _ => None,
        };
        if let Some((list, id, name, kind)) = single {
            for d in v[list].as_array().into_iter().flatten() {
                let (Some(id), Some(sha)) = (d[id].as_str(), d["sha256"].as_str()) else {
                    continue;
                };
                if let Some(sha) = shas.iter().find(|x| x.eq_ignore_ascii_case(sha)) {
                    let name = d[name].as_str().unwrap_or(id);
                    item(format!("{kind}:{id}"), name, vec![sha]);
                }
            }
            continue;
        }
        let name = match s.type_name() {
            "windows.updates" => mdm_core::store::WINDOWS_UPDATES,
            t if crate::appstore::is_listed(t) || t == mdm_core::runtimes::TYPE_NAME => {
                v["name"].as_str().unwrap_or(&s.id)
            }
            _ => continue,
        };
        item(
            format!("{}#{}", s.type_name(), s.id),
            name,
            shas.iter().collect(),
        );
    }
    out
}

fn wanted(merged: &MergedPolicy) -> BTreeSet<(String, String)> {
    wanted_by_setting(merged)
        .into_iter()
        .map(|(_, _, sha, name)| (sha, name))
        .collect()
}

/// Every cached file a setting needs, with the setting's type and id: `(type, id, sha256, file
/// name)`. The storage job (crate::storage) uses it to tell which files belong to settings that
/// are already carried out.
pub(crate) fn wanted_by_setting(merged: &MergedPolicy) -> Vec<(String, String, String, String)> {
    let mut all = vec![];
    for m in merged
        .settings
        .iter()
        .filter(|m| for_agent(m.setting.type_name()))
    {
        let mut out = vec![];
        // The store shows the icon of each app it lists (small, at most `MAX_ICON`), fetched ahead.
        if crate::appstore::is_listed(m.setting.type_name())
            && m.setting.value["action"] != "remove"
            && crate::cpu::fits_here(&m.setting.value)
            && crate::virtualization::fits_here(m.setting.type_name(), &m.setting.value)
        {
            if let Some(f) = icon_file(&m.setting.value) {
                out.push(f);
            }
        }
        // App store offers are fetched only once someone asks for them (crate::appstore).
        let skip = (crate::appstore::is_offer(m.setting.type_name())
            && m.setting.value.pointer("/mdm/requested") != Some(&Value::Bool(true))
            // Waits for a restart: installed right after it, also without the server.
            && m.setting.value.pointer("/mdm/keep") != Some(&Value::Bool(true))
            // Updates by itself once it is there.
            && m.setting.value["mdm"][crate::appstore::FETCH] != true)
            // Packages for another processor are never installed here, so never downloaded.
            || !crate::cpu::fits_here(&m.setting.value)
            // Nor are runtimes for another release of the OS (`desktop.runtime@1`).
            || (m.setting.type_name() == mdm_core::runtimes::TYPE_NAME
                && !crate::runtimes::fits_here(&m.setting.value))
            // Guest tools of another hypervisor neither.
            || !crate::virtualization::fits_here(m.setting.type_name(), &m.setting.value)
            // Charts and Helm only where a cluster is.
            || (m.setting.type_name() == mdm_core::helm_release::TYPE_NAME
                && !crate::plugins::helm_release::has_cluster())
            // Container images only where the container runs, for its processor: they are large.
            || (m.setting.type_name() == mdm_core::container_update::TYPE_NAME
                && !crate::plugins::container_update::wanted_here(&m.setting.value))
            // Driver packages: only to install, and only where this device has hardware they serve.
            || (m.setting.type_name() == crate::plugins::driver_packages::NAME
                && !crate::plugins::driver_packages::wanted_here(&m.setting.value));
        if !skip {
            // Drivers: only those that fit this PC's hardware (most approved drivers don't).
            if m.setting.type_name() == DRIVERS {
                out.extend(crate::plugins::driver_updates::wanted_files(
                    &m.setting.value,
                ));
            } else if m.setting.type_name() == mdm_core::fwupd::TYPE_NAME {
                out.extend(crate::plugins::firmware_updates::wanted_files(
                    &m.setting.value,
                ));
            } else {
                if let Some(f) = setting_file(m.setting.type_name(), &m.setting.value) {
                    out.push(f);
                }
                // What the app needs and this device lacks (docs/design/app-dependencies.md).
                let parts = components::of(&m.setting.value);
                out.extend(
                    parts
                        .iter()
                        .filter(|c| components::wanted(c))
                        .chain(package_set::lacking(&m.setting.value))
                        .filter_map(file_name),
                );
                // Kiosk apps carry their package inside the setting (`apps[].package`).
                for pkg in m.setting.value["apps"].as_array().into_iter().flatten() {
                    if let Some(f) = file_name(&pkg["package"]) {
                        out.push(f);
                    }
                }
                if m.setting.type_name() == mdm_core::helm_release::TYPE_NAME {
                    // Helm for this processor only: it is large.
                    out.extend(
                        crate::plugins::helm_release::wanted_program(&m.setting.value)
                            .and_then(file_entry),
                    );
                } else {
                    listed_files(&m.setting.value, &mut out);
                }
            }
        }
        all.extend(out.into_iter().map(|(sha, name)| {
            (
                m.setting.setting_type.clone(),
                m.setting.id.clone(),
                sha,
                name,
            )
        }));
    }
    all
}

/// Set `local_path` on every cached `{sha256, name}` entry of `files` arrays.
fn attach_listed(state_dir: &Path, value: &mut Value) {
    match value {
        Value::Object(o) => {
            let mark = |f: &mut Value| {
                if let (Some((_, name)), Some(obj)) = (file_entry(f), f.as_object_mut()) {
                    let file = dir(state_dir).join(name);
                    if file.exists() {
                        obj.insert(
                            "local_path".into(),
                            Value::String(file.to_string_lossy().into_owned()),
                        );
                    }
                }
            };
            for list in LIST_KEYS {
                if let Some(Value::Array(files)) = o.get_mut(*list) {
                    files.iter_mut().for_each(&mark);
                }
            }
            for (k, v) in o.iter_mut() {
                if IMAGE_KEYS.contains(&k.as_str()) && v.is_object() {
                    mark(v);
                } else if !LIST_KEYS.contains(&k.as_str()) {
                    attach_listed(state_dir, v);
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|v| attach_listed(state_dir, v)),
        _ => {}
    }
}

/// Settings of this agent's namespaces (`desktop.`, `windows.`, `linux.`, `freebsd.`), not Android's.
fn for_agent(type_name: &str) -> bool {
    ["desktop.", "windows.", "linux.", "freebsd."]
        .iter()
        .any(|p| type_name.starts_with(p))
}

/// Largest icon the store fetches.
pub const MAX_ICON: u64 = 512 * 1024;

/// An offer's icon in the cache: (sha256, `<sha256>.icon`), when its size is known and small.
fn icon_file(v: &Value) -> Option<(String, String)> {
    let (sha, _) = crate::appstore::icon_of(v)?;
    let size = v.pointer("/mdm/icon/size").and_then(Value::as_u64)?;
    (size > 0 && size <= MAX_ICON).then(|| (sha.clone(), format!("{sha}.icon")))
}

/// A cached icon's bytes (`icon_file`).
pub fn read_cached(state_dir: &Path, sha: &str) -> Option<Vec<u8>> {
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let f = dir(state_dir).join(format!("{sha}.icon"));
    let md = std::fs::metadata(&f).ok()?;
    if md.len() > MAX_ICON {
        return None;
    }
    std::fs::read(f).ok()
}

/// A cached policy image (`{sha256, name}` under an [`IMAGE_KEYS`] key, kept as
/// `<sha256>.<extension>`), when it is there and at most `max` bytes.
pub fn read_image(state_dir: &Path, image: &Value, max: u64) -> Option<Vec<u8>> {
    let (_, name) = file_entry(image)?;
    let f = dir(state_dir).join(name);
    if std::fs::metadata(&f).ok()?.len() > max {
        return None;
    }
    std::fs::read(f).ok()
}

pub fn dir(state_dir: &Path) -> PathBuf {
    state_dir.join("content")
}

/// The branch edges to try before the server (`mdm.content_sources@1`, docs/design/
/// network-edge-and-staging-sites.md): http or https addresses, in order, at most 20. An agent
/// without the setting (or an older one) uses the server only.
pub fn sources(merged: &MergedPolicy) -> Vec<String> {
    merged
        .settings
        .iter()
        .find(|m| m.setting.type_name() == "mdm.content_sources")
        .and_then(|m| m.setting.value["sources"].as_array().cloned())
        .unwrap_or_default()
        .iter()
        .filter_map(|s| s["url"].as_str())
        .map(|u| u.trim().trim_end_matches('/').to_string())
        .filter(|u| {
            (u.starts_with("http://") || u.starts_with("https://"))
                && !u.contains(['@', '?', '#', ' '])
                && u.len() <= 300
        })
        .take(20)
        .collect()
}

/// What went wrong with a download from an edge, as reported to the server
/// (`POST /device/v1/edge-reports`): a hash mismatch (the edge served other bytes than the signed
/// policy names: tampering or a failing disk), no connection, or an HTTP error.
fn edge_failure(err: &anyhow::Error) -> &'static str {
    let text = format!("{err:#}");
    if text.contains("hash mismatch") {
        "hash_mismatch"
    } else if text.contains("cannot reach") {
        "unreachable"
    } else {
        "http_error"
    }
}

/// Download what is missing: from the site's edges first, then the server. An edge that served a
/// file with the wrong hash isn't asked again this round. What went wrong with edges is reported
/// to the server at the end (an older server answers 404, and the reports are dropped). A failed
/// download is retried next round. A file that may wait ([`may_wait`]) is asked of the server as
/// such; once the server says its group is full, the other such files wait too, and the ones that
/// can't are still fetched.
pub async fn fetch(client: &Client, state_dir: &Path, merged: &MergedPolicy) -> Fetched {
    let mut problems = vec![];
    let patient = may_wait(merged);
    let mut waits = Waits::load(state_dir);
    let mut busy: Option<u64> = None;
    let mut waiting = BTreeSet::new();
    let now = chrono::Utc::now().timestamp();
    let edges = sources(merged);
    let mut bad: std::collections::HashSet<String> = Default::default();
    let mut reports = vec![];
    // Installers the storage job deleted for space while their app was installed are fetched
    // again only once a setting needs them (crate::storage).
    let evicted = crate::storage::evicted(state_dir);
    let missing: Vec<_> = in_order(merged)
        .into_iter()
        .filter(|(_, name)| !dir(state_dir).join(name).exists() && !evicted.contains(name))
        .collect();
    crate::progress::missing(missing.iter().map(|(sha, _)| sha.clone()));
    for (sha, name) in missing {
        let file = dir(state_dir).join(&name);
        let mut done = false;
        for e in &edges {
            if bad.contains(e) {
                continue;
            }
            match fetch_one(&client.at(e), &file, &sha, false).await {
                Ok(()) => {
                    done = true;
                    break;
                }
                Err(err) => {
                    let kind = edge_failure(&err);
                    tracing::info!(edge = %e, %sha, kind, "edge download failed, trying the next source: {err:#}");
                    if kind == "hash_mismatch" {
                        bad.insert(e.clone());
                    }
                    if reports.len() < 50 {
                        reports.push(serde_json::json!({
                            "url": e, "kind": kind, "sha256": sha,
                            "detail": format!("{err:#}").chars().take(200).collect::<String>(),
                        }));
                    }
                }
            }
        }
        if done {
            continue;
        }
        let scheduled = patient.contains(&sha) && !waits.overdue(&sha, now);
        if scheduled && busy.is_some() {
            waits.wait(&sha, now);
            waiting.insert(sha);
            continue;
        }
        match fetch_one(client, &file, &sha, scheduled).await {
            Ok(()) => waits.done(&sha),
            Err(e) => match crate::net::busy_in(&e).filter(|_| scheduled) {
                Some(b) => {
                    busy = Some(b.secs);
                    waits.wait(&sha, now);
                    waiting.insert(sha);
                }
                None => problems.push(format!("content {sha}: {e:#}")),
            },
        }
    }
    waits.save(state_dir, &waiting);
    if !reports.is_empty() {
        match client
            .post(
                "/device/v1/edge-reports",
                &serde_json::json!({ "reports": reports }),
            )
            .await
        {
            Ok(r) if r.status.is_success() => {}
            Ok(r) => tracing::info!(status = %r.status, "the server doesn't take edge reports"),
            Err(e) => tracing::info!("edge reports not sent: {e:#}"),
        }
    }
    if let Some(secs) = busy {
        tracing::info!(
            files = waiting.len(),
            secs,
            "waiting for a turn to download"
        );
    }
    Fetched {
        problems,
        waiting,
        retry_after: busy,
    }
}

/// What a round of downloads left.
#[derive(Debug, Default)]
pub struct Fetched {
    /// To report.
    pub problems: Vec<String>,
    /// Files (SHA-256) the server told to wait for their turn (contract §37.1).
    pub waiting: BTreeSet<String>,
    /// How long it said to wait.
    pub retry_after: Option<u64>,
}

/// An image or other listed file below this never waits: it is gone in a moment.
const SMALL: u64 = 5 << 20;

/// The files (SHA-256) the server may tell to wait: packages the policy brings by itself. Never
/// one a person asked for in the app store, one the policy calls critical, Windows updates and
/// their catalog, icons, or files that are small or of unknown size. A file two settings want
/// waits only when both may.
fn may_wait(merged: &MergedPolicy) -> BTreeSet<String> {
    let (mut yes, mut no) = (BTreeSet::new(), BTreeSet::new());
    for (type_name, id, sha, _) in wanted_by_setting(merged) {
        let found = merged
            .settings
            .iter()
            .find(|m| m.setting.setting_type == type_name && m.setting.id == id);
        let patient = found.is_some_and(|m| {
            let v = &m.setting.value;
            let flag = |k: &str| v.pointer(k) == Some(&Value::Bool(true));
            !flag("/mdm/critical")
                && !flag("/mdm/requested")
                && m.setting.type_name() != "windows.updates"
                && !is_requested_driver(v, &sha)
                && !is_small(v, &sha)
        });
        if patient { &mut yes } else { &mut no }.insert(sha);
    }
    yes.difference(&no).cloned().collect()
}

/// An optional driver someone asked for (`drivers[]` entries are marked on their own).
fn is_requested_driver(v: &Value, sha: &str) -> bool {
    v["drivers"].as_array().into_iter().flatten().any(|d| {
        d["requested"] == true
            && d["sha256"]
                .as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case(sha))
    })
}

/// Whether `sha` is an icon, image or listed file of `v` that isn't known to be large. Packages
/// (`mdm.sha256`, components, drivers) are neither.
fn is_small(v: &Value, sha: &str) -> bool {
    fn size_in(v: &Value, sha: &str) -> Option<u64> {
        let entry = |f: &Value| {
            file_entry(f)
                .filter(|(s, _)| s == sha)
                .map(|_| f["size"].as_u64().unwrap_or(0))
        };
        match v {
            Value::Object(o) => o.iter().find_map(|(k, v)| {
                if LIST_KEYS.contains(&k.as_str()) {
                    v.as_array().into_iter().flatten().find_map(entry)
                } else if IMAGE_KEYS.contains(&k.as_str()) && v.is_object() {
                    entry(v)
                } else {
                    size_in(v, sha)
                }
            }),
            Value::Array(a) => a.iter().find_map(|v| size_in(v, sha)),
            _ => None,
        }
    }
    let icon = crate::appstore::icon_of(v).is_some_and(|(s, _)| s == sha);
    icon || size_in(v, sha).is_some_and(|n| n < SMALL)
}

/// After this long a file stops waiting its turn and is asked for as one that can't wait, so no
/// device waits for ever.
const LONGEST_WAIT_SECS: i64 = 6 * 3600;

/// Since when each file waits (`content-waits.json`: SHA-256 -> Unix time).
#[derive(Default)]
struct Waits(std::collections::BTreeMap<String, i64>);

impl Waits {
    fn path(state_dir: &Path) -> PathBuf {
        state_dir.join("content-waits.json")
    }
    fn load(state_dir: &Path) -> Waits {
        Waits(
            std::fs::read(Self::path(state_dir))
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default(),
        )
    }
    fn wait(&mut self, sha: &str, now: i64) {
        let since = self.0.entry(sha.to_string()).or_insert(now);
        // A clock that was set back doesn't make the wait start in the future.
        *since = (*since).min(now);
    }
    fn overdue(&self, sha: &str, now: i64) -> bool {
        self.0
            .get(sha)
            .is_some_and(|since| now - since >= LONGEST_WAIT_SECS)
    }
    fn done(&mut self, sha: &str) {
        self.0.remove(sha);
    }
    /// Keep the files that wait, and those overdue whose download failed, for the next round.
    fn save(mut self, state_dir: &Path, waiting: &BTreeSet<String>) {
        let now = chrono::Utc::now().timestamp();
        let overdue: Vec<String> = self
            .0
            .keys()
            .filter(|s| self.overdue(s, now))
            .cloned()
            .collect();
        self.0
            .retain(|s, _| waiting.contains(s) || overdue.contains(s));
        let path = Self::path(state_dir);
        if self.0.is_empty() {
            let _ = std::fs::remove_file(path);
        } else if let Ok(b) = serde_json::to_vec(&self.0) {
            if let Err(e) = std::fs::write(&path, b) {
                tracing::warn!("download waits not saved: {e}");
            }
        }
    }
}

/// What such a setting reports; crate::appstore knows the wait by it.
pub(crate) const ITS_TURN: &str = "waiting for its turn to download";

/// A setting whose package waits for its turn is `pending` and says so, whatever its plugin makes
/// of the missing file (some report a package that isn't there as failed).
pub fn say_waiting(
    reports: &mut [mdm_core::api::SettingReport],
    merged: &MergedPolicy,
    waiting: &BTreeSet<String>,
) {
    use mdm_core::policy::SettingState;
    if waiting.is_empty() {
        return;
    }
    let wanted = wanted_by_setting(merged);
    for r in reports {
        let held = wanted
            .iter()
            .any(|(t, id, sha, _)| *t == r.setting_type && *id == r.id && waiting.contains(sha));
        let no_file = r
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("to download") || d.starts_with("downloading "));
        if held && no_file && matches!(r.state, SettingState::Failed | SettingState::Pending) {
            r.state = SettingState::Pending;
            r.detail = Some(ITS_TURN.into());
        }
    }
}

/// Download one blob by SHA-256 into `file` (written to a `.part` file and renamed only when the
/// hash matches): script bodies (crate::scripts) keep their own folder.
pub(crate) async fn download(client: &Client, file: &Path, sha: &str) -> Result<()> {
    let r = fetch_one(client, file, sha, false).await;
    crate::progress::clear(sha);
    r
}

async fn fetch_one(client: &Client, file: &Path, sha: &str, may_wait: bool) -> Result<()> {
    let r = fetch_body(client, file, sha, may_wait).await;
    if r.is_err() {
        crate::progress::failed(sha);
    }
    r
}

async fn fetch_body(client: &Client, file: &Path, sha: &str, may_wait: bool) -> Result<()> {
    use mdm_core::local::InstallPhase;
    // Written to `<file>.part` as it arrives and hashed on the way; only a file whose hash matches
    // becomes `<file>` (packages can be larger than memory should hold).
    let part = file.with_extension("part");
    let mut out = crate::state::create_private(&part)?;
    // At most about once a second, as PLAN.md "Progress and notifications on devices" asks.
    let mut last = std::time::Instant::now() - std::time::Duration::from_secs(2);
    let got = client
        .download_to(
            &format!("/device/v1/content/{sha}"),
            MAX_BYTES,
            may_wait,
            &mut out,
            |done, total| {
                if last.elapsed() >= std::time::Duration::from_millis(500) || Some(done) == total {
                    last = std::time::Instant::now();
                    crate::progress::set(sha, InstallPhase::Downloading, done, total);
                }
            },
        )
        .await;
    drop(out);
    let (got, size) = match got {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_file(&part);
            return Err(e);
        }
    };
    crate::progress::set(sha, InstallPhase::Verifying, size, Some(size));
    if got != sha {
        let _ = std::fs::remove_file(&part);
        bail!("hash mismatch (got {got}); not kept");
    }
    std::fs::rename(&part, file).context("saving the package")?;
    crate::progress::set(sha, InstallPhase::Ready, size, Some(size));
    tracing::info!(sha256 = sha, bytes = size, "package downloaded");
    Ok(())
}

/// Point each setting at its cached file (online and offline rounds alike).
pub fn attach(state_dir: &Path, merged: &mut MergedPolicy) {
    for m in merged.settings.iter_mut() {
        if !for_agent(m.setting.type_name()) {
            continue;
        }
        if m.setting.type_name() == DRIVERS {
            crate::plugins::driver_updates::attach(&dir(state_dir), &mut m.setting.value);
            continue;
        }
        if m.setting.type_name() == mdm_core::fwupd::TYPE_NAME {
            crate::plugins::firmware_updates::attach(&dir(state_dir), &mut m.setting.value);
            continue;
        }
        attach_listed(state_dir, &mut m.setting.value);
        if let Some(apps) = m
            .setting
            .value
            .get_mut("apps")
            .and_then(Value::as_array_mut)
        {
            for app in apps.iter_mut() {
                let Some(pkg) = app.get_mut("package") else {
                    continue;
                };
                let Some((_, name)) = file_name(pkg) else {
                    continue;
                };
                let file = dir(state_dir).join(&name);
                if let (true, Some(o)) = (
                    file.exists(),
                    pkg.get_mut("mdm").and_then(Value::as_object_mut),
                ) {
                    o.insert(
                        "local_path".into(),
                        Value::String(file.to_string_lossy().into_owned()),
                    );
                }
            }
        }
        for list in ["/mdm/components", "/mdm/lacking"] {
            let parts = m.setting.value.pointer_mut(list);
            for c in parts.and_then(Value::as_array_mut).into_iter().flatten() {
                let Some(file) = file_name(c).map(|(_, n)| dir(state_dir).join(n)) else {
                    continue;
                };
                if let (true, Some(Value::Object(o))) = (file.exists(), c.get_mut("mdm")) {
                    o.insert(
                        "local_path".into(),
                        Value::String(file.to_string_lossy().into_owned()),
                    );
                }
            }
        }
        let Some((_, name)) = setting_file(m.setting.type_name(), &m.setting.value) else {
            continue;
        };
        let file = dir(state_dir).join(&name);
        if file.exists() {
            if let Some(o) = m
                .setting
                .value
                .get_mut("mdm")
                .and_then(Value::as_object_mut)
            {
                o.insert(
                    "local_path".into(),
                    Value::String(file.to_string_lossy().into_owned()),
                );
            }
        }
    }
}

/// Remove cached packages no setting references.
pub fn prune(state_dir: &Path, merged: &MergedPolicy) {
    let keep: BTreeSet<String> = wanted(merged).into_iter().map(|(_, n)| n).collect();
    let Ok(rd) = std::fs::read_dir(dir(state_dir)) else {
        return;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if !keep.contains(&name) {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mdm_core::policy::{MergedSetting, Setting};
    use serde_json::json;

    fn merged(values: &[(&str, Value)]) -> MergedPolicy {
        MergedPolicy {
            settings: values
                .iter()
                .map(|(t, v)| MergedSetting {
                    setting: serde_json::from_value::<Setting>(json!({"type": t, "value": v}))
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
    fn edge_failures_are_classified() {
        assert_eq!(
            edge_failure(&anyhow::anyhow!("hash mismatch (got 00); not kept")),
            "hash_mismatch"
        );
        assert_eq!(
            edge_failure(&anyhow::anyhow!("cannot reach http://e1:8081")),
            "unreachable"
        );
        assert_eq!(
            edge_failure(&anyhow::anyhow!(
                "server answered 503 Service Unavailable: x"
            )),
            "http_error"
        );
    }

    /// A stand-in for an edge or the server: serves `body` for every content path, counting calls.
    async fn serve(body: Vec<u8>) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        let app = axum::Router::new().route(
            "/device/v1/content/{sha}",
            axum::routing::get(move || {
                let body = body.clone();
                let h = h.clone();
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    body
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (format!("http://{addr}"), hits)
    }

    /// A server with one turn that is taken: `503 busy` for requests that may wait. Records each
    /// request's file and header.
    async fn serve_full(bodies: Vec<Vec<u8>>) -> (String, Asked) {
        use axum::response::IntoResponse;
        use sha2::Digest;
        let asked: Asked = Default::default();
        let log = asked.clone();
        let app = axum::Router::new().route(
            "/device/v1/content/{sha}",
            axum::routing::get(
                move |axum::extract::Path(sha): axum::extract::Path<String>,
                      h: axum::http::HeaderMap| {
                    let (bodies, log) = (bodies.clone(), log.clone());
                    async move {
                        let waits = h.get("mdm-download").is_some_and(|v| v == "scheduled");
                        log.lock().unwrap().push((sha.clone(), waits));
                        if waits {
                            return (
                                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                                [("retry-after", "130")],
                                r#"{"error":{"code":"busy","message":"busy"}}"#,
                            )
                                .into_response();
                        }
                        bodies
                            .iter()
                            .find(|b| hex::encode(sha2::Sha256::digest(b)) == sha)
                            .cloned()
                            .unwrap_or_default()
                            .into_response()
                    }
                },
            ),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (format!("http://{addr}"), asked)
    }
    type Asked = std::sync::Arc<std::sync::Mutex<Vec<(String, bool)>>>;

    fn sha_of(b: &[u8]) -> String {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(b))
    }

    #[tokio::test]
    async fn packages_wait_their_turn_and_urgent_ones_do_not() {
        crate::net::install_crypto();
        let files: Vec<Vec<u8>> = (0..4u8).map(|n| vec![n; 10]).collect();
        let shas: Vec<String> = files.iter().map(|f| sha_of(f)).collect();
        let (server, asked) = serve_full(files).await;
        let client = Client::new(&server, None, Some("device-credential".into())).unwrap();
        let d = std::env::temp_dir().join(format!("mdm-content-wait-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir(&d)).unwrap();
        let app = |n: usize, more: Value| {
            let mut mdm = json!({"sha256": shas[n], "size": 10});
            for (k, v) in more.as_object().unwrap() {
                mdm[k] = v.clone();
            }
            json!({"name": format!("a{n}"), "action": "install", "mdm": mdm})
        };
        let mut m = merged(&[
            ("desktop.applications@1", app(0, json!({}))),
            ("desktop.applications@1", app(1, json!({}))),
            ("desktop.applications@1", app(2, json!({"critical": true}))),
            ("desktop.store_app@1", app(3, json!({"requested": true}))),
        ]);
        for (i, s) in m.settings.iter_mut().enumerate() {
            s.setting.id = format!("app{i}");
        }

        let f = fetch(&client, &d, &m).await;
        assert!(f.problems.is_empty(), "waiting is no problem: {f:?}");
        assert_eq!(f.retry_after, Some(130));
        assert_eq!(
            f.waiting,
            BTreeSet::from([shas[0].clone(), shas[1].clone()])
        );
        assert!(!dir(&d).join(&shas[0]).exists() && dir(&d).join(&shas[2]).exists());
        assert!(dir(&d).join(&shas[3]).exists());
        {
            let mut a = asked.lock().unwrap();
            // Once told to wait, the round doesn't ask for the other patient file.
            assert_eq!(a.iter().filter(|(_, w)| *w).count(), 1);
            assert!(a.contains(&(shas[2].clone(), false)) && a.contains(&(shas[3].clone(), false)));
            a.clear();
        }

        // The settings say so instead of failing; others are left alone.
        let report = |id: &str, state, detail: &str| mdm_core::api::SettingReport {
            setting_type: "desktop.applications@1".into(),
            id: id.into(),
            scope: Default::default(),
            state,
            detail: Some(detail.into()),
        };
        use mdm_core::policy::SettingState::{Failed, Pending};
        let mut r = [
            report("app0", Failed, "waiting for the package to download"),
            report("app1", Failed, "the installer is damaged"),
            report("app2", Failed, "waiting for the package to download"),
        ];
        say_waiting(&mut r, &m, &f.waiting);
        assert_eq!(r[0].state, Pending);
        assert_eq!(
            r[0].detail.as_deref(),
            Some("waiting for its turn to download")
        );
        assert_eq!((r[1].state, r[2].state), (Failed, Failed));

        // Six hours later the first one asks as a request that can't wait.
        let path = d.join("content-waits.json");
        let mut since: std::collections::BTreeMap<String, i64> =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(since.len(), 2);
        *since.get_mut(&shas[0]).unwrap() -= LONGEST_WAIT_SECS;
        std::fs::write(&path, serde_json::to_vec(&since).unwrap()).unwrap();
        let f = fetch(&client, &d, &m).await;
        assert!(asked.lock().unwrap().contains(&(shas[0].clone(), false)));
        assert!(dir(&d).join(&shas[0]).exists());
        assert_eq!(f.waiting, BTreeSet::from([shas[1].clone()]));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn what_may_wait() {
        let sha = |n: u8| format!("{n:02x}").repeat(32);
        let m = merged(&[
            ("desktop.runtime@1", json!({"mdm": {"sha256": sha(1)}})),
            (
                "windows.updates@1",
                json!({"mdm": {"sha256": sha(2)}, "install": [
                    {"files": [{"name": "a.cab", "sha256": sha(3), "size": 900_000_000u64}]}]}),
            ),
            (
                "desktop.branding@1",
                json!({"wallpaper": {"image": {"sha256": sha(4), "name": "a.png", "size": 200_000}},
                       "images_archive": {"sha256": sha(5), "name": "b.zip", "size": 50_000_000}}),
            ),
        ]);
        let waits = may_wait(&m);
        assert!(!waits.contains(&sha(2)) && !waits.contains(&sha(3)) && !waits.contains(&sha(4)));
        assert!(waits.contains(&sha(5)), "{waits:?}");
    }

    #[tokio::test]
    async fn content_comes_from_the_edges_first_then_the_server() {
        crate::net::install_crypto();
        use sha2::Digest;
        use std::sync::atomic::Ordering;
        let good = b"package bytes".to_vec();
        let sha = hex::encode(sha2::Sha256::digest(&good));
        let (bad_edge, bad_hits) = serve(b"tampered".to_vec()).await;
        let (edge, edge_hits) = serve(good.clone()).await;
        let (server, server_hits) = serve(good.clone()).await;
        // The server also takes edge reports (a separate stand-in that records them).
        let got = std::sync::Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
        let g = got.clone();
        let reports_app = axum::Router::new().route(
            "/device/v1/edge-reports",
            axum::routing::post(move |axum::Json(v): axum::Json<serde_json::Value>| {
                let g = g.clone();
                async move {
                    g.lock().unwrap().push(v);
                    axum::Json(serde_json::json!({"recorded": 1}))
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reports_server = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, reports_app).await.unwrap() });
        let d = std::env::temp_dir().join(format!("mdm-content-src-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir(&d)).unwrap();
        let client = Client::new(&server, None, Some("device-credential".into())).unwrap();

        // A broken edge (wrong bytes) is skipped; the next edge serves it; the server isn't asked.
        let m = merged(&[
            (
                "desktop.applications@1",
                json!({"files": [{"sha256": sha, "name": "x.deb"}]}),
            ),
            (
                "mdm.content_sources@1",
                json!({"sources": [{"url": bad_edge}, {"url": edge}]}),
            ),
        ]);
        assert_eq!(sources(&m).len(), 2);
        assert!(fetch(&client, &d, &m).await.problems.is_empty());
        assert_eq!(
            std::fs::read(dir(&d).join(format!("{sha}.deb"))).unwrap(),
            good
        );
        assert_eq!(bad_hits.load(Ordering::SeqCst), 1);
        assert_eq!(edge_hits.load(Ordering::SeqCst), 1);
        assert_eq!(server_hits.load(Ordering::SeqCst), 0);
        // The broken edge is reported (to a server that takes reports).
        std::fs::remove_file(dir(&d).join(format!("{sha}.deb"))).unwrap();
        let reporting = Client::new(&reports_server, None, None).unwrap();
        let m2 = merged(&[
            (
                "desktop.applications@1",
                json!({"files": [{"sha256": sha, "name": "x.deb"}]}),
            ),
            (
                "mdm.content_sources@1",
                json!({"sources": [{"url": bad_edge}, {"url": edge}]}),
            ),
        ]);
        assert!(fetch(&reporting, &d, &m2).await.problems.is_empty());
        let sent = got.lock().unwrap().clone();
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(sent[0]["reports"][0]["kind"], "hash_mismatch");
        assert_eq!(sent[0]["reports"][0]["url"], bad_edge.as_str());
        assert_eq!(sent[0]["reports"][0]["sha256"], sha.as_str());

        // No edge answers: the server.
        std::fs::remove_file(dir(&d).join(format!("{sha}.deb"))).unwrap();
        let m = merged(&[
            (
                "desktop.applications@1",
                json!({"files": [{"sha256": sha, "name": "x.deb"}]}),
            ),
            (
                "mdm.content_sources@1",
                json!({"sources": [{"url": "http://127.0.0.1:9"}, {"url": "ftp://nope"}]}),
            ),
        ]);
        assert_eq!(
            sources(&m),
            ["http://127.0.0.1:9"],
            "only http(s) addresses"
        );
        assert!(fetch(&client, &d, &m).await.problems.is_empty());
        assert_eq!(server_hits.load(Ordering::SeqCst), 1);
        // Without the setting: the server only.
        assert!(sources(&merged(&[])).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn attaches_cached_files_and_prunes_the_rest() {
        let d = std::env::temp_dir().join(format!("mdm-content-{}", uuid::Uuid::new_v4()));
        let sha = "a".repeat(64);
        std::fs::create_dir_all(dir(&d)).unwrap();
        std::fs::write(dir(&d).join(format!("{sha}.deb")), b"x").unwrap();
        std::fs::write(dir(&d).join("b".repeat(64)), b"old").unwrap();
        let mut m = merged(&[
            (
                "desktop.applications@1",
                json!({"name": "A", "format": "deb", "mdm": {"sha256": sha}}),
            ),
            (
                "desktop.applications@1",
                json!({"name": "B", "mdm": {"sha256": "c".repeat(64)}}),
            ),
            ("android.applications@1", json!({"mdm": {"sha256": sha}})),
        ]);
        attach(&d, &mut m);
        assert!(m.settings[0].setting.value["mdm"]["local_path"]
            .as_str()
            .unwrap()
            .ends_with(&format!("{sha}.deb")));
        assert!(
            m.settings[1].setting.value["mdm"]
                .get("local_path")
                .is_none(),
            "not downloaded"
        );
        assert!(
            m.settings[2].setting.value["mdm"]
                .get("local_path")
                .is_none(),
            "not desktop"
        );
        prune(&d, &m);
        assert!(dir(&d).join(format!("{sha}.deb")).exists());
        // Multi-file settings: every listed file is wanted, cached with its extension.
        let mut multi = merged(&[(
            "windows.updates@1",
            json!({"mdm": {"sha256": "b".repeat(64)}, "install": [{"update_id": "u", "files": [
                {"sha256": sha, "name": "windows11.0-kb1-x64.CAB"},
                {"sha256": "c".repeat(64), "name": "other.msu"}]}]}),
        )]);
        let w: Vec<String> = wanted(&multi).into_iter().map(|(_, n)| n).collect();
        assert!(
            w.contains(&format!("{sha}.cab")) && w.contains(&format!("{}.msu", "c".repeat(64)))
        );
        std::fs::write(dir(&d).join(format!("{sha}.cab")), b"x").unwrap();
        attach(&d, &mut multi);
        let f = &multi.settings[0].setting.value["install"][0]["files"];
        assert!(f[0]["local_path"].as_str().unwrap().ends_with(".cab"));
        assert!(f[1].get("local_path").is_none());
        assert!(!dir(&d).join("b".repeat(64)).exists());
        // Images under `image`/`logo` keys (desktop.branding@1).
        let mut brand = merged(&[(
            "desktop.branding@1",
            json!({"wallpaper": {"image": {"sha256": sha, "name": "Wall.PNG"}},
                   "about": {"logo": {"sha256": "d".repeat(64), "name": "logo.bmp"}}}),
        )]);
        let w: Vec<String> = wanted(&brand).into_iter().map(|(_, n)| n).collect();
        assert!(
            w.contains(&format!("{sha}.png")) && w.contains(&format!("{}.bmp", "d".repeat(64)))
        );
        std::fs::write(dir(&d).join(format!("{sha}.png")), b"x").unwrap();
        attach(&d, &mut brand);
        let v = &brand.settings[0].setting.value;
        assert!(v["wallpaper"]["image"]["local_path"]
            .as_str()
            .unwrap()
            .ends_with(".png"));
        assert!(v["about"]["logo"].get("local_path").is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn freebsd_packages_are_fetched_as_pkg_files() {
        assert!(for_agent("freebsd.pkg_package"));
        assert!(!for_agent("android.applications"));
        let sha = "d".repeat(64);
        let v = json!({"name": "tree", "mdm": {"sha256": sha}});
        assert_eq!(
            setting_file(crate::plugins::applications::PKG_TYPE, &v),
            Some((sha.clone(), format!("{sha}.pkg")))
        );
    }

    #[test]
    fn web_app_icon_sets_are_cached_by_format() {
        let sha = "c".repeat(64);
        let v = json!({"install_type": "required", "mdm": {"icons": [
            {"sha256": sha, "size": 9, "px": 256, "format": "ico", "purpose": "any"},
            {"sha256": "not-a-hash", "size": 9, "px": 16, "format": "png", "purpose": "any"}
        ]}});
        let mut out = vec![];
        listed_files(&v, &mut out);
        assert_eq!(out, vec![(sha.clone(), format!("{sha}.ico"))]);
        let dir = std::env::temp_dir().join(format!("mdm-content-icons-{}", std::process::id()));
        std::fs::create_dir_all(super::dir(&dir)).unwrap();
        std::fs::write(super::dir(&dir).join(format!("{sha}.ico")), b"ico").unwrap();
        let mut v2 = v.clone();
        attach_listed(&dir, &mut v2);
        assert!(v2
            .pointer("/mdm/icons/0/local_path")
            .and_then(Value::as_str)
            .unwrap()
            .ends_with(".ico"));
        assert!(v2.pointer("/mdm/icons/1/local_path").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
