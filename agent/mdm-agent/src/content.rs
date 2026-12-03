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
    file_name(value)
}

/// Keys whose value is one `{sha256, name}` image (`desktop.branding@1`: `wallpaper.image`,
/// `about.logo`, …), cached like a listed file.
const IMAGE_KEYS: &[&str] = &["image", "logo"];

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

fn wanted(merged: &MergedPolicy) -> BTreeSet<(String, String)> {
    let mut out = vec![];
    for m in merged
        .settings
        .iter()
        .filter(|m| for_agent(m.setting.type_name()))
    {
        // The store shows each offer's icon (small, at most `MAX_ICON`), fetched ahead.
        if crate::appstore::is_offer(m.setting.type_name())
            && crate::cpu::fits_here(&m.setting.value)
        {
            if let Some(f) = icon_file(&m.setting.value) {
                out.push(f);
            }
        }
        // App store offers are fetched only once someone asks for them (crate::appstore).
        if crate::appstore::is_offer(m.setting.type_name())
            && m.setting.value.pointer("/mdm/requested") != Some(&Value::Bool(true))
        {
            continue;
        }
        // Packages for another processor are never installed here, so never downloaded.
        if !crate::cpu::fits_here(&m.setting.value) {
            continue;
        }
        // Drivers: only those that fit this PC's hardware (most approved drivers don't).
        if m.setting.type_name() == DRIVERS {
            out.extend(crate::plugins::driver_updates::wanted_files(
                &m.setting.value,
            ));
            continue;
        }
        if let Some(f) = setting_file(m.setting.type_name(), &m.setting.value) {
            out.push(f);
        }
        // Kiosk apps carry their package inside the setting (`apps[].package`).
        for pkg in m.setting.value["apps"].as_array().into_iter().flatten() {
            if let Some(f) = file_name(&pkg["package"]) {
                out.push(f);
            }
        }
        listed_files(&m.setting.value, &mut out);
    }
    out.into_iter().collect()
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

/// Settings of this agent's namespaces (`desktop.`, `windows.`, `linux.`), not Android's.
fn for_agent(type_name: &str) -> bool {
    ["desktop.", "windows.", "linux."]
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

pub fn dir(state_dir: &Path) -> PathBuf {
    state_dir.join("content")
}

/// Download what is missing. Returns problems to report; a failed download is retried next round.
pub async fn fetch(client: &Client, state_dir: &Path, merged: &MergedPolicy) -> Vec<String> {
    let mut problems = vec![];
    for (sha, name) in wanted(merged) {
        let file = dir(state_dir).join(&name);
        if file.exists() {
            continue;
        }
        if let Err(e) = fetch_one(client, &file, &sha).await {
            problems.push(format!("content {sha}: {e:#}"));
        }
    }
    problems
}

async fn fetch_one(client: &Client, file: &Path, sha: &str) -> Result<()> {
    let r = fetch_body(client, file, sha).await;
    // Done or failed: the installer (or the next round) takes over from here.
    crate::progress::clear(sha);
    r
}

async fn fetch_body(client: &Client, file: &Path, sha: &str) -> Result<()> {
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
