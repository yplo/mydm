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
    if type_name == crate::plugins::applications::PKG_TYPE {
        return file_name(value).map(|(sha, _)| (sha.clone(), format!("{sha}.pkg")));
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
        // The store shows each offer's icon (small, at most `MAX_ICON`), fetched ahead.
        if crate::appstore::is_offer(m.setting.type_name())
            && crate::cpu::fits_here(&m.setting.value)
        {
            if let Some(f) = icon_file(&m.setting.value) {
                out.push(f);
            }
        }
        // App store offers are fetched only once someone asks for them (crate::appstore).
        let skip = (crate::appstore::is_offer(m.setting.type_name())
            && m.setting.value.pointer("/mdm/requested") != Some(&Value::Bool(true)))
            // Packages for another processor are never installed here, so never downloaded.
            || !crate::cpu::fits_here(&m.setting.value)
            // Nor are runtimes for another release of the OS (`desktop.runtime@1`).
            || (m.setting.type_name() == mdm_core::runtimes::TYPE_NAME
                && !crate::runtimes::fits_here(&m.setting.value))
            // Guest tools of another hypervisor neither.
            || !crate::virtualization::fits_here(m.setting.type_name(), &m.setting.value);
        if !skip {
            // Drivers: only those that fit this PC's hardware (most approved drivers don't).
            if m.setting.type_name() == DRIVERS {
                out.extend(crate::plugins::driver_updates::wanted_files(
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
                listed_files(&m.setting.value, &mut out);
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
/// to the server at the end (an older server answers 404, and the reports are dropped). Returns
/// problems to report; a failed download is retried next round.
pub async fn fetch(client: &Client, state_dir: &Path, merged: &MergedPolicy) -> Vec<String> {
    let mut problems = vec![];
    let edges = sources(merged);
    let mut bad: std::collections::HashSet<String> = Default::default();
    let mut reports = vec![];
    // Installers the storage job deleted for space while their app was installed are fetched
    // again only once a setting needs them (crate::storage).
    let evicted = crate::storage::evicted(state_dir);
    for (sha, name) in wanted(merged) {
        let file = dir(state_dir).join(&name);
        if file.exists() || evicted.contains(&name) {
            continue;
        }
        let mut done = false;
        for e in &edges {
            if bad.contains(e) {
                continue;
            }
            match fetch_one(&client.at(e), &file, &sha).await {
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
        if let Err(e) = fetch_one(client, &file, &sha).await {
            problems.push(format!("content {sha}: {e:#}"));
        }
    }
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
    problems
}

/// Download one blob by SHA-256 into `file` (written to a `.part` file and renamed only when the
/// hash matches): script bodies (crate::scripts) keep their own folder.
pub(crate) async fn download(client: &Client, file: &Path, sha: &str) -> Result<()> {
    fetch_one(client, file, sha).await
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
        assert!(fetch(&client, &d, &m).await.is_empty());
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
        assert!(fetch(&reporting, &d, &m2).await.is_empty());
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
        assert!(fetch(&client, &d, &m).await.is_empty());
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
