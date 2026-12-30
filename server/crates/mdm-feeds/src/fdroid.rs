// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! F-Droid repositories as a feed (`FeedKind::Fdroid`; PLAN.md, "App catalog import from
//! Google Play and F-Droid"): Android apps from f-droid.org or any repository made with
//! `fdroidserver`, read from its index v2.
//!
//! Integrity does not rest on TLS (AGENTS.md). The repository signs `entry.jar` with its key;
//! the admin configures that key's SHA-256 fingerprint (`options.fingerprint`, published by the
//! repository: f-droid.org's is in its documentation and in the F-Droid client), and
//! [`crate::jar::verify`] checks the signature against it. `entry.json` inside names the SHA-256
//! of `index-v2.json`, the index names the SHA-256 and the signing certificate of every APK, and
//! staging checks both on the downloaded APK, so each file is tied to the repository key.
//! An index older than the one read before is refused (a replayed or stale mirror).
//!
//! An app can ship one APK per ABI under the same version name (each with its own version
//! code): the version is the version name, and the APK is picked by the tracked app's ABI
//! preference (`prefs.abis`, default arm64-v8a, then armeabi-v7a, x86_64, x86), a universal APK
//! first.
//!
//! Options (`app_feeds.options`): `{"fingerprint": "43238d51…"}`.

use crate::releases::Release;
use crate::{
    join, read_capped, Checksum, FeedClient, FeedError, FeedPackage, Format, InstallerPlan,
    Resolved, Result, UpstreamVersion,
};
use chrono::{DateTime, TimeZone, Utc};
use serde::de::{Deserializer, IgnoredAny, MapAccess, Visitor};
use serde::Deserialize;
use serde_json::Value;
use sha2::Digest;
use std::collections::HashMap;

/// Largest `index-v2.json` (f-droid.org's is about 76 MB with 5,000 apps, Dec 2026).
pub const MAX_INDEX: u64 = 256 << 20;
/// Largest `entry.jar`.
pub const MAX_ENTRY_JAR: u64 = 1 << 20;
/// ABIs in the default order of preference.
pub const DEFAULT_ABIS: [&str; 4] = ["arm64-v8a", "armeabi-v7a", "x86_64", "x86"];
/// ABIs an APK may name.
pub const KNOWN_ABIS: [&str; 7] = [
    "arm64-v8a",
    "armeabi-v7a",
    "armeabi",
    "x86_64",
    "x86",
    "mips",
    "mips64",
];
/// The anti-feature that holds a version for review (F-Droid marks known security holes).
pub const KNOWN_VULN: &str = "KnownVuln";

/// A feed's F-Droid options, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FdroidOptions {
    /// SHA-256 of the repository's signing certificate, lower-case hex.
    pub fingerprint: String,
}

/// Read and check `options` for an F-Droid feed (also used by the API when a feed is saved).
pub fn options(v: &Value) -> std::result::Result<FdroidOptions, String> {
    let f = v["fingerprint"].as_str().unwrap_or("");
    let fingerprint = crate::jar::normalize_fingerprint(f).ok_or(
        "options.fingerprint: the SHA-256 fingerprint of the repository's signing key, as the repository publishes it (64 hex characters; colons allowed)",
    )?;
    Ok(FdroidOptions { fingerprint })
}

/// The ABI preference of a tracked app (`prefs.abis`), checked.
pub fn abis(prefs: &Value) -> std::result::Result<Vec<String>, String> {
    match prefs.get("abis") {
        None | Some(Value::Null) => Ok(DEFAULT_ABIS.iter().map(|s| s.to_string()).collect()),
        Some(Value::Array(a)) if !a.is_empty() && a.len() <= KNOWN_ABIS.len() => a
            .iter()
            .map(|x| {
                x.as_str()
                    .filter(|s| KNOWN_ABIS.contains(s))
                    .map(str::to_string)
            })
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| format!("prefs.abis: a list of {}", KNOWN_ABIS.join(", "))),
        _ => Err(format!("prefs.abis: a list of {}", KNOWN_ABIS.join(", "))),
    }
}

// ---------- index v2 ----------

/// A localized text: only the English one (or else the first) is kept while reading.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Localized<T>(pub Option<T>);

fn locale_rank(k: &str) -> u8 {
    match k {
        "en-US" => 0,
        "en" => 1,
        k if k.starts_with("en") => 2,
        _ => 3,
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Localized<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for V<T> {
            type Value = Localized<T>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a map of locales")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut m: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut best: Option<(u8, T)> = None;
                while let Some(k) = m.next_key::<String>()? {
                    let r = locale_rank(&k);
                    if best.as_ref().is_none_or(|(b, _)| r < *b) {
                        best = Some((r, m.next_value::<T>()?));
                    } else {
                        m.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(Localized(best.map(|b| b.1)))
            }
        }
        d.deserialize_map(V(std::marker::PhantomData))
    }
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
pub struct FileV2 {
    pub name: String,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MetadataV2 {
    #[serde(default)]
    name: Localized<String>,
    #[serde(default)]
    summary: Localized<String>,
    #[serde(default)]
    description: Localized<String>,
    #[serde(default)]
    author_name: Option<String>,
    #[serde(default)]
    web_site: Option<String>,
    #[serde(default)]
    source_code: Option<String>,
    #[serde(default)]
    license: Option<String>,
    #[serde(default)]
    categories: Vec<String>,
    #[serde(default)]
    icon: Localized<FileV2>,
    #[serde(default)]
    preferred_signer: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UsesSdk {
    #[serde(default)]
    min_sdk_version: Option<i64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct Signer {
    #[serde(default)]
    sha256: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ManifestV2 {
    #[serde(default)]
    version_name: Option<String>,
    version_code: i64,
    #[serde(default)]
    uses_sdk: Option<UsesSdk>,
    #[serde(default)]
    signer: Option<Signer>,
    #[serde(default)]
    nativecode: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VersionV2 {
    #[serde(default)]
    added: Option<i64>,
    file: FileV2,
    manifest: ManifestV2,
    #[serde(default)]
    release_channels: Vec<String>,
    #[serde(default)]
    whats_new: Localized<String>,
    #[serde(default)]
    anti_features: HashMap<String, IgnoredAny>,
}

#[derive(Debug, Deserialize)]
struct PackageV2 {
    #[serde(default)]
    metadata: MetadataV2,
    #[serde(default)]
    versions: HashMap<String, VersionV2>,
}

#[derive(Debug, Deserialize)]
struct RepoV2 {
    #[serde(default)]
    name: Localized<String>,
    #[serde(default)]
    timestamp: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct IndexV2 {
    repo: RepoV2,
    #[serde(default)]
    packages: HashMap<String, PackageV2>,
}

#[derive(Debug, Deserialize)]
struct EntryIndex {
    name: String,
    sha256: String,
    #[serde(default)]
    size: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct Entry {
    timestamp: i64,
    index: EntryIndex,
}

/// One APK of an app.
#[derive(Debug, Clone, PartialEq)]
pub struct Apk {
    pub version_name: String,
    pub version_code: i64,
    /// Path below the repository address (`/org.fdroid.fdroid_2000053.apk`).
    pub file: String,
    pub sha256: String,
    pub size: Option<u64>,
    /// SHA-256 of the signing certificate(s), lower-case hex.
    pub signers: Vec<String>,
    /// Native code ABIs; empty = runs on every ABI.
    pub nativecode: Vec<String>,
    pub min_sdk: Option<i64>,
    pub added: Option<DateTime<Utc>>,
    /// In a release channel such as Beta.
    pub beta: bool,
    pub anti_features: Vec<String>,
    /// What this version changed.
    pub whats_new: Option<String>,
}

/// One app of the repository.
#[derive(Debug, Clone, PartialEq)]
pub struct App {
    pub id: String,
    pub name: Option<String>,
    pub summary: Option<String>,
    pub description: Option<String>,
    pub author: Option<String>,
    pub website: Option<String>,
    pub license: Option<String>,
    pub categories: Vec<String>,
    pub icon: Option<String>,
    pub preferred_signer: Option<String>,
    /// Newest version code first.
    pub apks: Vec<Apk>,
}

impl App {
    /// The newest version name.
    pub fn newest(&self) -> Option<&str> {
        self.apks.first().map(|a| a.version_name.as_str())
    }
}

/// The apps of one repository, from one signed entry.
#[derive(Debug, Clone, Default)]
pub struct Index {
    /// SHA-256 of `index-v2.json`, so an unchanged repository isn't read again.
    pub release_sha256: String,
    /// The repository's timestamp (`entry.json`).
    pub date: Option<DateTime<Utc>>,
    pub repo_name: Option<String>,
    /// By package name.
    pub apps: Vec<App>,
    pub fetched_at: DateTime<Utc>,
}

impl Index {
    pub fn app(&self, id: &str) -> Option<&App> {
        self.apps
            .binary_search_by(|a| a.id.as_str().cmp(id))
            .ok()
            .map(|i| &self.apps[i])
    }
}

fn millis(ms: i64) -> Option<DateTime<Utc>> {
    Utc.timestamp_millis_opt(ms).single()
}

fn hex_ok(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Read `index-v2.json`. Apps and APKs with an unusable entry (no SHA-256, a path that leaves
/// the repository) are left out.
pub fn parse_index(bytes: &[u8]) -> Result<(Option<String>, Option<i64>, Vec<App>)> {
    let idx: IndexV2 =
        serde_json::from_slice(bytes).map_err(|e| FeedError::Parse(format!("index-v2: {e}")))?;
    let mut apps = Vec::with_capacity(idx.packages.len());
    for (id, p) in idx.packages {
        if !crate::fdroid::package_name_ok(&id) {
            continue;
        }
        let mut apks: Vec<Apk> = p
            .versions
            .into_values()
            .filter_map(|v| {
                let sha = v.file.sha256.clone()?.to_ascii_lowercase();
                if !hex_ok(&sha) || !path_ok(&v.file.name) {
                    return None;
                }
                Some(Apk {
                    version_name: v
                        .manifest
                        .version_name
                        .clone()
                        .filter(|n| !n.trim().is_empty())
                        .unwrap_or_else(|| v.manifest.version_code.to_string())
                        .chars()
                        .take(100)
                        .collect(),
                    version_code: v.manifest.version_code,
                    file: v.file.name,
                    sha256: sha,
                    size: v.file.size,
                    signers: v
                        .manifest
                        .signer
                        .map(|s| {
                            s.sha256
                                .into_iter()
                                .map(|x| x.to_ascii_lowercase())
                                .collect()
                        })
                        .unwrap_or_default(),
                    nativecode: v.manifest.nativecode,
                    min_sdk: v.manifest.uses_sdk.and_then(|u| u.min_sdk_version),
                    added: v.added.and_then(millis),
                    beta: !v.release_channels.is_empty(),
                    whats_new: v.whats_new.0,
                    anti_features: {
                        let mut a: Vec<String> = v.anti_features.into_keys().collect();
                        a.sort();
                        a
                    },
                })
            })
            .collect();
        if apks.is_empty() {
            continue;
        }
        apks.sort_by_key(|a| std::cmp::Reverse(a.version_code));
        let m = p.metadata;
        apps.push(App {
            id,
            name: m.name.0,
            summary: m.summary.0,
            description: m.description.0,
            author: m.author_name,
            website: m.web_site.or(m.source_code),
            license: m.license,
            categories: m.categories,
            icon: m.icon.0.map(|f| f.name).filter(|n| path_ok(n)),
            preferred_signer: m.preferred_signer.map(|s| s.to_ascii_lowercase()),
            apks,
        });
    }
    apps.sort_by(|a, b| a.id.cmp(&b.id));
    Ok((idx.repo.name.0, idx.repo.timestamp, apps))
}

/// A Java package name, as Android allows it.
pub fn package_name_ok(s: &str) -> bool {
    s.len() <= 255
        && s.contains('.')
        && s.split('.').all(|p| {
            p.chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
}

/// A path below the repository: starts with `/`, no `..`, no query, no backslash.
fn path_ok(p: &str) -> bool {
    p.starts_with('/')
        && !p.starts_with("//")
        && !p.split('/').any(|s| s == ".." || s == ".")
        && !p.contains(['?', '#', '\\'])
        && p.len() <= 500
}

/// Read the repository's signed entry and, unless it names the index `prev` was read from, the
/// index (checked against the SHA-256 the entry gives).
pub async fn fetch_index(c: &FeedClient, prev: Option<&Index>) -> Result<Index> {
    let o = options(&c.cfg.options).map_err(FeedError::Refused)?;
    let base = c.cfg.url.trim_end_matches('/').to_string();
    let jar = read_capped(
        c.get_cached(&join(&base, "entry.jar"), "*/*").await?,
        MAX_ENTRY_JAR,
    )
    .await?;
    let entry_bytes = crate::jar::verify(&jar, &o.fingerprint, "entry.json")
        .map_err(|e| FeedError::Refused(format!("entry.jar: {e}")))?;
    let entry: Entry = serde_json::from_slice(&entry_bytes)
        .map_err(|e| FeedError::Parse(format!("entry.json: {e}")))?;
    let now = Utc::now();
    let date = millis(entry.timestamp);
    if let Some(p) = prev {
        if p.date.is_some_and(|d| date.is_some_and(|n| n < d)) {
            return Err(FeedError::Refused(format!(
                "the repository's index ({}) is older than the one read before ({}): a stale mirror or a replay",
                date.map(|d| d.to_rfc3339()).unwrap_or_default(),
                p.date.map(|d| d.to_rfc3339()).unwrap_or_default()
            )));
        }
    }
    let want = entry.index.sha256.to_ascii_lowercase();
    if !hex_ok(&want) || !path_ok(&entry.index.name) {
        return Err(FeedError::Parse(
            "entry.json: index name or SHA-256 unusable".into(),
        ));
    }
    if let Some(p) = prev.filter(|p| p.release_sha256 == want) {
        return Ok(Index {
            fetched_at: now,
            ..p.clone()
        });
    }
    if entry.index.size.is_some_and(|s| s > MAX_INDEX) {
        return Err(FeedError::TooLarge(MAX_INDEX));
    }
    let bytes = read_capped(
        c.get_cached(&join(&base, &entry.index.name), "application/json")
            .await?,
        MAX_INDEX,
    )
    .await?;
    let actual = hex::encode(sha2::Sha256::digest(&bytes));
    if actual != want {
        return Err(FeedError::Checksum {
            expected: want,
            actual,
        });
    }
    let (repo_name, _, apps) = parse_index(&bytes)?;
    Ok(Index {
        release_sha256: want,
        date,
        repo_name,
        apps,
        fetched_at: now,
    })
}

/// Search the index: package names, app names and summaries containing every word of `query`
/// (empty = everything), best matches first, then by package name.
pub fn search(index: &Index, query: &str, skip: usize, limit: usize) -> Vec<FeedPackage> {
    let words: Vec<String> = query.split_whitespace().map(|w| w.to_lowercase()).collect();
    let q = query.trim().to_lowercase();
    let mut hits: Vec<(u8, &App)> = index
        .apps
        .iter()
        .filter_map(|a| {
            let id = a.id.to_lowercase();
            let name = a.name.as_deref().unwrap_or("").to_lowercase();
            let summary = a.summary.as_deref().unwrap_or("").to_lowercase();
            if !words.iter().all(|w| {
                id.contains(w.as_str()) || name.contains(w.as_str()) || summary.contains(w.as_str())
            }) {
                return None;
            }
            let rank = if q.is_empty() {
                3
            } else if name == q || id == q {
                0
            } else if name.starts_with(&q) || id.starts_with(&q) {
                1
            } else if name.contains(&q) || id.contains(&q) {
                2
            } else {
                3
            };
            Some((rank, a))
        })
        .collect();
    hits.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.id.cmp(&b.1.id)));
    hits.into_iter()
        .skip(skip)
        .take(limit)
        .map(|(_, a)| to_feed_package(a))
        .collect()
}

pub fn to_feed_package(a: &App) -> FeedPackage {
    FeedPackage {
        id: a.id.clone(),
        name: a.name.clone().unwrap_or_else(|| a.id.clone()),
        latest_version: a.newest().map(str::to_string),
        publisher: a.author.clone(),
        description: a.summary.clone(),
    }
}

/// Every version (version name) of an app, newest first by version code.
pub fn releases(index: &Index, id: &str) -> Vec<Release> {
    let apks = index.app(id).map(|a| a.apks.as_slice()).unwrap_or_default();
    let mut out: Vec<Release> = Vec::new();
    for a in apks {
        // One version may have an APK for each kind of processor.
        match out.iter_mut().find(|r| r.version == a.version_name) {
            Some(r) if r.notes.is_none() => {
                *r = Release::new(r.version.clone(), r.published_at, a.whats_new.clone(), None)
            }
            Some(_) => {}
            None => out.push(Release::new(
                a.version_name.clone(),
                a.added,
                a.whats_new.clone(),
                None,
            )),
        }
    }
    out
}

pub fn versions(index: &Index, id: &str) -> Vec<UpstreamVersion> {
    let Some(a) = index.app(id) else {
        return vec![];
    };
    let mut out: Vec<UpstreamVersion> = Vec::new();
    for apk in &a.apks {
        if out.iter().any(|v| v.version == apk.version_name) {
            continue;
        }
        let same: Vec<&Apk> = a
            .apks
            .iter()
            .filter(|x| x.version_name == apk.version_name)
            .collect();
        out.push(UpstreamVersion {
            version: apk.version_name.clone(),
            published_at: same.iter().filter_map(|x| x.added).min(),
            listed: true,
            moderated_ok: None,
            prerelease: same.iter().all(|x| x.beta),
            download_url: None,
            package_hash: None,
        });
    }
    out
}

/// The APK of a version for the ABI preference: a universal APK first, then by `abis` order.
pub fn pick<'a>(app: &'a App, version: &str, abis: &[String]) -> Option<&'a Apk> {
    let same: Vec<&Apk> = app
        .apks
        .iter()
        .filter(|a| a.version_name == version)
        .collect();
    if let Some(u) = same.iter().find(|a| a.nativecode.is_empty()) {
        return Some(u);
    }
    for abi in abis {
        // Newest version code first (apks are sorted).
        if let Some(a) = same.iter().find(|a| a.nativecode.iter().any(|n| n == abi)) {
            return Some(a);
        }
    }
    None
}

/// What one version resolves to: the APK from the repository, checked by its SHA-256, and the
/// signer staging checks it against.
pub fn resolve(
    base: &str,
    index: &Index,
    id: &str,
    version: &str,
    abis: &[String],
) -> Result<Resolved> {
    let app = index
        .app(id)
        .ok_or_else(|| FeedError::NotFound(id.to_string()))?;
    if !app.apks.iter().any(|a| a.version_name == version) {
        return Err(FeedError::NotFound(format!("{id} {version}")));
    }
    let apk = pick(app, version, abis);
    let mut review = Vec::new();
    let mut anti = Vec::new();
    let installer = match apk {
        None => {
            let have: Vec<String> = app
                .apks
                .iter()
                .filter(|a| a.version_name == version)
                .flat_map(|a| a.nativecode.clone())
                .collect();
            review.push(format!(
                "no APK for the ABIs {} (the repository has {})",
                abis.join(", "),
                have.join(", ")
            ));
            None
        }
        Some(apk) => {
            anti = apk.anti_features.clone();
            if anti.iter().any(|a| a == KNOWN_VULN) {
                review.push(
                    "F-Droid flags this version with a known vulnerability (KnownVuln)".into(),
                );
            }
            if apk.signers.is_empty() {
                review.push("the index names no signing certificate for this APK".into());
            }
            if let Some(pref) = &app.preferred_signer {
                if !apk.signers.is_empty() && !apk.signers.contains(pref) {
                    review.push(format!(
                        "signed by {} instead of the app's usual signer {pref}",
                        apk.signers.join(", ")
                    ));
                }
            }
            Some(InstallerPlan {
                format: Format::Apk,
                url: Some(join(base, &apk.file)),
                embedded: None,
                nested: None,
                archive: None,
                checksum: Some(Checksum {
                    algorithm: "sha256".into(),
                    hex: apk.sha256.clone(),
                }),
                architecture: if apk.nativecode.is_empty() {
                    None
                } else {
                    Some(apk.nativecode.join(","))
                },
                scope: None,
                installer_type: "apk".into(),
                install_args: vec![],
                msi_properties: vec![],
                product_code: None,
                display_name: app.name.clone(),
                display_version: Some(apk.version_name.clone()),
                display_name_prefix: false,
                android: Some(crate::ApkPlan {
                    version_code: apk.version_code,
                    signers: apk.signers.clone(),
                    min_sdk: apk.min_sdk,
                }),
                alpine: None,
                abi: None,
            })
        }
    };
    Ok(Resolved {
        image: None,
        chart: None,
        id: app.id.clone(),
        version: version.to_string(),
        name: app.name.clone(),
        publisher: app.author.clone(),
        description: crate::about::text(app.summary.as_deref(), app.description.as_deref()),
        installer,
        review,
        script: None,
        dropped: vec![],
        dependencies: vec![],
        icon_url: app.icon.as_deref().map(|p| join(base, p)),
        project_url: app.website.clone(),
        anti_features: anti,
        package_sets: vec![],
        signer: None,
        license: app.license.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const INDEX: &str = r#"{
      "repo": {"name": {"de": "Archiv", "en-US": "Test repo"}, "timestamp": 1796064801709,
               "address": "https://example.org/repo"},
      "packages": {
        "org.example.split": {
          "metadata": {"name": {"de": "Geteilt", "en-US": "Split"}, "summary": {"en-US": "ABI splits"},
                       "authorName": "Example", "license": "GPL-3.0-only",
                       "icon": {"en-US": {"name": "/org.example.split/icon.png", "sha256": "00", "size": 1}},
                       "preferredSigner": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
          "versions": {
            "1111111111111111111111111111111111111111111111111111111111111111": {"added": 1700000000000,
              "file": {"name": "/split_20.apk", "sha256": "1111111111111111111111111111111111111111111111111111111111111111", "size": 10},
              "manifest": {"versionName": "2.0", "versionCode": 20, "nativecode": ["arm64-v8a"],
                           "signer": {"sha256": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]}}},
            "2222222222222222222222222222222222222222222222222222222222222222": {"added": 1700000001000,
              "file": {"name": "/split_21.apk", "sha256": "2222222222222222222222222222222222222222222222222222222222222222"},
              "manifest": {"versionName": "2.0", "versionCode": 21, "nativecode": ["x86_64"],
                           "signer": {"sha256": ["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]}},
              "antiFeatures": {"KnownVuln": {}, "Ads": {"en-US": "shows ads"}}},
            "3333333333333333333333333333333333333333333333333333333333333333": {
              "file": {"name": "/split_10.apk", "sha256": "3333333333333333333333333333333333333333333333333333333333333333"},
              "manifest": {"versionName": "1.0", "versionCode": 10,
                           "signer": {"sha256": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]}},
              "releaseChannels": ["Beta"]},
            "4444444444444444444444444444444444444444444444444444444444444444": {
              "file": {"name": "/../escape.apk", "sha256": "4444444444444444444444444444444444444444444444444444444444444444"},
              "manifest": {"versionName": "9.9", "versionCode": 99}}
          }
        },
        "not a package": {"metadata": {}, "versions": {}}
      }
    }"#;

    fn index() -> Index {
        let (name, _, apps) = parse_index(INDEX.as_bytes()).unwrap();
        assert_eq!(name.as_deref(), Some("Test repo"));
        Index {
            release_sha256: "x".into(),
            apps,
            ..Default::default()
        }
    }

    #[test]
    fn reads_english_metadata_and_drops_unsafe_paths() {
        let i = index();
        assert_eq!(i.apps.len(), 1);
        let a = i.app("org.example.split").unwrap();
        assert_eq!(a.name.as_deref(), Some("Split"));
        assert_eq!(a.apks.len(), 3, "the ../ path is left out");
        assert_eq!(a.apks[0].version_code, 21);
        assert_eq!(a.preferred_signer.as_deref().unwrap(), "a".repeat(64));
    }

    #[test]
    fn versions_group_abi_splits() {
        let v = versions(&index(), "org.example.split");
        assert_eq!(
            v.iter().map(|x| x.version.as_str()).collect::<Vec<_>>(),
            ["2.0", "1.0"]
        );
        assert!(!v[0].prerelease);
        assert!(v[1].prerelease, "Beta channel");
        assert_eq!(v[0].published_at, millis(1700000000000));
    }

    #[test]
    fn resolve_picks_the_abi_and_reviews_signer_and_vulnerabilities() {
        let i = index();
        let arm = vec!["arm64-v8a".to_string()];
        let r = resolve(
            "https://example.org/repo",
            &i,
            "org.example.split",
            "2.0",
            &arm,
        )
        .unwrap();
        let p = r.installer.unwrap();
        assert_eq!(
            p.url.as_deref(),
            Some("https://example.org/repo/split_20.apk")
        );
        assert_eq!(p.android.as_ref().unwrap().version_code, 20);
        assert!(r.review.is_empty(), "{:?}", r.review);
        assert_eq!(
            r.icon_url.as_deref(),
            Some("https://example.org/repo/org.example.split/icon.png")
        );

        let x86 = vec!["x86_64".to_string()];
        let r = resolve(
            "https://example.org/repo",
            &i,
            "org.example.split",
            "2.0",
            &x86,
        )
        .unwrap();
        assert_eq!(
            r.installer
                .as_ref()
                .unwrap()
                .android
                .as_ref()
                .unwrap()
                .version_code,
            21
        );
        assert!(r.review.iter().any(|n| n.contains("KnownVuln")));
        assert!(r.review.iter().any(|n| n.contains("usual signer")));
        assert_eq!(r.anti_features, ["Ads", "KnownVuln"]);

        let none = vec!["mips".to_string()];
        let r = resolve(
            "https://example.org/repo",
            &i,
            "org.example.split",
            "2.0",
            &none,
        )
        .unwrap();
        assert!(r.installer.is_none());
        assert!(r.review[0].starts_with("no APK for the ABIs mips"));

        // A universal APK wins over any ABI.
        let r = resolve(
            "https://example.org/repo",
            &i,
            "org.example.split",
            "1.0",
            &none,
        )
        .unwrap();
        assert_eq!(r.installer.unwrap().android.unwrap().version_code, 10);
    }

    #[test]
    fn search_matches_names_and_ids() {
        let i = index();
        assert_eq!(search(&i, "split", 0, 10)[0].name, "Split");
        assert_eq!(search(&i, "abi", 0, 10).len(), 1);
        assert!(search(&i, "nothing", 0, 10).is_empty());
        assert_eq!(
            search(&i, "", 0, 10)[0].latest_version.as_deref(),
            Some("2.0")
        );
    }

    #[test]
    fn options_and_abis_are_checked() {
        assert!(options(&serde_json::json!({})).is_err());
        let o = options(&serde_json::json!({"fingerprint": "43:23:8D:51:2C:1E:5E:B2:D6:56:9F:4A:3A:FB:F5:52:34:18:B8:2E:0A:3E:D1:55:27:70:AB:B9:A9:C9:CC:AB"})).unwrap();
        assert!(o.fingerprint.starts_with("43238d51"));
        assert_eq!(abis(&serde_json::json!({})).unwrap()[0], "arm64-v8a");
        assert!(abis(&serde_json::json!({"abis": ["sparc"]})).is_err());
        assert_eq!(
            abis(&serde_json::json!({"abis": ["x86_64"]})).unwrap(),
            ["x86_64"]
        );
    }

    #[test]
    fn package_names() {
        assert!(package_name_ok("org.fdroid.fdroid"));
        assert!(package_name_ok("com.example_app.x1"));
        assert!(!package_name_ok("nodots"));
        assert!(!package_name_ok("org..x"));
        assert!(!package_name_ok("org.1x"));
    }
}
