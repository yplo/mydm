// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Whole-catalog reads of feeds that have no signed index of their own (Chocolatey and other
//! NuGet v2 feeds, the winget community repository), so the console can search and suggest
//! their packages offline and fast (PLAN.md, "Upstream updates", package browser and offline
//! search cache).
//!
//! Metadata only: names, ids, versions, summaries and tags, never packages. A cached catalog
//! is used for finding packages; tracking, versions and installers still go to the feed
//! itself, which checks every download as before.
//!
//! - **winget community**: the winget client's own source index (`source2.msix` on Microsoft's
//!   CDN, about 4 MB, `Public/index.db` inside), read with [`crate::sqlite`]. One download, no
//!   GitHub API calls, so no rate limit. A fork of `winget-pkgs` has no such index unless
//!   `options.index_url` names one.
//! - **NuGet v2** (Chocolatey): `Packages()?$filter=IsLatestVersion` page by page (the
//!   community repository serves 40 a page, about 260 pages), with a pause between pages so
//!   staging stays well inside the repository's rate limits.

use crate::{join, sqlite, FeedClient, FeedError, FeedKind, Result};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Read;

/// The winget community source index on Microsoft's CDN.
pub const WINGET_INDEX_URL: &str = "https://cdn.winget.microsoft.com/cache/source2.msix";
/// Largest winget source package accepted (it is about 4 MB).
pub const MAX_WINGET_INDEX: u64 = 64 << 20;
/// Largest `index.db` inside it after decompression (about 9 MB).
pub const MAX_WINGET_DB: u64 = 256 << 20;

/// One package of a cached catalog: the newest version only.
#[derive(Debug, Clone, PartialEq)]
pub struct CatalogPackage {
    pub id: String,
    /// Display name where it differs from the id.
    pub name: Option<String>,
    pub version: String,
    pub publisher: Option<String>,
    pub description: Option<String>,
    /// Words that find the package besides its name: tags, winget moniker.
    pub keywords: Option<String>,
    pub homepage: Option<String>,
    /// The keys its installers leave in Windows' list of installed programs, in lower case
    /// (winget index).
    pub products: Vec<String>,
    /// The publishers its installers write there, reduced to letters and digits
    /// ([`crate::matching::maker_key`]). The id names another one for one package in seven.
    pub makers: Vec<String>,
}

/// A whole catalog as read.
#[derive(Debug, Clone)]
pub struct Catalog {
    /// SHA-256 of what was read (the index file, or the sorted id/version list), so an
    /// unchanged catalog isn't rewritten.
    pub digest: String,
    pub packages: Vec<CatalogPackage>,
}

/// How hard a catalog read may press on the feed.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Pause between two pages (NuGet v2).
    pub page_delay: std::time::Duration,
    /// Refuse catalogs larger than this (a public NuGet gallery: search it live instead).
    pub max_packages: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            page_delay: std::time::Duration::from_millis(1500),
            max_packages: 100_000,
        }
    }
}

/// Where a feed's catalog comes from, if it has one that can be read whole: the NuGet v2 feed
/// itself, or the winget source index (`options.index_url`, or Microsoft's for the community
/// repository).
pub fn source(kind: FeedKind, url: &str, options: &serde_json::Value) -> Option<String> {
    match kind {
        FeedKind::NugetV2 => Some(url.to_string()),
        FeedKind::WingetGithub => {
            if let Some(u) = options["index_url"]
                .as_str()
                .filter(|u| !u.trim().is_empty())
            {
                return Some(u.trim().to_string());
            }
            let u = crate::net::parse(url)?;
            let path = u.path().trim_end_matches('/').trim_end_matches(".git");
            (u.host_str() == Some("github.com")
                && path.eq_ignore_ascii_case("/microsoft/winget-pkgs"))
            .then(|| WINGET_INDEX_URL.to_string())
        }
        _ => None,
    }
}

/// Read the feed's whole catalog.
pub async fn fetch(c: &FeedClient, limits: Limits) -> Result<Catalog> {
    let src = source(c.kind, &c.cfg.url, &c.cfg.options)
        .ok_or_else(|| FeedError::NotFound("this feed has no catalog to read".into()))?;
    match c.kind {
        FeedKind::WingetGithub => {
            let d = crate::fetch::download_cached(c, &src, MAX_WINGET_INDEX).await?;
            let mut cat = winget_index(&d.bytes)?;
            if cat.packages.len() > limits.max_packages {
                return Err(too_large(limits));
            }
            cat.digest = d.sha256;
            Ok(cat)
        }
        FeedKind::NugetV2 => nuget_v2(c, &src, limits).await,
        _ => Err(FeedError::NotFound(
            "this feed has no catalog to read".into(),
        )),
    }
}

fn too_large(l: Limits) -> FeedError {
    FeedError::Refused(format!(
        "the catalog has more than {} packages; search the feed live instead",
        l.max_packages
    ))
}

fn clip(s: &str, max: usize) -> String {
    let s = s.trim();
    match s.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s.to_string(),
    }
}

/// The packages of a winget source package (`source2.msix`: a zip with `Public/index.db`).
pub fn winget_index(msix: &[u8]) -> Result<Catalog> {
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(msix))
        .map_err(|e| FeedError::Parse(format!("winget index: {e}")))?;
    let mut f = zip
        .by_name("Public/index.db")
        .map_err(|e| FeedError::Parse(format!("winget index: {e}")))?;
    if f.size() > MAX_WINGET_DB {
        return Err(FeedError::TooLarge(MAX_WINGET_DB));
    }
    let mut db = Vec::with_capacity(f.size() as usize);
    (&mut f)
        .take(MAX_WINGET_DB + 1)
        .read_to_end(&mut db)
        .map_err(|e| FeedError::Parse(format!("winget index: {e}")))?;
    if db.len() as u64 > MAX_WINGET_DB {
        return Err(FeedError::TooLarge(MAX_WINGET_DB));
    }
    let packages = winget_db(&db)?;
    Ok(Catalog {
        digest: hex::encode(Sha256::digest(msix)),
        packages,
    })
}

/// The most product codes kept of one package (some list one for every version and language).
const MAX_PRODUCTS: usize = 2000;

/// Read `index.db` (winget source schema 2: `packages`, `tags2`, `tags2_map`, and where present
/// `productcodes2` and `norm_publishers2`).
pub fn winget_db(bytes: &[u8]) -> Result<Vec<CatalogPackage>> {
    let db = sqlite::Db::open(bytes)?;
    // packages: rowid, id, name, moniker, latest_version, arp_min_version, arp_max_version, hash
    let tags: HashMap<i64, String> = db
        .rows("tags2")
        .unwrap_or_default()
        .into_iter()
        .filter_map(|r| Some((r.rowid, r.get(1).as_str()?.to_string())))
        .collect();
    let mut by_pkg: HashMap<i64, Vec<&str>> = HashMap::new();
    for r in db.rows("tags2_map").unwrap_or_default() {
        if let (Some(t), Some(p)) = (r.get(0).as_int(), r.get(1).as_int()) {
            if let Some(name) = tags.get(&t) {
                by_pkg.entry(p).or_default().push(name);
            }
        }
    }
    let values = |table: &str| -> HashMap<i64, Vec<String>> {
        let mut m: HashMap<i64, Vec<String>> = HashMap::new();
        for r in db.rows(table).unwrap_or_default() {
            if let (Some(v), Some(p)) = (r.get(0).as_str(), r.get(1).as_int()) {
                let v = v.trim().to_lowercase();
                let of = m.entry(p).or_default();
                if !v.is_empty() && v.len() <= 300 && of.len() < MAX_PRODUCTS && !of.contains(&v) {
                    of.push(v);
                }
            }
        }
        m
    };
    let mut products = values("productcodes2");
    let mut makers = values("norm_publishers2");
    let mut out = Vec::new();
    for r in db.rows("packages")? {
        let (Some(id), Some(version)) = (r.get(1).as_str(), r.get(4).as_str()) else {
            continue;
        };
        let name = r.get(2).as_str().filter(|n| !n.is_empty() && *n != id);
        let mut words: Vec<&str> = r.get(3).as_str().into_iter().collect();
        if let Some(t) = by_pkg.get_mut(&r.rowid) {
            t.sort_unstable();
            words.extend(t.iter().copied());
        }
        words.dedup();
        out.push(CatalogPackage {
            id: id.to_string(),
            name: name.map(str::to_string),
            version: version.to_string(),
            publisher: id.split('.').next().map(str::to_string),
            description: None,
            keywords: (!words.is_empty()).then(|| clip(&words.join(" "), 300)),
            homepage: None,
            products: products.remove(&r.rowid).unwrap_or_default(),
            makers: makers.remove(&r.rowid).unwrap_or_default(),
        });
    }
    if out.is_empty() {
        return Err(FeedError::Parse("winget index lists no packages".into()));
    }
    Ok(out)
}

const SELECT: &str = "$select=Id,Version,Title,Summary,Authors,Tags,ProjectUrl";

async fn nuget_v2(c: &FeedClient, base: &str, limits: Limits) -> Result<Catalog> {
    let first = join(base, "Packages()?$filter=IsLatestVersion");
    let mut url = format!("{first}&{SELECT}");
    let mut tried_plain = false;
    let mut found: HashMap<String, CatalogPackage> = HashMap::new();
    let mut pages = 0usize;
    loop {
        let text = match c
            .get_text(&url, "application/atom+xml, application/xml")
            .await
        {
            // Feeds that refuse $select: ask again for whole entries.
            Err(FeedError::Status { status: 400, .. }) if pages == 0 && !tried_plain => {
                tried_plain = true;
                url = first.clone();
                continue;
            }
            r => r?,
        };
        let (entries, next) = crate::nuget_v2::parse_page(&text)?;
        pages += 1;
        for e in entries.into_iter().filter(|e| !e.id.is_empty() && e.listed) {
            let key = e.id.to_ascii_lowercase();
            if found
                .get(&key)
                .is_some_and(|o| crate::version::compare(&o.version, &e.version).is_ge())
            {
                continue;
            }
            let name = e.title.filter(|t| !t.is_empty() && *t != e.id);
            found.insert(
                key,
                CatalogPackage {
                    description: e.summary.or(e.description).map(|d| clip(&d, 300)),
                    keywords: e.tags.map(|t| clip(&t, 300)),
                    homepage: e.project_url,
                    publisher: e.authors,
                    name,
                    version: e.version,
                    id: e.id,
                    products: vec![],
                    makers: vec![],
                },
            );
        }
        if found.len() > limits.max_packages {
            return Err(too_large(limits));
        }
        // Next links may be relative to the feed's base (`xml:base`).
        let next = next.and_then(|n| {
            url::Url::parse(base)
                .and_then(|b| b.join(&n))
                .ok()
                .map(String::from)
        });
        match next {
            Some(n) if n != url => url = n,
            _ => break,
        }
        if pages >= limits.max_packages / 10 + 10 {
            return Err(too_large(limits));
        }
        tokio::time::sleep(limits.page_delay).await;
    }
    let mut packages: Vec<CatalogPackage> = found.into_values().collect();
    packages.sort_by_key(|p| p.id.to_ascii_lowercase());
    let mut h = Sha256::new();
    for p in &packages {
        h.update(p.id.as_bytes());
        h.update([0]);
        h.update(p.version.as_bytes());
        h.update([0]);
        h.update(p.name.as_deref().unwrap_or("").as_bytes());
        h.update([0]);
        h.update(p.description.as_deref().unwrap_or("").as_bytes());
        h.update(b"\n");
    }
    Ok(Catalog {
        digest: hex::encode(h.finalize()),
        packages,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn catalog_sources() {
        let o = json!({});
        assert_eq!(
            source(
                FeedKind::WingetGithub,
                "https://github.com/microsoft/winget-pkgs",
                &o
            )
            .as_deref(),
            Some(WINGET_INDEX_URL)
        );
        assert_eq!(
            source(
                FeedKind::WingetGithub,
                "https://github.com/someone/winget-pkgs",
                &o
            ),
            None
        );
        assert_eq!(
            source(
                FeedKind::WingetGithub,
                "https://github.com/someone/winget-pkgs",
                &json!({"index_url": "https://example.org/source2.msix"})
            )
            .as_deref(),
            Some("https://example.org/source2.msix")
        );
        assert!(source(
            FeedKind::NugetV2,
            "https://community.chocolatey.org/api/v2/",
            &o
        )
        .is_some());
        assert_eq!(source(FeedKind::NugetV3, "https://x/index.json", &o), None);
        assert_eq!(
            source(FeedKind::Apt, "https://deb.debian.org/debian", &o),
            None
        );
    }

    #[test]
    fn clips_long_text() {
        assert_eq!(clip("  abc  ", 5), "abc");
        assert_eq!(clip("abcdef", 3), "abc…");
    }
}
