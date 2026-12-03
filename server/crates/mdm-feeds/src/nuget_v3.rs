// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! NuGet v3 feeds (`index.json`): Azure Artifacts, GitHub Packages, BaGet, nuget.org.
//! Versions from the registration resource, search from `SearchQueryService`.

use crate::{enc, join, FeedClient, FeedError, FeedPackage, Result, UpstreamVersion};
use chrono::{DateTime, Utc};
use serde_json::Value;

/// The resources this client uses, from the service index.
#[derive(Debug, Clone, PartialEq)]
pub struct Resources {
    pub registrations: String,
    pub package_base: Option<String>,
    pub search: Option<String>,
}

pub fn parse_index(v: &Value) -> Result<Resources> {
    let res = v["resources"]
        .as_array()
        .ok_or_else(|| FeedError::Parse("service index has no resources".into()))?;
    let find = |prefix: &str| {
        res.iter()
            .find(|r| {
                let t = &r["@type"];
                let types: Vec<&str> = match t {
                    Value::String(s) => vec![s.as_str()],
                    Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
                    _ => vec![],
                };
                types.iter().any(|t| t.starts_with(prefix))
            })
            .and_then(|r| r["@id"].as_str())
            .map(str::to_string)
    };
    Ok(Resources {
        registrations: find("RegistrationsBaseUrl")
            .ok_or_else(|| FeedError::Parse("service index has no RegistrationsBaseUrl".into()))?,
        package_base: find("PackageBaseAddress"),
        search: find("SearchQueryService"),
    })
}

fn entry_version(leaf: &Value) -> Option<UpstreamVersion> {
    let ce = &leaf["catalogEntry"];
    let version = ce["version"].as_str()?.to_string();
    let published = ce["published"]
        .as_str()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|t| t.with_timezone(&Utc));
    let unlisted_date = published
        .map(|p| p.format("%Y").to_string() == "1900")
        .unwrap_or(false);
    let listed = ce["listed"].as_bool().unwrap_or(true) && !unlisted_date;
    Some(UpstreamVersion {
        prerelease: crate::version::is_prerelease(&version),
        version,
        published_at: if unlisted_date { None } else { published },
        listed,
        moderated_ok: None,
        download_url: leaf["packageContent"].as_str().map(str::to_string),
        package_hash: None,
    })
}

/// Versions from a registration index whose pages are all inline.
pub fn parse_registration_inline(v: &Value) -> Vec<UpstreamVersion> {
    v["items"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|page| page["items"].as_array().cloned().unwrap_or_default())
        .filter_map(|leaf| entry_version(&leaf))
        .collect()
}

async fn resources(c: &FeedClient) -> Result<Resources> {
    parse_index(&c.get_json(&c.cfg.url).await?)
}

/// Most registration pages read per package (each holds up to 64 versions on nuget.org).
pub const MAX_REGISTRATION_PAGES: usize = 8;
/// Most versions kept from one registration (inline pages can be long too).
pub const MAX_VERSIONS: usize = 1000;

pub async fn versions(c: &FeedClient, id: &str) -> Result<Vec<UpstreamVersion>> {
    let r = resources(c).await?;
    let idx = c
        .get_json(&join(
            &r.registrations,
            &format!("{}/index.json", enc(&id.to_ascii_lowercase())),
        ))
        .await?;
    let mut out = Vec::new();
    // Registration pages run oldest to newest. Only the newest MAX_REGISTRATION_PAGES are
    // read, so a feed (or a package with thousands of versions) can't make staging fetch an
    // unbounded number of pages; older versions don't matter for updates.
    let pages = idx["items"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let newest = &pages[pages.len().saturating_sub(MAX_REGISTRATION_PAGES)..];
    for page in newest {
        let leaves = match page["items"].as_array() {
            Some(a) => a.clone(),
            None => {
                let url = page["@id"]
                    .as_str()
                    .ok_or_else(|| FeedError::Parse("registration page without @id".into()))?;
                c.get_json(url).await?["items"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
            }
        };
        out.extend(leaves.iter().filter_map(entry_version));
    }
    if out.len() > MAX_VERSIONS {
        out.drain(..out.len() - MAX_VERSIONS);
    }
    // A flat container URL when the registration didn't give one.
    if let Some(base) = &r.package_base {
        let lid = id.to_ascii_lowercase();
        for v in out.iter_mut().filter(|v| v.download_url.is_none()) {
            let lv = v.version.to_ascii_lowercase();
            v.download_url = Some(join(base, &format!("{lid}/{lv}/{lid}.{lv}.nupkg")));
        }
    }
    Ok(out)
}

pub async fn search(
    c: &FeedClient,
    query: &str,
    skip: usize,
    limit: usize,
) -> Result<Vec<FeedPackage>> {
    let r = resources(c).await?;
    let base = r
        .search
        .ok_or_else(|| FeedError::Parse("feed has no search service".into()))?;
    let v = c
        .get_json(&format!(
            "{base}?q={}&skip={}&take={}&prerelease=false",
            enc(query),
            skip.min(100_000),
            limit.clamp(1, 100)
        ))
        .await?;
    Ok(v["data"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|d| {
            let id = d["id"].as_str()?.to_string();
            Some(FeedPackage {
                name: d["title"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&id)
                    .to_string(),
                latest_version: d["version"].as_str().map(str::to_string),
                publisher: match &d["authors"] {
                    Value::Array(a) => Some(
                        a.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(", "),
                    ),
                    Value::String(s) => Some(s.clone()),
                    _ => None,
                },
                description: d["description"].as_str().map(str::to_string),
                id,
            })
        })
        .take(limit)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_index_and_registration() {
        let idx = json!({"version": "3.0.0", "resources": [
            {"@id": "https://f/v3/registration/", "@type": "RegistrationsBaseUrl/3.6.0"},
            {"@id": "https://f/v3/flat/", "@type": ["PackageBaseAddress/3.0.0"]},
            {"@id": "https://f/v3/search", "@type": "SearchQueryService"}
        ]});
        let r = parse_index(&idx).unwrap();
        assert_eq!(r.registrations, "https://f/v3/registration/");
        assert_eq!(r.package_base.as_deref(), Some("https://f/v3/flat/"));
        let reg = json!({"items": [{"items": [
            {"catalogEntry": {"version": "1.0.0", "published": "2026-11-01T00:00:00Z"}, "packageContent": "https://f/a.nupkg"},
            {"catalogEntry": {"version": "1.1.0-beta", "published": "2026-11-10T00:00:00+00:00", "listed": true}},
            {"catalogEntry": {"version": "0.9.0", "published": "1900-01-01T00:00:00Z"}}
        ]}]});
        let v = parse_registration_inline(&reg);
        assert_eq!(v.len(), 3);
        assert!(v[0].listed && !v[0].prerelease);
        assert!(v[1].prerelease);
        assert!(!v[2].listed && v[2].published_at.is_none());
    }
}
