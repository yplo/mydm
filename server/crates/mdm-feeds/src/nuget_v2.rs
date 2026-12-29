// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! NuGet v2 OData feeds: the Chocolatey community repository and company Chocolatey feeds
//! (Nexus, ProGet, Artifactory). Atom XML; versions from `FindPackagesById()`, search from
//! `Search()`, following `rel="next"` links.

use crate::releases::Release;
use crate::{enc, join, FeedClient, FeedError, FeedPackage, Result, UpstreamVersion};
use chrono::{DateTime, NaiveDateTime, Utc};

const ATOM: &str = "application/atom+xml, application/xml";
const MAX_PAGES: usize = 50;

/// One `<entry>` of a v2 feed.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Entry {
    pub id: String,
    pub version: String,
    pub title: Option<String>,
    pub authors: Option<String>,
    pub description: Option<String>,
    pub published: Option<DateTime<Utc>>,
    pub listed: bool,
    pub prerelease: bool,
    pub moderated_ok: Option<bool>,
    pub download_url: Option<String>,
    pub package_hash: Option<(String, String)>,
    /// Short summary (Atom `summary` or `d:Summary`), for the package browser.
    pub summary: Option<String>,
    /// Space-separated tags.
    pub tags: Option<String>,
    pub project_url: Option<String>,
    pub release_notes: Option<String>,
}

fn parse_time(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    if let Ok(t) = DateTime::parse_from_rfc3339(s) {
        return Some(t.with_timezone(&Utc));
    }
    // Edm.DateTime has no zone; feeds send UTC.
    for f in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S"] {
        if let Ok(n) = NaiveDateTime::parse_from_str(s, f) {
            return Some(n.and_utc());
        }
    }
    None
}

/// Parse one Atom page: entries and the next-page link.
pub fn parse_page(xml: &str) -> Result<(Vec<Entry>, Option<String>)> {
    let doc = roxmltree::Document::parse(xml).map_err(|e| FeedError::Parse(e.to_string()))?;
    let root = doc.root_element();
    let mut entries = Vec::new();
    let mut next = None;
    let nodes: Vec<roxmltree::Node> = if root.tag_name().name() == "entry" {
        vec![root]
    } else {
        root.children().filter(|n| n.is_element()).collect()
    };
    for n in nodes {
        match n.tag_name().name() {
            "link" if n.attribute("rel") == Some("next") => {
                next = n.attribute("href").map(str::to_string);
            }
            "entry" => entries.push(parse_entry(n)),
            _ => {}
        }
    }
    Ok((entries, next))
}

fn parse_entry(n: roxmltree::Node) -> Entry {
    let mut e = Entry {
        listed: true,
        ..Default::default()
    };
    let mut status: Option<String> = None;
    let mut approved: Option<bool> = None;
    let mut hash = None;
    let mut algo = None;
    let mut atom_title = None;
    for c in n.children().filter(|c| c.is_element()) {
        match c.tag_name().name() {
            "title" => {
                atom_title = c.text().map(|s| s.trim().to_string());
                if e.title.is_none() {
                    e.title = atom_title.clone();
                }
            }
            "author" => {
                e.authors = c
                    .children()
                    .find(|x| x.tag_name().name() == "name")
                    .and_then(|x| x.text())
                    .map(|s| s.trim().to_string())
            }
            "summary" => {
                e.summary = c
                    .text()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            }
            "content" => e.download_url = c.attribute("src").map(str::to_string),
            "properties" => {
                for p in c.children().filter(|p| p.is_element()) {
                    let text = p.text().unwrap_or("").trim();
                    match p.tag_name().name() {
                        "Id" => e.id = text.into(),
                        "Version" => e.version = text.into(),
                        "Title" if !text.is_empty() => e.title = Some(text.into()),
                        "Description" if !text.is_empty() => e.description = Some(text.into()),
                        "Published" => e.published = parse_time(text),
                        "Summary" if !text.is_empty() => e.summary = Some(text.into()),
                        "Tags" if !text.is_empty() => e.tags = Some(text.into()),
                        "ProjectUrl" if !text.is_empty() => e.project_url = Some(text.into()),
                        "ReleaseNotes" if !text.is_empty() => e.release_notes = Some(text.into()),
                        "IsPrerelease" => e.prerelease = text.eq_ignore_ascii_case("true"),
                        "Listed" => e.listed = !text.eq_ignore_ascii_case("false"),
                        "IsApproved" => approved = Some(text.eq_ignore_ascii_case("true")),
                        "PackageStatus" if !text.is_empty() => status = Some(text.into()),
                        "PackageHash" if !text.is_empty() => hash = Some(text.to_string()),
                        "PackageHashAlgorithm" if !text.is_empty() => {
                            algo = Some(text.to_ascii_lowercase())
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    // Chocolatey's Search() leaves out d:Id: the Atom title is the package id there.
    if e.id.is_empty() {
        e.id = atom_title.unwrap_or_default();
    }
    // NuGet marks unlisted packages with a 1900 publish date.
    if let Some(p) = e.published {
        if p.format("%Y").to_string() == "1900" {
            e.listed = false;
            e.published = None;
        }
    }
    e.moderated_ok = match status.as_deref() {
        Some(s) => Some(matches!(
            s.to_ascii_lowercase().as_str(),
            "approved" | "exempted"
        )),
        None => approved,
    };
    if let Some(h) = hash {
        e.package_hash = Some((algo.unwrap_or_else(|| "sha512".into()), h));
    }
    e
}

async fn all_pages(c: &FeedClient, first: String) -> Result<Vec<Entry>> {
    let mut url = first;
    let mut out = Vec::new();
    for _ in 0..MAX_PAGES {
        let (entries, next) = parse_page(&c.get_text(&url, ATOM).await?)?;
        out.extend(entries);
        match next {
            Some(n) if n != url => url = n,
            _ => return Ok(out),
        }
    }
    Ok(out)
}

fn odata_str(s: &str) -> String {
    enc(&format!("'{}'", s.replace('\'', "''")))
}

/// What the feed says about each version of a package, in the feed's order.
async fn entries(c: &FeedClient, id: &str) -> Result<Vec<Entry>> {
    let url = join(
        &c.cfg.url,
        &format!("FindPackagesById()?id={}", odata_str(id)),
    );
    let entries = all_pages(c, url).await?;
    if entries.is_empty() {
        return Err(FeedError::NotFound(id.into()));
    }
    Ok(entries
        .into_iter()
        .filter(|e| e.id.is_empty() || e.id.eq_ignore_ascii_case(id))
        .collect())
}

pub async fn releases(c: &FeedClient, id: &str) -> Result<Vec<Release>> {
    let all = entries(c, id).await?;
    Ok(all
        .into_iter()
        .filter(|e| e.listed)
        .map(|e| Release::new(e.version, e.published, e.release_notes, None))
        .collect())
}

pub async fn versions(c: &FeedClient, id: &str) -> Result<Vec<UpstreamVersion>> {
    Ok(entries(c, id)
        .await?
        .into_iter()
        .map(|e| UpstreamVersion {
            prerelease: e.prerelease || crate::version::is_prerelease(&e.version),
            version: e.version,
            published_at: e.published,
            listed: e.listed,
            moderated_ok: e.moderated_ok,
            download_url: e.download_url,
            package_hash: e.package_hash,
        })
        .collect())
}

pub async fn search(
    c: &FeedClient,
    query: &str,
    skip: usize,
    limit: usize,
) -> Result<Vec<FeedPackage>> {
    let url = join(
        &c.cfg.url,
        &format!(
            "Search()?searchTerm={}&targetFramework=%27%27&includePrerelease=false&$filter=IsLatestVersion&$skip={}&$top={}",
            odata_str(query),
            skip.min(100_000),
            limit.clamp(1, 100)
        ),
    );
    let (entries, _) = parse_page(&c.get_text(&url, ATOM).await?)?;
    Ok(newest_per_id(entries)
        .into_iter()
        .take(limit)
        .map(|e| FeedPackage {
            name: e.title.clone().unwrap_or_else(|| e.id.clone()),
            id: e.id,
            latest_version: Some(e.version),
            publisher: e.authors,
            description: e.description,
        })
        .collect())
}

/// Search answers can list several versions of a package: keep the newest of each, in the
/// feed's order.
fn newest_per_id(entries: Vec<Entry>) -> Vec<Entry> {
    let mut out: Vec<Entry> = Vec::new();
    for e in entries.into_iter().filter(|e| !e.id.is_empty()) {
        match out.iter_mut().find(|o| o.id.eq_ignore_ascii_case(&e.id)) {
            Some(o) if crate::version::compare(&e.version, &o.version).is_gt() => *o = e,
            Some(_) => {}
            None => out.push(e),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_entries_without_an_id_property() {
        // Chocolatey's Search(): no d:Id, the Atom title is the id, several versions listed.
        let xml = r#"<feed xmlns="http://www.w3.org/2005/Atom" xmlns:d="http://schemas.microsoft.com/ado/2007/08/dataservices" xmlns:m="http://schemas.microsoft.com/ado/2007/08/dataservices/metadata">
<entry><title type="text">7zip</title><m:properties><d:Version>24.8.0</d:Version><d:Title>7-Zip</d:Title></m:properties></entry>
<entry><title type="text">7zip</title><m:properties><d:Version>25.0.0</d:Version><d:Title>7-Zip</d:Title></m:properties></entry>
<entry><title type="text">7zip.install</title><m:properties><d:Version>25.0.0</d:Version><d:Title>7-Zip (Install)</d:Title></m:properties></entry>
</feed>"#;
        let (entries, _) = parse_page(xml).unwrap();
        assert_eq!(entries[0].id, "7zip");
        assert_eq!(entries[0].title.as_deref(), Some("7-Zip"));
        let n = newest_per_id(entries);
        assert_eq!(n.len(), 2);
        assert_eq!(
            (n[0].id.as_str(), n[0].version.as_str()),
            ("7zip", "25.0.0")
        );
    }

    const PAGE: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<feed xml:base="https://community.chocolatey.org/api/v2/" xmlns="http://www.w3.org/2005/Atom" xmlns:d="http://schemas.microsoft.com/ado/2007/08/dataservices" xmlns:m="http://schemas.microsoft.com/ado/2007/08/dataservices/metadata">
  <title type="text">FindPackagesById</title>
  <entry>
    <title type="text">7zip</title>
    <author><name>Igor Pavlov</name></author>
    <content type="application/zip" src="https://community.chocolatey.org/api/v2/package/7zip/24.8.0" />
    <m:properties>
      <d:Id>7zip</d:Id>
      <d:Version>24.8.0</d:Version>
      <d:Title>7-Zip</d:Title>
      <d:Description>7-Zip is a file archiver.</d:Description>
      <d:IsPrerelease m:type="Edm.Boolean">false</d:IsPrerelease>
      <d:Published m:type="Edm.DateTime">2024-08-12T19:26:59.473</d:Published>
      <d:PackageStatus>Approved</d:PackageStatus>
      <d:PackageHash>abc=</d:PackageHash>
      <d:PackageHashAlgorithm>SHA512</d:PackageHashAlgorithm>
    </m:properties>
  </entry>
  <entry>
    <title type="text">7zip</title>
    <content type="application/zip" src="https://community.chocolatey.org/api/v2/package/7zip/24.9.0" />
    <m:properties>
      <d:Id>7zip</d:Id>
      <d:Version>24.9.0</d:Version>
      <d:IsPrerelease m:type="Edm.Boolean">false</d:IsPrerelease>
      <d:Published m:type="Edm.DateTime">2024-11-30T10:00:00</d:Published>
      <d:PackageStatus>Submitted</d:PackageStatus>
    </m:properties>
  </entry>
  <entry>
    <title type="text">7zip</title>
    <m:properties>
      <d:Id>7zip</d:Id>
      <d:Version>23.1.0</d:Version>
      <d:Published m:type="Edm.DateTime">1900-01-01T00:00:00</d:Published>
    </m:properties>
  </entry>
  <link rel="next" href="https://community.chocolatey.org/api/v2/FindPackagesById?id='7zip'&amp;$skiptoken='7zip','23.1.0'" />
</feed>"#;

    #[test]
    fn parses_chocolatey_page() {
        let (e, next) = parse_page(PAGE).unwrap();
        assert_eq!(e.len(), 3);
        assert_eq!(e[0].version, "24.8.0");
        assert_eq!(e[0].title.as_deref(), Some("7-Zip"));
        assert_eq!(e[0].authors.as_deref(), Some("Igor Pavlov"));
        assert_eq!(e[0].moderated_ok, Some(true));
        assert_eq!(
            e[0].published.unwrap().to_rfc3339(),
            "2024-08-12T19:26:59.473+00:00"
        );
        assert_eq!(e[0].package_hash, Some(("sha512".into(), "abc=".into())));
        assert_eq!(e[1].moderated_ok, Some(false));
        assert!(!e[2].listed);
        assert!(e[2].published.is_none());
        assert!(next.unwrap().contains("skiptoken"));
    }
}
