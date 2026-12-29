// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Microsoft Update Catalog (`catalog.update.microsoft.com`) reader for driver discovery on
//! staging (PLAN.md, "Driver updates from Windows Update").
//!
//! The catalog has no published API: this reads its HTML search and detail pages and its
//! download dialog (spike of 1 Dec 2026, findings in PLAN.md). Only staging calls it, through a
//! [`FeedClient`] whose URL is the catalog's base, so the usual network rules apply (HTTPS,
//! proxy, public addresses only for download links).
//!
//! - [`search`] reads page 1 of a search. Paging and sorting are ASP.NET postbacks that the
//!   catalog refuses from a plain client, so callers narrow the query instead
//!   ([`query_for`]: hardware ID plus a year).
//! - [`details`] reads one update's detail page, including every supported hardware ID.
//! - [`download_files`] asks the download dialog for the file links, SHA-1 and SHA-256, and
//!   accepts only links on Microsoft's download hosts.
//! - [`choose`] picks the entry to offer among the many submissions of one driver version.
//!
//! The parsers return [`FeedError::Parse`] when a page no longer looks as expected, so a change
//! of the site shows up as an error (the staging canary), never as "no drivers".

use crate::{FeedClient, FeedError, Result};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

/// The catalog's address.
pub const DEFAULT_BASE: &str = "https://www.catalog.update.microsoft.com";

/// Most rows a search page shows; a full page means the query should be narrowed.
pub const PAGE_ROWS: usize = 25;

/// One row of a search result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SearchRow {
    pub update_id: String,
    pub title: String,
    pub products: String,
    /// e.g. `Drivers (Networking)`.
    pub classification: String,
    pub last_updated: Option<NaiveDate>,
    pub version: Option<String>,
    pub size: Option<u64>,
}

/// Page 1 of a search.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct SearchPage {
    pub rows: Vec<SearchRow>,
    /// Total matches the catalog reports (it caps at 1000).
    pub total: Option<u32>,
}

impl SearchPage {
    /// More matches than this page shows.
    pub fn truncated(&self) -> bool {
        self.total.is_some_and(|t| t as usize > self.rows.len())
    }
}

/// An update's detail page.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Details {
    pub update_id: String,
    pub title: String,
    pub description: Option<String>,
    pub last_modified: Option<NaiveDate>,
    pub size: Option<String>,
    /// `AMD64`, `X86`, `ARM64`; empty when the page lists none.
    pub architectures: Vec<String>,
    pub classification: Option<String>,
    /// e.g. `Windows 11 Client, version 24H2 and later, Servicing Drivers`.
    pub products: Vec<String>,
    /// Who submitted it (an OEM, or the driver's provider).
    pub company: Option<String>,
    pub manufacturer: Option<String>,
    /// e.g. `Networking`, `Display`, `Firmware`.
    pub driver_class: Option<String>,
    pub models: Vec<String>,
    pub provider: Option<String>,
    pub version: Option<String>,
    pub version_date: Option<NaiveDate>,
    /// Lower case, as the catalog lists them.
    pub hardware_ids: Vec<String>,
    pub restart_behavior: Option<String>,
    pub may_request_user_input: Option<bool>,
}

/// One file of an update, from the download dialog.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DownloadFile {
    pub url: String,
    pub file_name: String,
    /// Hex.
    pub sha1: Option<String>,
    /// Hex.
    pub sha256: Option<String>,
}

/// The search text for a hardware ID, narrowed by a year (the catalog matches every word, and
/// the year matches the date columns).
pub fn query_for(hardware_id: &str, year: Option<i32>) -> String {
    match year {
        Some(y) => format!("{} {y}", hardware_id.trim()),
        None => hardware_id.trim().to_string(),
    }
}

fn base(c: &FeedClient) -> &str {
    c.cfg.url.trim_end_matches('/')
}

/// Search the catalog; the first page.
pub async fn search(c: &FeedClient, query: &str) -> Result<SearchPage> {
    search_page(c, query, 0).await
}

/// One page of a search (0-based, 25 rows each). Since 2 Dec 2026 the catalog pages with the
/// `p` query parameter (before, paging was an ASP.NET postback a plain client couldn't use).
pub async fn search_page(c: &FeedClient, query: &str, page: u32) -> Result<SearchPage> {
    let mut url = format!(
        "{}/Search.aspx?q={}",
        base(c),
        url::form_urlencoded::byte_serialize(query.as_bytes()).collect::<String>()
    );
    if page > 0 {
        url.push_str(&format!("&p={page}"));
    }
    parse_search(&c.get_text(&url, "text/html").await?)
}

/// A search known to return results while the catalog works, to tell a changed page from an
/// odd answer to one query.
pub const CANARY_QUERY: &str = "PCI\\VEN_8086&DEV_15BB";

/// Read an update's detail page.
pub async fn details(c: &FeedClient, update_id: &str) -> Result<Details> {
    let id = guid(update_id)
        .ok_or_else(|| FeedError::Refused(format!("{update_id}: not an update ID")))?;
    let url = format!("{}/ScopedViewInline.aspx?updateid={id}", base(c));
    let d = parse_details(&c.get_text(&url, "text/html").await?)?;
    if d.update_id != id {
        return Err(FeedError::Parse(format!(
            "detail page for {id} names {}",
            d.update_id
        )));
    }
    Ok(d)
}

/// The update's files from the download dialog, only links on Microsoft's download hosts (or
/// the lab feed's own host).
pub async fn download_files(c: &FeedClient, update_id: &str) -> Result<Vec<DownloadFile>> {
    let id = guid(update_id)
        .ok_or_else(|| FeedError::Refused(format!("{update_id}: not an update ID")))?;
    let body = format!(r#"[{{"size":0,"languages":"","uidInfo":"{id}","updateID":"{id}"}}]"#);
    let url = format!("{}/DownloadDialog.aspx", base(c));
    let text = c
        .post_form_text(&url, &[("updateIDs", body.as_str())])
        .await?;
    let files = parse_download(&text)?;
    for f in &files {
        if !download_host_allowed(&f.url, c.lab_host()) {
            return Err(FeedError::Refused(format!(
                "{}: not a Microsoft download host",
                f.url
            )));
        }
    }
    Ok(files)
}

/// Links the download dialog may hand out: HTTPS on Windows Update's download hosts, or the lab
/// feed's own loopback host.
pub fn download_host_allowed(url: &str, lab_host: Option<&str>) -> bool {
    let Some(u) = crate::net::parse(url) else {
        return false;
    };
    if lab_host.is_some() && crate::net::allowed(&u, lab_host) && u.scheme() == "http" {
        return true;
    }
    if u.scheme() != "https" {
        return false;
    }
    let Some(host) = u.host_str().map(str::to_ascii_lowercase) else {
        return false;
    };
    [
        "windowsupdate.com",
        "delivery.mp.microsoft.com",
        "update.microsoft.com",
    ]
    .iter()
    .any(|d| host == *d || host.ends_with(&format!(".{d}")))
}

/// Where a file of the offline update catalog (wsusscn2.cab) is downloaded: the same path over
/// HTTPS on Microsoft's own download hosts, `None` for an address anywhere else. The catalog has
/// `http://` addresses, and plain HTTP is never fetched. Two of its hosts are swapped for the ones
/// the Update Catalog's download dialog hands out for the same files over HTTPS.
pub fn update_file_url(catalog_url: &str) -> Option<String> {
    let u = crate::net::parse(catalog_url)?;
    // A port of its own has no business in a catalog address.
    if u.port().is_some() {
        return None;
    }
    let host = u.host_str()?.to_ascii_lowercase();
    let host = match host.as_str() {
        "download.windowsupdate.com"
        | "www.download.windowsupdate.com"
        | "au.download.windowsupdate.com" => "catalog.s.download.windowsupdate.com",
        "dl.delivery.mp.microsoft.com" => "catalog.sf.dl.delivery.mp.microsoft.com",
        h => h,
    };
    let mut url = format!("https://{host}{}", u.path());
    if let Some(q) = u.query() {
        url.push('?');
        url.push_str(q);
    }
    download_host_allowed(&url, None).then_some(url)
}

/// Entries that are a hardware maker's unfilled submission template rather than a driver (seen
/// on 2 Dec 2026: titles starting "<Your manufacturer name> - Display - 16.49.9.22").
pub fn is_placeholder(title: &str) -> bool {
    let t = title.trim_start().to_ascii_lowercase();
    t.starts_with("<your ") || t.starts_with("your manufacturer")
}

/// A lower-case GUID, or `None`.
pub fn guid(s: &str) -> Option<String> {
    let s = s.trim().to_ascii_lowercase();
    let ok = s.len() == 36
        && s.char_indices().all(|(i, ch)| match i {
            8 | 13 | 18 | 23 => ch == '-',
            _ => ch.is_ascii_hexdigit(),
        });
    ok.then_some(s)
}

// ---------------------------------------------------------------------------------------------
// Parsers (pure; tested with pages shaped like the catalog's).

/// Parse a search page.
pub fn parse_search(html: &str) -> Result<SearchPage> {
    let mut page = SearchPage::default();
    if let Some(d) = element_text(html, "ctl00_catalogBody_searchDuration") {
        // "1 - 25 of 748 (page 1 of 30)"
        page.total = d
            .split(" of ")
            .nth(1)
            .and_then(|t| t.split_whitespace().next())
            .and_then(|t| t.parse().ok());
    }
    let mut rest = html;
    while let Some(p) = rest.find("<tr id=\"") {
        let after = &rest[p + 8..];
        let Some(q) = after.find('"') else { break };
        let id_attr = &after[..q];
        rest = &after[q..];
        let Some((gid, r)) = id_attr.split_once("_R") else {
            continue;
        };
        let (Some(gid), true) = (guid(gid), r.chars().all(|c| c.is_ascii_digit())) else {
            continue;
        };
        let cell =
            |n: usize| element_text(html, &format!("{gid}_C{n}_{}", &id_attr[gid.len() + 1..]));
        let title = cell(1).unwrap_or_default();
        if title.is_empty() {
            return Err(FeedError::Parse(format!(
                "catalog row {gid} without a title"
            )));
        }
        page.rows.push(SearchRow {
            update_id: gid.clone(),
            title,
            products: cell(2).unwrap_or_default(),
            classification: cell(3).unwrap_or_default(),
            last_updated: cell(4).and_then(|d| us_date(&d)),
            version: cell(5).filter(|v| !v.is_empty() && v != "n/a"),
            size: element_text(html, &format!("{gid}_originalSize")).and_then(|s| s.parse().ok()),
        });
    }
    // No rows: fine on the "no results" page, or on a results page that lists none (seen for
    // queries the catalog can't search, such as COMPUTER\{GUID} IDs); anything else is a page
    // this reader doesn't know.
    if page.rows.is_empty()
        && !html.contains("ctl00_catalogBody_noResultText")
        && !(html.contains("ctl00_catalogBody_searchString")
            && html.contains("ctl00_catalogBody_ResultsHeaderTable"))
    {
        return Err(FeedError::Parse(
            "catalog search page has neither results nor the no-results text".into(),
        ));
    }
    Ok(page)
}

/// Parse a detail page.
pub fn parse_details(html: &str) -> Result<Details> {
    let id = element_text(html, "ScopedViewHandler_UpdateID")
        .and_then(|s| guid(&s))
        .ok_or_else(|| FeedError::Parse("catalog detail page without an update ID".into()))?;
    let span = |name: &str| {
        element_text(html, &format!("ScopedViewHandler_{name}"))
            .filter(|s| !s.is_empty() && s != "n/a")
    };
    let field = |div: &str| field_text(html, div).filter(|s| !s.is_empty() && s != "n/a");
    let list = |div: &str| -> Vec<String> {
        field(div)
            .map(|s| {
                s.split(',')
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    };
    Ok(Details {
        update_id: id,
        title: span("titleText").unwrap_or_default(),
        description: span("desc"),
        last_modified: span("date").and_then(|d| us_date(&d)),
        size: span("size"),
        architectures: field("archDiv")
            .map(|s| {
                s.split(',')
                    .map(|a| a.trim().to_string())
                    .filter(|a| !a.is_empty())
                    .collect()
            })
            .unwrap_or_default(),
        classification: field("classificationDiv"),
        products: split_products(&field("productsDiv").unwrap_or_default()),
        company: span("company"),
        manufacturer: span("manufacturer"),
        driver_class: span("driverClass"),
        models: list("driverModelDiv"),
        provider: span("driverProvider"),
        version: span("version"),
        version_date: span("versionDate").and_then(|d| us_date(&d)),
        hardware_ids: div_lines(html, "driverhwIDs")
            .into_iter()
            .map(|h| h.to_ascii_lowercase())
            .collect(),
        restart_behavior: span("rebootBehavior"),
        may_request_user_input: span("userInput").and_then(|s| match s.as_str() {
            "Yes" => Some(true),
            "No" => Some(false),
            _ => None,
        }),
    })
}

/// Product names are joined by `, ` but also contain commas ("Windows 11 Client, version 24H2
/// and later, Servicing Drivers"): the page separates them with a line holding only a comma.
fn split_products(s: &str) -> Vec<String> {
    s.split(" , ")
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect()
}

/// Parse the download dialog's script.
pub fn parse_download(text: &str) -> Result<Vec<DownloadFile>> {
    let mut files = Vec::new();
    for n in 0.. {
        let key = |f: &str| js_string(text, &format!("downloadInformation[0].files[{n}].{f}"));
        let Some(url) = key("url") else { break };
        let b64hex = |v: Option<String>| {
            use base64::Engine;
            v.and_then(|s| {
                base64::engine::general_purpose::STANDARD
                    .decode(s.trim())
                    .ok()
            })
            .map(hex::encode)
        };
        files.push(DownloadFile {
            file_name: key("fileName")
                .unwrap_or_else(|| url.rsplit('/').next().unwrap_or_default().to_string()),
            sha1: b64hex(key("digest")),
            sha256: b64hex(key("sha256")).filter(|h| h.len() == 64),
            url,
        });
    }
    if files.is_empty() {
        return Err(FeedError::NotFound(
            "the catalog's download dialog lists no files".into(),
        ));
    }
    Ok(files)
}

// ---------------------------------------------------------------------------------------------
// Choosing among submissions.

/// Compare driver versions (`a.b.c.d`, numeric parts; text parts compare as text, fewer parts
/// as zero).
pub fn compare_driver_versions(a: &str, b: &str) -> Ordering {
    let pa: Vec<&str> = a.trim().split('.').collect();
    let pb: Vec<&str> = b.trim().split('.').collect();
    for i in 0..pa.len().max(pb.len()) {
        let x = pa.get(i).copied().unwrap_or("0");
        let y = pb.get(i).copied().unwrap_or("0");
        let o = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(x), Ok(y)) => x.cmp(&y),
            _ => x.cmp(y),
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

/// What the device is, for [`choose`].
#[derive(Debug, Clone, Default)]
pub struct Target<'a> {
    /// Hardware ID to match (any case).
    pub hardware_id: &'a str,
    /// The computer's manufacturer from inventory, if known.
    pub manufacturer: Option<&'a str>,
    /// Architecture as the catalog writes it (`AMD64`, `ARM64`, `X86`).
    pub architecture: &'a str,
    /// Words the product must contain, e.g. `Windows 11` (empty = any).
    pub product: Option<&'a str>,
}

fn norm(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// Whether the submitter is the computer's own maker (loose: "Dell Inc." vs "Dell").
fn same_company(a: &str, b: &str) -> bool {
    let (a, b) = (norm(a), norm(b));
    let first = |s: &str| s.chars().take(4).collect::<String>();
    !a.is_empty() && !b.is_empty() && (a.contains(&b) || b.contains(&a) || first(&a) == first(&b))
}

/// The newest driver for `t` among `candidates` (by driver date, then by version: makers number
/// their drivers differently), and among that driver's submissions
/// the one to offer: from the computer's maker, else from the driver's provider, else the
/// newest. `None` when nothing matches the hardware ID, architecture and product.
pub fn choose<'a>(candidates: &'a [Details], t: &Target<'_>) -> Option<&'a Details> {
    let hw = t.hardware_id.to_ascii_lowercase();
    let fits: Vec<&Details> = candidates
        .iter()
        .filter(|d| d.hardware_ids.contains(&hw))
        .filter(|d| {
            d.architectures.is_empty()
                || d.architectures
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(t.architecture))
        })
        .filter(|d| {
            t.product.is_none_or(|p| {
                d.products
                    .iter()
                    .any(|x| x.to_ascii_lowercase().contains(&p.to_ascii_lowercase()))
            })
        })
        .filter(|d| d.version.is_some())
        .collect();
    let order = |a: &Details, b: &Details| {
        let v = |d: &Details| d.version.clone().unwrap_or_default();
        let dates = a.version_date.cmp(&b.version_date);
        dates.then_with(|| compare_driver_versions(&v(a), &v(b)))
    };
    let newest = fits.iter().copied().max_by(|a, b| order(a, b))?;
    let same: Vec<&Details> = fits
        .into_iter()
        .filter(|d| order(d, newest) == Ordering::Equal)
        .collect();
    let rank = |d: &Details| {
        let company = d.company.as_deref().unwrap_or_default();
        if t.manufacturer.is_some_and(|m| same_company(company, m)) {
            0
        } else if d
            .provider
            .as_deref()
            .is_some_and(|p| same_company(company, p))
        {
            1
        } else {
            2
        }
    };
    same.into_iter().min_by(|a, b| {
        rank(a)
            .cmp(&rank(b))
            .then_with(|| b.last_modified.cmp(&a.last_modified))
            .then_with(|| a.update_id.cmp(&b.update_id))
    })
}

// ---------------------------------------------------------------------------------------------
// Small HTML helpers: the pages are server-rendered ASP.NET with stable element IDs.

fn us_date(s: &str) -> Option<NaiveDate> {
    NaiveDate::parse_from_str(s.trim(), "%m/%d/%Y").ok()
}

/// Decode the entities the catalog uses.
fn decode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(p) = rest.find('&') {
        out.push_str(&rest[..p]);
        let tail = &rest[p..];
        let end = tail.find(';').filter(|e| *e <= 10);
        let Some(end) = end else {
            out.push('&');
            rest = &tail[1..];
            continue;
        };
        let ent = &tail[1..end];
        let ch = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            "nbsp" => Some(' '),
            "copy" => Some('©'),
            _ => ent
                .strip_prefix("#x")
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| ent.strip_prefix('#').and_then(|d| d.parse().ok()))
                .and_then(char::from_u32),
        };
        match ch {
            Some(c) => {
                out.push(c);
                rest = &tail[end + 1..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Text of markup: tags removed, entities decoded, whitespace collapsed.
fn text_of(inner: &str) -> String {
    let mut t = String::with_capacity(inner.len());
    let mut in_tag = false;
    for c in inner.chars() {
        match c {
            '<' => {
                in_tag = true;
                t.push(' ');
            }
            '>' if in_tag => in_tag = false,
            _ if !in_tag => t.push(c),
            _ => {}
        }
    }
    decode(&t).split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Inner markup of the element whose `id` is `id` (balanced over its own tag name).
fn element_inner<'a>(html: &'a str, id: &str) -> Option<&'a str> {
    let mut from = 0;
    let at = loop {
        let i = from + html[from..].find(id)?;
        let before = &html[..i];
        let quoted = (before.ends_with("id=\"") && html[i + id.len()..].starts_with('"'))
            || (before.ends_with("id='") && html[i + id.len()..].starts_with('\''))
            || (before.ends_with("id = \"") && html[i + id.len()..].starts_with('"'));
        if quoted {
            break i;
        }
        from = i + id.len();
    };
    let open = html[..at].rfind('<')?;
    let name: String = html[open + 1..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase();
    if name.is_empty() {
        return None;
    }
    let start = at + html[at..].find('>')? + 1;
    let lower = html.to_ascii_lowercase();
    let (open_tag, close_tag) = (format!("<{name}"), format!("</{name}"));
    let mut depth = 1;
    let mut pos = start;
    while depth > 0 {
        let o = lower[pos..].find(&open_tag).map(|x| x + pos);
        let c = lower[pos..].find(&close_tag).map(|x| x + pos)?;
        match o {
            Some(o) if o < c => {
                let next = lower.as_bytes().get(o + open_tag.len()).copied();
                if next.is_some_and(|b| {
                    b == b' ' || b == b'>' || b == b'\t' || b == b'\n' || b == b'\r'
                }) {
                    depth += 1;
                }
                pos = o + open_tag.len();
            }
            _ => {
                depth -= 1;
                if depth == 0 {
                    return Some(&html[start..c]);
                }
                pos = c + close_tag.len();
            }
        }
    }
    None
}

fn element_text(html: &str, id: &str) -> Option<String> {
    element_inner(html, id).map(text_of)
}

/// A labelled field: the `<div id>`'s text without its `labelTitle` spans.
fn field_text(html: &str, div: &str) -> Option<String> {
    let inner = element_inner(html, div)?;
    let mut out = String::new();
    let mut rest = inner;
    while let Some(p) = rest.find("<span") {
        let tag_end = match rest[p..].find('>') {
            Some(e) => p + e,
            None => break,
        };
        let is_label = rest[p..tag_end].contains("labelTitle");
        if is_label {
            out.push_str(&rest[..p]);
            let close = rest[tag_end..].find("</span>").map(|c| tag_end + c + 7);
            rest = match close {
                Some(c) => &rest[c..],
                None => "",
            };
        } else {
            out.push_str(&rest[..tag_end + 1]);
            rest = &rest[tag_end + 1..];
        }
    }
    out.push_str(rest);
    Some(text_of(&out))
}

/// The texts of the child `<div>`s of a list box (one hardware ID per child).
fn div_lines(html: &str, id: &str) -> Vec<String> {
    let Some(inner) = element_inner(html, id) else {
        return vec![];
    };
    inner
        .split("<div")
        .skip(1)
        .filter_map(|part| {
            let body = &part[part.find('>')? + 1..];
            let body = body.split("</div>").next()?;
            let t = text_of(body);
            (!t.is_empty()).then_some(t)
        })
        .collect()
}

/// The single-quoted string assigned to `key` in the dialog's script.
fn js_string(text: &str, key: &str) -> Option<String> {
    let p = text.find(key)? + key.len();
    let rest = text[p..].trim_start();
    let rest = rest.strip_prefix('=')?.trim_start();
    let rest = rest.strip_prefix('\'')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.push(chars.next()?),
            '\'' => return Some(out),
            _ => out.push(c),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_numerically() {
        assert_eq!(
            compare_driver_versions("12.19.2.68", "12.19.2.66"),
            Ordering::Greater
        );
        assert_eq!(
            compare_driver_versions("1.9.21.0", "1.9.5.0"),
            Ordering::Greater
        );
        assert_eq!(compare_driver_versions("10.0", "10.0.0.0"), Ordering::Equal);
    }

    #[test]
    fn guids_and_hosts() {
        assert_eq!(
            guid(" 9D6CF3F1-6313-42EC-95FD-7D84B59E6E49 ").as_deref(),
            Some("9d6cf3f1-6313-42ec-95fd-7d84b59e6e49")
        );
        assert!(guid("9d6cf3f1-6313-42ec-95fd-7d84b59e6e4").is_none());
        assert!(guid("../../etc/passwd-0000-0000-0000-00000000").is_none());
        assert!(download_host_allowed(
            "https://catalog.s.download.windowsupdate.com/c/msdownload/update/driver/drvs/x.cab",
            None
        ));
        assert!(!download_host_allowed(
            "http://catalog.s.download.windowsupdate.com/x.cab",
            None
        ));
        assert!(!download_host_allowed(
            "https://windowsupdate.com.evil.example/x.cab",
            None
        ));
        assert!(!download_host_allowed(
            "https://evilwindowsupdate.com/x.cab",
            None
        ));
        assert!(download_host_allowed(
            "http://127.0.0.1:9000/x.cab",
            Some("127.0.0.1")
        ));
        assert!(!download_host_allowed("http://127.0.0.1:9000/x.cab", None));
    }

    #[test]
    fn catalog_files_are_fetched_from_microsoft_over_https() {
        let to = |u: &str| update_file_url(u);
        assert_eq!(
            to("http://download.windowsupdate.com/c/msdownload/update/a.msu").as_deref(),
            Some("https://catalog.s.download.windowsupdate.com/c/msdownload/update/a.msu")
        );
        assert_eq!(
            to("http://dl.delivery.mp.microsoft.com/filestreamingservice/files/x?P1=2").as_deref(),
            Some(
                "https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/x?P1=2"
            )
        );
        assert_eq!(
            to("https://catalog.s.download.windowsupdate.com/d/b.cab").as_deref(),
            Some("https://catalog.s.download.windowsupdate.com/d/b.cab")
        );
        for refused in [
            "http://windowsupdate.com.evil.example/a.msu",
            "http://127.0.0.1/a.msu",
            "http://download.windowsupdate.com:8080/a.msu",
            "http://user:pw@download.windowsupdate.com/a.msu",
            "/a.msu",
        ] {
            assert!(to(refused).is_none(), "{refused}");
        }
    }

    #[test]
    fn query_adds_the_year() {
        assert_eq!(
            query_for("PCI\\VEN_8086&DEV_15BB", Some(2026)),
            "PCI\\VEN_8086&DEV_15BB 2026"
        );
    }

    #[test]
    fn entities_decode() {
        assert_eq!(
            decode("A &amp; B &#39;x&#39; &lt;&gt; &#x41;"),
            "A & B 'x' <> A"
        );
        assert_eq!(decode("AT&T"), "AT&T");
    }
}
