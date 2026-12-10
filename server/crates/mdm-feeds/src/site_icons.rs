// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The icons a web site offers for itself (docs/contracts/v1.md §28.3): its web app manifest, its
//! `apple-touch-icon` and `icon` links, and the well-known files browsers ask for. Every request
//! goes out as a site-supplied link: no credential, HTTPS only, public addresses only, checked on
//! every redirect ([`crate::net`]). The page is only scanned for `<link>` tags, never run; whoever
//! uses the files decodes them with limits.

use crate::{fetch, net, FeedClient, FeedConfig, FeedError, FeedKind, Result};
use reqwest::Url;

/// How much of the start page is read: the head is at its start.
const MAX_PAGE: usize = 1 << 20;
const MAX_MANIFEST: u64 = 1 << 20;
/// Largest icon file kept.
pub const MAX_ICON: u64 = 2 << 20;
/// Icon files downloaded per site.
const MAX_FILES: usize = 5;
/// Requests for icon files per site, however many links it has.
const MAX_TRIES: usize = 10;
/// What an SVG counts as, in pixels: better than an `apple-touch-icon`, behind a manifest's large
/// PNG (SVG favicons are often drawn for a 16-pixel tab).
const SVG_PX: u32 = 256;

/// An icon a site names, before it is downloaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub url: String,
    /// Larger is tried first.
    score: u32,
}

/// A downloaded icon file.
#[derive(Debug, Clone)]
pub struct Found {
    pub url: String,
    pub bytes: Vec<u8>,
    pub media_type: &'static str,
}

/// A client with no configured host of its own, so every address is treated as site-supplied.
/// `lab` also allows plain http on 127.0.0.1 (tests only).
pub fn client(egress: net::Egress, lab: bool) -> FeedClient {
    let url = if lab {
        "http://127.0.0.1:1/"
    } else {
        "https://site-icons.invalid/"
    };
    FeedClient::new(
        FeedKind::Unknown,
        FeedConfig {
            kind: None,
            url: url.into(),
            credential: None,
            credential_prev: None,
            options: serde_json::Value::Null,
            egress,
        },
    )
}

/// PNG, ICO or SVG, judged by the first bytes.
fn media_type(b: &[u8]) -> Option<&'static str> {
    match crate::matching::icon_type(b) {
        Some(t @ ("image/png" | "image/x-icon")) => Some(t),
        Some(_) => None,
        None => {
            let head = String::from_utf8_lossy(&b[..b.len().min(1024)]).to_ascii_lowercase();
            // An HTML error page may hold an inline <svg>.
            (head.contains("<svg") && !head.contains("<html") && !head.contains("<!doctype html"))
                .then_some("image/svg+xml")
        }
    }
}

/// The site's icons, best first. An error only when the site can't be reached at all or has none.
pub async fn find(c: &FeedClient, start_url: &str) -> Result<Vec<Found>> {
    let start = net::parse(start_url)
        .ok_or_else(|| FeedError::Refused(format!("not a usable URL: {start_url}")))?;
    let mut links = Vec::new();
    let mut page_error = None;
    match page(c, &start).await {
        Ok((at, html)) => {
            // A page on another site (a sign-in page the start address redirects to) has that
            // site's icons: only used when the web app's own site has none.
            let own = same_site(&start, &at);
            let (icons, manifest) = scan(&html, &at);
            let mut all = icons;
            if let Some(m) = manifest {
                if let Ok(d) = fetch::download(c, m.as_str(), MAX_MANIFEST).await {
                    all.extend(manifest_icons(&d.bytes, &m));
                }
            }
            if !own {
                for l in &mut all {
                    l.score /= 100;
                }
            }
            links.extend(all);
        }
        // A page that needs signing in still has its favicon.
        Err(e @ (FeedError::Status { .. } | FeedError::NotFound(_))) => page_error = Some(e),
        Err(e) => return Err(e),
    }
    for (path, score) in [("/apple-touch-icon.png", 15), ("/favicon.ico", 12)] {
        if let Ok(u) = start.join(path) {
            links.push(Link {
                url: u.to_string(),
                score,
            });
        }
    }
    links.sort_by_key(|l| std::cmp::Reverse(l.score));
    let mut seen = std::collections::HashSet::new();
    links.retain(|l| seen.insert(l.url.clone()));
    let mut out = Vec::new();
    for l in links.into_iter().take(MAX_TRIES) {
        if out.len() == MAX_FILES {
            break;
        }
        let Ok(d) = fetch::download(c, &l.url, MAX_ICON).await else {
            continue;
        };
        if let Some(media_type) = media_type(&d.bytes) {
            out.push(Found {
                url: l.url,
                bytes: d.bytes,
                media_type,
            });
        }
    }
    if out.is_empty() {
        return Err(page_error.unwrap_or_else(|| {
            FeedError::NotFound(format!(
                "{} names no PNG, ICO or SVG icon",
                start.host_str().unwrap_or_default()
            ))
        }));
    }
    Ok(out)
}

/// The start page's beginning and the address it was read from.
async fn page(c: &FeedClient, start: &Url) -> Result<(Url, String)> {
    let mut resp = c.get(start.as_str(), "text/html,*/*;q=0.5").await?;
    let at = resp.url().clone();
    let mut bytes = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        bytes.extend_from_slice(&chunk[..chunk.len().min(MAX_PAGE - bytes.len())]);
        if bytes.len() >= MAX_PAGE {
            break;
        }
    }
    Ok((at, String::from_utf8_lossy(&bytes).into_owned()))
}

/// Same host, or one is a subdomain of the other, or both are under the same parent of at least
/// two labels. An IP address is only the same site as itself.
fn same_site(a: &Url, b: &Url) -> bool {
    let (Some(a), Some(b)) = (a.domain(), b.domain()) else {
        return a.host().is_some() && a.host() == b.host();
    };
    if a == b || a.ends_with(&format!(".{b}")) || b.ends_with(&format!(".{a}")) {
        return true;
    }
    match (a.split_once('.'), b.split_once('.')) {
        (Some((_, pa)), Some((_, pb))) => pa == pb && pa.contains('.'),
        _ => false,
    }
}

fn unescape(v: &str) -> String {
    v.replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x2F;", "/")
        .replace("&#x2f;", "/")
        .replace("&amp;", "&")
}

/// The attributes of the tag whose name ends at the start of `s`, and what follows the tag.
fn attributes(s: &str) -> (Vec<(String, String)>, &str) {
    let mut out = Vec::new();
    let mut rest = s;
    loop {
        rest = rest.trim_start_matches(|c: char| c.is_whitespace() || c == '/');
        if rest.is_empty() {
            return (out, rest);
        }
        if let Some(r) = rest.strip_prefix('>') {
            return (out, r);
        }
        let end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '=' | '>' | '/'))
            .unwrap_or(rest.len());
        let name = rest[..end].to_ascii_lowercase();
        rest = rest[end..].trim_start();
        let mut value = "";
        if let Some(r) = rest.strip_prefix('=') {
            let r = r.trim_start();
            match r.chars().next() {
                Some(q @ ('"' | '\'')) => {
                    let r = &r[1..];
                    let e = r.find(q).unwrap_or(r.len());
                    value = &r[..e];
                    rest = r.get(e + 1..).unwrap_or("");
                }
                _ => {
                    let e = r
                        .find(|c: char| c.is_whitespace() || c == '>')
                        .unwrap_or(r.len());
                    value = &r[..e];
                    rest = &r[e..];
                }
            }
        }
        out.push((name, unescape(value)));
    }
}

/// The largest side in a `sizes` value (`"48x48 96x96"`, `any` = scalable).
fn largest(sizes: &str) -> Option<u32> {
    sizes
        .split_whitespace()
        .filter_map(|s| {
            let s = s.to_ascii_lowercase();
            if s == "any" {
                return Some(SVG_PX);
            }
            let (w, h) = s.split_once('x')?;
            Some(w.parse::<u32>().ok()?.min(h.parse().ok()?))
        })
        .max()
}

fn is_svg(url: &Url, media: &str) -> bool {
    media.contains("svg") || url.path().to_ascii_lowercase().ends_with(".svg")
}

/// Pages and manifests may only lead to `http(s)` files (`data:` icons are skipped).
fn join(base: &Url, href: &str) -> Option<Url> {
    let href = href.trim();
    if href.is_empty() {
        return None;
    }
    let u = base.join(href).ok()?;
    matches!(u.scheme(), "https" | "http").then_some(u)
}

/// Icon links and the manifest's address in a page.
fn scan(html: &str, at: &Url) -> (Vec<Link>, Option<Url>) {
    let mut base = at.clone();
    let mut links = Vec::new();
    let mut manifest = None;
    // Same byte offsets as `html`.
    let lower = html.to_ascii_lowercase();
    let mut rest = html;
    while let Some(i) = rest.find('<') {
        rest = &rest[i..];
        if let Some(r) = rest.strip_prefix("<!--") {
            rest = r.find("-->").map_or("", |e| &r[e + 3..]);
            continue;
        }
        let name_end = rest[1..]
            .find(|c: char| !c.is_ascii_alphanumeric())
            .map_or(rest.len(), |e| e + 1);
        let name = rest[1..name_end].to_ascii_lowercase();
        rest = &rest[name_end..];
        match name.as_str() {
            "script" | "style" => {
                // Their text may hold things that look like tags.
                let at = html.len() - rest.len();
                rest = lower[at..]
                    .find(&format!("</{name}"))
                    .map_or("", |e| &rest[e..]);
            }
            "base" => {
                let (a, r) = attributes(rest);
                rest = r;
                if let Some(u) = a
                    .iter()
                    .find(|(k, _)| k == "href")
                    .and_then(|(_, v)| join(at, v))
                {
                    base = u;
                }
            }
            "link" => {
                let (a, r) = attributes(rest);
                rest = r;
                let get = |n: &str| a.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str());
                let rel = get("rel").unwrap_or("").to_ascii_lowercase();
                let Some(u) = get("href").and_then(|h| join(&base, h)) else {
                    continue;
                };
                let has = |w: &str| rel.split_whitespace().any(|r| r == w);
                if has("manifest") {
                    manifest.get_or_insert(u);
                    continue;
                }
                let apple = has("apple-touch-icon") || has("apple-touch-icon-precomposed");
                if !apple && !has("icon") {
                    continue;
                }
                let px = if is_svg(&u, get("type").unwrap_or("")) {
                    SVG_PX
                } else {
                    get("sizes")
                        .and_then(largest)
                        .unwrap_or(if apple { 180 } else { 32 })
                };
                links.push(Link {
                    url: u.to_string(),
                    score: px.min(512) * 10 + if apple { 200 } else { 100 },
                });
            }
            _ => {}
        }
    }
    (links, manifest)
}

/// The icons of a web app manifest (W3C); `monochrome` ones are only outlines and are left out.
fn manifest_icons(bytes: &[u8], at: &Url) -> Vec<Link> {
    let Ok(m) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return vec![];
    };
    let mut out = Vec::new();
    for i in m["icons"].as_array().into_iter().flatten() {
        let purpose = i["purpose"].as_str().unwrap_or("any").to_ascii_lowercase();
        let has = |w: &str| purpose.split_whitespace().any(|p| p == w);
        if !has("any") && !has("maskable") {
            continue;
        }
        let Some(u) = i["src"].as_str().and_then(|s| join(at, s)) else {
            continue;
        };
        let px = if is_svg(&u, i["type"].as_str().unwrap_or("")) {
            SVG_PX
        } else {
            i["sizes"].as_str().and_then(largest).unwrap_or(128)
        };
        // A maskable icon has wide margins: behind a plain one of the same size.
        out.push(Link {
            url: u.to_string(),
            score: px.min(512) * 10 + if has("any") { 300 } else { 0 },
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{http::header, routing::get, Router};

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn reads_links_the_way_pages_write_them() {
        let html = r#"<!DOCTYPE html><HTML><head>
            <!-- <link rel="icon" href="/commented.png"> -->
            <script>document.write('<link rel="icon" href="/script.png">')</script>
            <base href="/static/">
            <LINK REL='shortcut icon' HREF=fav.ico>
            <link rel="icon" type="image/svg+xml" href="a.svg?x=1&amp;y=2"/>
            <link rel="apple-touch-icon" sizes="120x120 180x180" href="//cdn.example.com/t.png">
            <link rel="mask-icon" href="/mask.svg"><link rel=icon href="data:image/png;base64,AAAA">
            <link rel="manifest" href="/app.webmanifest" crossorigin>"#;
        let (mut l, m) = scan(html, &url("https://www.example.com/app/"));
        l.sort_by_key(|l| std::cmp::Reverse(l.score));
        assert_eq!(
            l.iter().map(|l| l.url.as_str()).collect::<Vec<_>>(),
            [
                "https://www.example.com/static/a.svg?x=1&y=2",
                "https://cdn.example.com/t.png",
                "https://www.example.com/static/fav.ico",
            ]
        );
        assert_eq!(
            m.unwrap().as_str(),
            "https://www.example.com/app.webmanifest"
        );
        // Broken markup ends the scan, never panics.
        for bad in [
            "<",
            "<link",
            "<link rel=",
            "<link rel='icon",
            "<!--",
            "<script>",
            "<é",
        ] {
            scan(bad, &url("https://example.com/"));
        }
    }

    #[test]
    fn manifest_icons_are_ranked_by_size_and_purpose() {
        let m = br#"{"icons": [{"src": "s.png", "sizes": "48x48"},
            {"src": "mask.png", "sizes": "512x512", "purpose": "maskable"},
            {"src": "/l.png", "sizes": "192x192 512x512"},
            {"src": "mono.svg", "purpose": "monochrome"}, {"sizes": "1x1"}]}"#;
        let mut l = manifest_icons(m, &url("https://example.com/a/m.json"));
        l.sort_by_key(|l| std::cmp::Reverse(l.score));
        assert_eq!(
            l.iter().map(|l| l.url.as_str()).collect::<Vec<_>>(),
            [
                "https://example.com/l.png",
                "https://example.com/a/mask.png",
                "https://example.com/a/s.png"
            ]
        );
        assert!(manifest_icons(b"<html>", &url("https://example.com/")).is_empty());
    }

    #[test]
    fn sites() {
        let s = |a: &str, b: &str| same_site(&url(a), &url(b));
        assert!(s("https://example.com/", "https://www.example.com/x"));
        assert!(s("https://a.example.com/", "https://b.example.com/"));
        assert!(!s("https://example.com/", "https://login.other.com/"));
        assert!(!s("https://a.com/", "https://b.com/"));
        assert!(!s("http://10.0.0.1/", "http://11.0.0.1/"));
        assert!(s("http://10.0.0.1/", "http://10.0.0.1/icon"));
        assert!(!s("http://10.0.0.1/", "https://example.com/"));
    }

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\nrest";

    async fn serve(app: Router) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        base
    }

    #[tokio::test]
    async fn finds_the_manifest_icon_first_and_skips_what_is_no_image() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let html = r#"<link rel="manifest" href="m.json"><link rel="apple-touch-icon" href="gone.png"><link rel="icon" sizes="64x64" href="page.png">"#;
        let base = serve(
            Router::new()
                .route(
                    "/app/",
                    get(move || async move { ([(header::CONTENT_TYPE, "text/html")], html) }),
                )
                .route(
                    "/app/m.json",
                    get(|| async { r#"{"icons":[{"src":"big.png","sizes":"512x512"}]}"# }),
                )
                .route("/app/big.png", get(|| async { PNG }))
                // An error page answered with 200.
                .route(
                    "/app/page.png",
                    get(|| async { "<!doctype html><html><svg></svg></html>" }),
                )
                .route("/favicon.ico", get(|| async { [0u8, 0, 1, 0, 1, 0] })),
        )
        .await;
        let c = client(Default::default(), true);
        let f = find(&c, &format!("{base}/app/")).await.unwrap();
        assert_eq!(
            f.iter()
                .map(|f| f.url.replace(&base, ""))
                .collect::<Vec<_>>(),
            ["/app/big.png", "/favicon.ico"]
        );
        assert_eq!(f[1].media_type, "image/x-icon");
        // Outside tests loopback, and any address inside the network, is refused.
        let c = client(Default::default(), false);
        for bad in [
            &*format!("{base}/app/"),
            "https://127.0.0.1/",
            "https://10.0.0.8/",
        ] {
            assert!(
                matches!(find(&c, bad).await, Err(FeedError::Refused(_))),
                "{bad}"
            );
        }
    }

    #[tokio::test]
    async fn a_page_behind_sign_in_still_has_its_favicon() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let base = serve(
            Router::new()
                .route("/", get(|| async { axum::http::StatusCode::UNAUTHORIZED }))
                .route("/favicon.ico", get(|| async { PNG })),
        )
        .await;
        let c = client(Default::default(), true);
        assert_eq!(find(&c, &format!("{base}/")).await.unwrap().len(), 1);
        let base = serve(Router::new().route("/", get(|| async { "<p>plain</p>" }))).await;
        assert!(matches!(
            find(&c, &format!("{base}/")).await,
            Err(FeedError::NotFound(_))
        ));
    }
}
