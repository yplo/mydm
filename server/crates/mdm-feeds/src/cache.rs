// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! On-disk cache of feed index files (owner, 5 Dec 2026: cache the feeds for the local lab
//! container, so a new database or a rebuilt image doesn't fetch every index again).
//!
//! Only with `MDM_FEED_CACHE_DIR` set (staging; the lab container mounts the main checkout's
//! `.lab/feed-cache`). Each index URL keeps its body and the `ETag` / `Last-Modified` it came
//! with; the next read asks the feed with `If-None-Match` / `If-Modified-Since` and uses the
//! stored body on `304 Not Modified`. Nothing is trusted because it was cached: callers check
//! index signatures (apt `InRelease`, rpm `repomd.xml.asc`, Alpine, F-Droid `entry.jar`) on every
//! read exactly as for a fresh download. Packages and installers are never cached here (they go
//! to the content store by SHA-256).

use sha2::Digest;
use std::path::{Path, PathBuf};

/// The largest index body kept (Ubuntu's universe `Packages` is about 70 MB unpacked).
pub const MAX_CACHED: u64 = 512 * 1024 * 1024;

/// What a cached URL came with.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct Meta {
    pub url: String,
    #[serde(default)]
    pub etag: Option<String>,
    #[serde(default)]
    pub last_modified: Option<String>,
}

/// The cache directory, when configured.
pub fn dir() -> Option<PathBuf> {
    std::env::var_os("MDM_FEED_CACHE_DIR")
        .filter(|d| !d.is_empty())
        .map(PathBuf::from)
}

fn key(url: &str) -> String {
    hex::encode(sha2::Sha256::digest(url.as_bytes()))
}

fn paths(dir: &Path, url: &str) -> (PathBuf, PathBuf) {
    let k = key(url);
    (dir.join(format!("{k}.meta")), dir.join(format!("{k}.body")))
}

/// The stored body and what it came with, when both are there and belong to `url`.
pub fn load(dir: &Path, url: &str) -> Option<(Meta, Vec<u8>)> {
    let (m, b) = paths(dir, url);
    let meta: Meta = serde_json::from_slice(&std::fs::read(m).ok()?).ok()?;
    if meta.url != url {
        return None;
    }
    Some((meta, std::fs::read(b).ok()?))
}

/// Store a body with its validators; only worth it when the feed sent one of them.
pub fn store(dir: &Path, meta: &Meta, body: &[u8]) -> std::io::Result<()> {
    if meta.etag.is_none() && meta.last_modified.is_none() {
        return Ok(());
    }
    std::fs::create_dir_all(dir)?;
    let (m, b) = paths(dir, &meta.url);
    // Body first, then the meta file that makes it valid, each through a temporary name.
    let tmp = b.with_extension("tmp");
    std::fs::write(&tmp, body)?;
    std::fs::rename(&tmp, &b)?;
    let tmp = m.with_extension("mtmp");
    std::fs::write(&tmp, serde_json::to_vec(meta)?)?;
    std::fs::rename(&tmp, &m)
}

/// The validators of a stored entry as request headers.
pub fn conditional(meta: &Meta) -> Vec<(reqwest::header::HeaderName, String)> {
    let mut h = vec![];
    if let Some(e) = &meta.etag {
        h.push((reqwest::header::IF_NONE_MATCH, e.clone()));
    }
    if let Some(l) = &meta.last_modified {
        h.push((reqwest::header::IF_MODIFIED_SINCE, l.clone()));
    }
    h
}

/// A `200 OK` response carrying `body`, as callers expect from a fresh download.
pub fn response(body: Vec<u8>) -> reqwest::Response {
    reqwest::Response::from(http::Response::new(body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_and_loads_by_url() {
        let dir = std::env::temp_dir().join(format!(
            "mdm-feed-cache-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let m = Meta {
            url: "https://deb.example/dists/noble/InRelease".into(),
            etag: Some("\"abc\"".into()),
            last_modified: None,
        };
        store(&dir, &m, b"index").unwrap();
        let (got, body) = load(&dir, &m.url).unwrap();
        assert_eq!(got, m);
        assert_eq!(body, b"index");
        assert!(load(&dir, "https://deb.example/other").is_none());
        assert_eq!(conditional(&m).len(), 1);
        // Without a validator there is nothing to revalidate with: not stored.
        let plain = Meta {
            url: "https://deb.example/plain".into(),
            ..Meta::default()
        };
        store(&dir, &plain, b"x").unwrap();
        assert!(load(&dir, &plain.url).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_cached_body_reads_like_a_fresh_one() {
        let r = response(b"hello".to_vec());
        assert_eq!(r.status(), 200);
        assert_eq!(r.bytes().await.unwrap().as_ref(), b"hello");
    }
}
