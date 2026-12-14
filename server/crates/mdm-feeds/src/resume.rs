// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Downloads of one large file that is fetched again and again (the Windows update catalog,
//! about 700 MB): skipped while the server says it hasn't changed, and resumed where they
//! stopped after a broken connection or a restart (docs/design/
//! windows-updates-from-the-wsus-catalog.md, "Downloading the catalog").
//!
//! The partial file stays at the caller's path, with what the server said about it (`ETag`,
//! `Last-Modified`, size) in `<path>.json`. A resumed request carries `If-Range`, so a file that
//! changed meanwhile is sent whole and never mixed with the old part. Whether the bytes are
//! right is the caller's check (signature, hash): nothing here is trusted.

use crate::{FeedClient, FeedError, Result};
use reqwest::header::{
    HeaderMap, HeaderName, CONTENT_RANGE, ETAG, IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_RANGE,
    LAST_MODIFIED, RANGE,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncSeekExt, AsyncWriteExt};

/// What a server says about a file, to recognise the same file later.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Validators {
    #[serde(default)]
    pub etag: Option<String>,
    #[serde(default)]
    pub last_modified: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
}

impl Validators {
    fn of(h: &HeaderMap, size: Option<u64>) -> Validators {
        let text = |n: HeaderName| h.get(n).and_then(|v| v.to_str().ok()).map(String::from);
        Validators {
            etag: text(ETAG),
            last_modified: text(LAST_MODIFIED),
            size,
        }
    }

    /// Whether both name the same file: by `ETag` where both have one, else by date and size.
    pub fn same_file(&self, other: &Validators) -> bool {
        match (&self.etag, &other.etag) {
            (Some(a), Some(b)) => a == b,
            _ => {
                self.last_modified.is_some()
                    && self.last_modified == other.last_modified
                    && self.size.is_some()
                    && self.size == other.size
            }
        }
    }

    /// What `If-Range` may carry: a strong `ETag`, else the date.
    fn if_range(&self) -> Option<String> {
        self.etag
            .clone()
            .filter(|e| !e.starts_with("W/"))
            .or_else(|| self.last_modified.clone())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The server still has the file the caller holds; nothing was downloaded.
    Unchanged,
    /// The whole file is at the path.
    Complete(Validators),
}

/// Limits of a download.
#[derive(Debug, Clone, Copy)]
pub struct Room {
    /// Largest file accepted.
    pub max: u64,
    /// Bytes that may still be written to the disk; `None` when not known.
    pub free: Option<u64>,
}

fn sidecar(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".json");
    s.into()
}

/// Remove a partial or refused download.
pub async fn discard(path: &Path) {
    let _ = tokio::fs::remove_file(path).await;
    let _ = tokio::fs::remove_file(sidecar(path)).await;
}

/// How much of the file is there already, and what the server said about it.
async fn partial(path: &Path) -> Option<(u64, Validators)> {
    let len = tokio::fs::metadata(path).await.ok()?.len();
    let v: Validators = serde_json::from_slice(&tokio::fs::read(sidecar(path)).await.ok()?).ok()?;
    v.if_range()?;
    // All of it there (stopped before the caller took it): ask for the last byte again, so a
    // finished file needs no case of its own.
    let have = match v.size {
        Some(size) => len.min(size.saturating_sub(1)),
        None => len,
    };
    (have > 0).then_some((have, v))
}

/// `bytes <from>-<to>/<size>` -> (from, size).
fn content_range(h: &HeaderMap) -> Option<(u64, u64)> {
    let v = h.get(CONTENT_RANGE)?.to_str().ok()?;
    let (range, size) = v.strip_prefix("bytes ")?.split_once('/')?;
    Some((range.split_once('-')?.0.parse().ok()?, size.parse().ok()?))
}

/// Download `url` to `path` in one attempt, going on with what an earlier attempt left there.
/// `held` is the file the caller already has. `progress` gets (bytes there, size) as it goes. On
/// an error the part stays for the next call, unless it can't be used.
pub async fn download(
    c: &FeedClient,
    url: &str,
    path: &Path,
    held: &Validators,
    room: Room,
    mut progress: impl FnMut(u64, Option<u64>),
) -> Result<Outcome> {
    let part = partial(path).await;
    let mut cond: Vec<(HeaderName, String)> = vec![];
    match &part {
        Some((have, v)) => {
            cond.push((RANGE, format!("bytes={have}-")));
            cond.extend(v.if_range().map(|r| (IF_RANGE, r)));
        }
        None => {
            cond.extend(held.etag.clone().map(|e| (IF_NONE_MATCH, e)));
            cond.extend(held.last_modified.clone().map(|d| (IF_MODIFIED_SINCE, d)));
        }
    }
    let mut resp = match c.get_if(url, "*/*", &cond).await {
        // The part is longer than the file: it belongs to another one.
        Err(e @ FeedError::Status { status: 416, .. }) => {
            discard(path).await;
            return Err(e);
        }
        r => r?,
    };
    let (mut have, now) = match (resp.status().as_u16(), &part) {
        (304, _) => return Ok(Outcome::Unchanged),
        (206, Some((have, v))) => {
            let Some((from, size)) = content_range(resp.headers()) else {
                discard(path).await;
                return Err(FeedError::Parse(format!("{url}: no usable Content-Range")));
            };
            let now = Validators::of(resp.headers(), Some(size));
            if from != *have || v.size.is_some_and(|s| s != size) || !same_part(v, &now) {
                discard(path).await;
                return Err(FeedError::Parse(format!(
                    "{url}: the server went on with another file"
                )));
            }
            (*have, now)
        }
        (206, None) => {
            return Err(FeedError::Parse(format!("{url}: a part nobody asked for")));
        }
        _ => {
            let now = Validators::of(resp.headers(), resp.content_length());
            if now.same_file(held) {
                discard(path).await;
                return Ok(Outcome::Unchanged);
            }
            (0, now)
        }
    };
    if now.size.is_some_and(|s| s > room.max) {
        discard(path).await;
        return Err(FeedError::TooLarge(room.max));
    }
    if let (Some(size), Some(free)) = (now.size, room.free) {
        let need = size.saturating_sub(have);
        if need > free {
            return Err(FeedError::Refused(format!(
                "not enough disk space: {} MB needed, {} MB left for it",
                need.div_ceil(1 << 20),
                free >> 20
            )));
        }
    }
    let mut f = if have == 0 {
        // The old part goes before the new description is written, so a crash in between never
        // leaves them paired.
        discard(path).await;
        let f = tokio::fs::File::create(path).await?;
        tokio::fs::write(
            sidecar(path),
            serde_json::to_vec(&now).map_err(|e| FeedError::Parse(e.to_string()))?,
        )
        .await?;
        f
    } else {
        let mut f = tokio::fs::OpenOptions::new().write(true).open(path).await?;
        f.set_len(have).await?;
        f.seek(std::io::SeekFrom::Start(have)).await?;
        f
    };
    progress(have, now.size);
    let streamed: Result<()> = async {
        while let Some(chunk) = resp.chunk().await? {
            have += chunk.len() as u64;
            if have > room.max || now.size.is_some_and(|s| have > s) {
                return Err(FeedError::TooLarge(now.size.unwrap_or(room.max)));
            }
            f.write_all(&chunk).await?;
            progress(have, now.size);
        }
        Ok(())
    }
    .await;
    // What arrived is kept either way.
    f.flush().await?;
    f.sync_all().await?;
    drop(f);
    if let Err(e) = streamed {
        if matches!(e, FeedError::TooLarge(_)) {
            discard(path).await;
        }
        return Err(e);
    }
    if now.size.is_some_and(|s| have < s) {
        return Err(FeedError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            format!("{url}: the connection ended early"),
        )));
    }
    Ok(Outcome::Complete(Validators {
        size: Some(have),
        ..now
    }))
}

/// A `206` may leave the validators out; those it has must be the part's.
fn same_part(part: &Validators, now: &Validators) -> bool {
    let agrees = |a: &Option<String>, b: &Option<String>| match (a, b) {
        (Some(a), Some(b)) => a == b,
        _ => true,
    };
    agrees(&part.etag, &now.etag) && agrees(&part.last_modified, &now.last_modified)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_file_by_etag_or_by_date_and_size() {
        let v = |e: Option<&str>, d: Option<&str>, s: Option<u64>| Validators {
            etag: e.map(Into::into),
            last_modified: d.map(Into::into),
            size: s,
        };
        assert!(v(Some("a"), None, None).same_file(&v(Some("a"), Some("d"), Some(1))));
        assert!(!v(Some("a"), Some("d"), Some(1)).same_file(&v(Some("b"), Some("d"), Some(1))));
        assert!(v(None, Some("d"), Some(1)).same_file(&v(Some("b"), Some("d"), Some(1))));
        assert!(!v(None, Some("d"), Some(1)).same_file(&v(None, Some("d"), Some(2))));
        assert!(!v(None, None, None).same_file(&v(None, None, None)));
        assert_eq!(
            v(Some("W/\"a\""), Some("d"), None).if_range().as_deref(),
            Some("d"),
            "a weak ETag can't resume"
        );
    }
}
