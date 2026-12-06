// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Content store (PLAN.md, "Offline content"): every binary is a file named by its SHA-256, and
//! policies reference hashes, never URLs. The same blob serves the agent path, the WSUS channel,
//! edge caches and bundles.
//!
//! Layout: `<root>/sha256/<aa>/<bb>/<hash>`. Writes go to `<root>/tmp/` first and are renamed into
//! place once the hash is known, so a crash never leaves a blob whose name lies about its bytes.
//!
//! Interim: a library used by `mdm-api` (upload) and `mdm-device` (download). It becomes the
//! `mdm-content` service with its own socket and user in the supervisor work.

use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt;

#[derive(Debug, thiserror::Error)]
pub enum ContentError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("upload is larger than {0} bytes")]
    TooLarge(u64),
    #[error("upload stream failed: {0}")]
    Stream(String),
    #[error("expected sha256 {expected}, got {actual}")]
    HashMismatch { expected: String, actual: String },
}

#[derive(Debug, Clone)]
pub struct ContentStore {
    root: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    pub sha256: String,
    pub size: u64,
}

pub fn is_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl ContentStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        ContentStore { root: root.into() }
    }

    /// Total and free bytes of the volume the store is on (the mount point with the longest
    /// prefix of its root), for the storage budget (docs/design/storage-limits-and-logging-controls.md).
    pub fn volume(&self) -> Option<(u64, u64)> {
        volume_of(&self.root)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Where a blob lives. `None` for anything that is not a lowercase SHA-256.
    pub fn path(&self, sha256: &str) -> Option<PathBuf> {
        is_sha256(sha256).then(|| {
            self.root
                .join("sha256")
                .join(&sha256[..2])
                .join(&sha256[2..4])
                .join(sha256)
        })
    }

    pub async fn exists(&self, sha256: &str) -> bool {
        match self.path(sha256) {
            Some(p) => tokio::fs::metadata(p).await.is_ok(),
            None => false,
        }
    }

    /// Stream bytes in, hashing as they arrive. `expect` (optional) must match.
    pub async fn put_stream<S, E>(
        &self,
        mut stream: S,
        max: u64,
        expect: Option<&str>,
    ) -> Result<Stored, ContentError>
    where
        S: Stream<Item = Result<Bytes, E>> + Unpin,
        E: std::fmt::Display,
    {
        let tmp_dir = self.root.join("tmp");
        tokio::fs::create_dir_all(&tmp_dir).await?;
        let mut name = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut name);
        let tmp = tmp_dir.join(hex::encode(name));
        let result = async {
            let mut f = tokio::fs::File::create(&tmp).await?;
            let mut h = Sha256::new();
            let mut size: u64 = 0;
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|e| ContentError::Stream(e.to_string()))?;
                size += chunk.len() as u64;
                if size > max {
                    return Err(ContentError::TooLarge(max));
                }
                h.update(&chunk);
                f.write_all(&chunk).await?;
            }
            f.flush().await?;
            f.sync_all().await?;
            Ok::<_, ContentError>((hex::encode(h.finalize()), size))
        }
        .await;
        let (sha256, size) = match result {
            Ok(v) => v,
            Err(e) => {
                let _ = tokio::fs::remove_file(&tmp).await;
                return Err(e);
            }
        };
        if let Some(want) = expect {
            if want != sha256 {
                let _ = tokio::fs::remove_file(&tmp).await;
                return Err(ContentError::HashMismatch {
                    expected: want.into(),
                    actual: sha256,
                });
            }
        }
        let dest = self.path(&sha256).expect("hex digest");
        if tokio::fs::metadata(&dest).await.is_ok() {
            tokio::fs::remove_file(&tmp).await?; // already stored: content-addressed dedup
        } else {
            tokio::fs::create_dir_all(dest.parent().expect("has parent")).await?;
            tokio::fs::rename(&tmp, &dest).await?;
        }
        Ok(Stored { sha256, size })
    }

    /// A new file name in the store's own temporary directory (same file system, so a finished
    /// download can be moved in with [`ContentStore::adopt`] instead of copied).
    pub fn tmp_path(&self) -> std::io::Result<PathBuf> {
        let tmp_dir = self.root.join("tmp");
        std::fs::create_dir_all(&tmp_dir)?;
        let mut name = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut name);
        Ok(tmp_dir.join(hex::encode(name)))
    }

    /// Move a finished file (from [`ContentStore::tmp_path`]) into the store under the SHA-256
    /// it was written with, checked again here, so a caller's mistake can't file it under a
    /// wrong hash. Removes `tmp` in every case.
    pub async fn adopt(&self, tmp: &Path, max: u64) -> Result<Stored, ContentError> {
        let checked = async {
            let meta = tokio::fs::metadata(tmp).await?;
            if meta.len() > max {
                return Err(ContentError::TooLarge(max));
            }
            let mut f = tokio::fs::File::open(tmp).await?;
            let mut h = Sha256::new();
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                use tokio::io::AsyncReadExt;
                let n = f.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            Ok::<_, ContentError>((hex::encode(h.finalize()), meta.len()))
        }
        .await;
        let (sha256, size) = match checked {
            Ok(v) => v,
            Err(e) => {
                let _ = tokio::fs::remove_file(tmp).await;
                return Err(e);
            }
        };
        let dest = self.path(&sha256).expect("hex digest");
        if tokio::fs::metadata(&dest).await.is_ok() {
            tokio::fs::remove_file(tmp).await?;
        } else {
            tokio::fs::create_dir_all(dest.parent().expect("has parent")).await?;
            tokio::fs::rename(tmp, &dest).await?;
        }
        Ok(Stored { sha256, size })
    }

    pub async fn put_bytes(&self, data: &[u8], max: u64) -> Result<Stored, ContentError> {
        let s = futures_util::stream::iter([Ok::<_, std::io::Error>(Bytes::copy_from_slice(data))]);
        self.put_stream(s, max, None).await
    }

    /// Delete a blob's file. `Ok(false)` when there was none.
    pub async fn remove(&self, sha256: &str) -> std::io::Result<bool> {
        let Some(path) = self.path(sha256) else {
            return Ok(false);
        };
        match tokio::fs::remove_file(&path).await {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub async fn open(&self, sha256: &str) -> Option<tokio::fs::File> {
        tokio::fs::File::open(self.path(sha256)?).await.ok()
    }
}

/// Total and free bytes of the disk holding `path`.
pub fn volume_of(path: &Path) -> Option<(u64, u64)> {
    let full = std::fs::canonicalize(path).ok()?;
    // Windows' verbatim prefix (`\\?\C:\…`) matches no mount point.
    let full = match full.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
        Some(rest) if !rest.starts_with("UNC") => PathBuf::from(rest),
        _ => full,
    };
    let disks = sysinfo::Disks::new_with_refreshed_list();
    disks
        .list()
        .iter()
        .filter(|d| full.starts_with(d.mount_point()))
        .max_by_key(|d| d.mount_point().as_os_str().len())
        .map(|d| (d.total_space(), d.available_space()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_store() -> ContentStore {
        let mut n = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut n);
        ContentStore::new(std::env::temp_dir().join(format!("mdm-content-test-{}", hex::encode(n))))
    }

    #[tokio::test]
    async fn stores_by_hash_and_dedups() {
        let s = tmp_store();
        let a = s.put_bytes(b"abc", 10).await.unwrap();
        assert_eq!(
            a.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(a.size, 3);
        assert!(s.exists(&a.sha256).await);
        let b = s.put_bytes(b"abc", 10).await.unwrap();
        assert_eq!(a, b);
        assert!(matches!(
            s.put_bytes(b"0123456789ab", 10).await,
            Err(ContentError::TooLarge(10))
        ));
        let st = futures_util::stream::iter([Ok::<_, std::io::Error>(Bytes::from_static(b"x"))]);
        assert!(matches!(
            s.put_stream(st, 10, Some(&a.sha256)).await,
            Err(ContentError::HashMismatch { .. })
        ));
        assert!(s.path("../../etc/passwd").is_none());
        assert!(s.path(&"A".repeat(64)).is_none());
        let _ = tokio::fs::remove_dir_all(s.root()).await;
    }
}
