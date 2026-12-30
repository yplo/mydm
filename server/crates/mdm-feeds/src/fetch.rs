// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Downloads for staging: size-capped, hashed while they stream, checked against the checksum
//! the feed or manifest published.

use crate::{Checksum, FeedClient, FeedError, Result};
use sha2::Digest;

/// A downloaded file with its SHA-256.
pub struct Downloaded {
    pub bytes: Vec<u8>,
    pub sha256: String,
}

/// Hex digest of `bytes` with the checksum's algorithm, `None` for algorithms we can't compute
/// (MD5).
pub fn digest(algorithm: &str, bytes: &[u8]) -> Option<String> {
    Some(match algorithm {
        "sha256" => hex::encode(sha2::Sha256::digest(bytes)),
        "sha512" => hex::encode(sha2::Sha512::digest(bytes)),
        "sha1" => hex::encode(sha1::Sha1::digest(bytes)),
        "blake2b" => hex::encode(blake2::Blake2b512::digest(bytes)),
        _ => return None,
    })
}

/// Check bytes against a published checksum. MD5 can't be checked here, so it is reported as
/// unchecked (`Ok(false)`); a mismatch is an error.
pub fn verify(c: &Checksum, bytes: &[u8]) -> Result<bool> {
    match digest(&c.algorithm, bytes) {
        Some(d) if d.eq_ignore_ascii_case(&c.hex) => Ok(true),
        Some(d) => Err(FeedError::Checksum {
            expected: c.hex.clone(),
            actual: d,
        }),
        None => Ok(false),
    }
}

/// Check a NuGet `PackageHash` (base64, usually SHA512).
pub fn verify_package_hash(algorithm: &str, b64: &str, bytes: &[u8]) -> Result<bool> {
    use base64_lite::decode;
    let Some(raw) = decode(b64) else {
        return Err(FeedError::Parse("package hash is not base64".into()));
    };
    verify(
        &Checksum {
            algorithm: algorithm.to_ascii_lowercase(),
            hex: hex::encode(raw),
        },
        bytes,
    )
}

/// Download `url` under the client's network rules ([`crate::net`]: the credential only to the
/// configured hosts, HTTPS only, feed-supplied links to public addresses only), at most `max`
/// bytes, hashed as it streams.
pub async fn download(c: &FeedClient, url: &str, max: u64) -> Result<Downloaded> {
    let resp = c.get(url, "*/*").await?;
    collect(resp, max).await
}

/// [`download`] for an index file, through the feed index cache ([`crate::cache`]).
pub async fn download_cached(c: &FeedClient, url: &str, max: u64) -> Result<Downloaded> {
    let resp = c.get_cached(url, "*/*").await?;
    collect(resp, max).await
}

async fn collect(mut resp: reqwest::Response, max: u64) -> Result<Downloaded> {
    if resp.content_length().is_some_and(|l| l > max) {
        return Err(FeedError::TooLarge(max));
    }
    crate::progress::started(resp.content_length());
    let mut bytes = Vec::new();
    let mut h = sha2::Sha256::new();
    while let Some(chunk) = resp.chunk().await? {
        if bytes.len() as u64 + chunk.len() as u64 > max {
            return Err(FeedError::TooLarge(max));
        }
        crate::progress::read(chunk.len());
        h.update(&chunk);
        bytes.extend_from_slice(&chunk);
    }
    Ok(Downloaded {
        bytes,
        sha256: hex::encode(h.finalize()),
    })
}

#[cfg(test)]
fn host(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    Some(rest.split(['/', '?', '#']).next()?.to_ascii_lowercase())
}

/// A download or extracted file written to disk instead of memory, with the digests feeds
/// publish (staging hardening, 30 Nov 2026 review: installers and packages can be gigabytes).
/// The file is removed when this is dropped, unless [`Spooled::keep`] took it.
#[derive(Debug)]
pub struct Spooled {
    path: Option<std::path::PathBuf>,
    pub size: u64,
    pub sha256: String,
    sha1: String,
    sha512: String,
    blake2b: String,
}

impl Spooled {
    pub fn path(&self) -> &std::path::Path {
        self.path
            .as_deref()
            .expect("spooled file present until kept")
    }

    /// Hex digest with a feed's algorithm name, `None` for algorithms not computed (MD5).
    pub fn digest(&self, algorithm: &str) -> Option<&str> {
        match algorithm.to_ascii_lowercase().as_str() {
            "sha256" => Some(&self.sha256),
            "sha512" => Some(&self.sha512),
            "sha1" => Some(&self.sha1),
            "blake2b" => Some(&self.blake2b),
            _ => None,
        }
    }

    /// Like [`verify`], against the spooled file.
    pub fn verify(&self, c: &Checksum) -> Result<bool> {
        match self.digest(&c.algorithm) {
            Some(d) if d.eq_ignore_ascii_case(&c.hex) => Ok(true),
            Some(d) => Err(FeedError::Checksum {
                expected: c.hex.clone(),
                actual: d.to_string(),
            }),
            None => Ok(false),
        }
    }

    /// Like [`verify_package_hash`], against the spooled file.
    pub fn verify_package_hash(&self, algorithm: &str, b64: &str) -> Result<bool> {
        let Some(raw) = base64_lite::decode(b64) else {
            return Err(FeedError::Parse("package hash is not base64".into()));
        };
        self.verify(&Checksum {
            algorithm: algorithm.to_ascii_lowercase(),
            hex: hex::encode(raw),
        })
    }

    /// Take the file over (it is no longer removed on drop).
    pub fn keep(mut self) -> std::path::PathBuf {
        self.path.take().expect("spooled file present until kept")
    }
}

impl Drop for Spooled {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

#[derive(Default)]
struct Hashes {
    size: u64,
    sha256: sha2::Sha256,
    sha1: sha1::Sha1,
    sha512: sha2::Sha512,
    blake2b: blake2::Blake2b512,
}

impl Hashes {
    fn update(&mut self, chunk: &[u8]) {
        self.size += chunk.len() as u64;
        self.sha256.update(chunk);
        self.sha1.update(chunk);
        self.sha512.update(chunk);
        self.blake2b.update(chunk);
    }

    fn finish(self, path: std::path::PathBuf) -> Spooled {
        Spooled {
            path: Some(path),
            size: self.size,
            sha256: hex::encode(self.sha256.finalize()),
            sha1: hex::encode(self.sha1.finalize()),
            sha512: hex::encode(self.sha512.finalize()),
            blake2b: hex::encode(self.blake2b.finalize()),
        }
    }
}

/// Open a download for streaming it on (pass-through, PLAN.md "Pass-through downloads"): the same
/// network rules as [`download`]; refused when the server announces more than `max` bytes. The
/// caller reads it with `chunk()`, counts the bytes and checks the hash itself.
pub async fn open_stream(c: &FeedClient, url: &str, max: u64) -> Result<reqwest::Response> {
    let resp = c.get(url, "*/*").await?;
    if resp.content_length().is_some_and(|l| l > max) {
        return Err(FeedError::TooLarge(max));
    }
    Ok(resp)
}

/// [`download`] into the file `path` (created; removed again on any error), at most `max` bytes.
pub async fn download_to(
    c: &FeedClient,
    url: &str,
    max: u64,
    path: std::path::PathBuf,
) -> Result<Spooled> {
    use tokio::io::AsyncWriteExt;
    let result = async {
        let mut resp = c.get(url, "*/*").await?;
        if resp.content_length().is_some_and(|l| l > max) {
            return Err(FeedError::TooLarge(max));
        }
        let mut f = tokio::fs::File::create(&path).await?;
        let mut h = Hashes::default();
        while let Some(chunk) = resp.chunk().await? {
            if h.size + chunk.len() as u64 > max {
                return Err(FeedError::TooLarge(max));
            }
            h.update(&chunk);
            f.write_all(&chunk).await?;
        }
        f.flush().await?;
        Ok(h)
    }
    .await;
    match result {
        Ok(h) => Ok(h.finish(path)),
        Err(e) => {
            let _ = tokio::fs::remove_file(&path).await;
            Err(e)
        }
    }
}

/// A file already written (an archive staging put together) with its hashes. Blocking.
pub fn hash_file(path: std::path::PathBuf) -> Result<Spooled> {
    use std::io::Read;
    let mut f = std::fs::File::open(&path)?;
    let mut h = Hashes::default();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finish(path))
}

/// Copy a reader (an entry inside a package) into the file `path`, at most `max` bytes, hashing
/// as it goes. Blocking: run it on a blocking thread.
pub fn spool_reader(
    mut r: impl std::io::Read,
    max: u64,
    path: std::path::PathBuf,
) -> Result<Spooled> {
    use std::io::Write;
    let result = (|| {
        let mut f = std::fs::File::create(&path)?;
        let mut h = Hashes::default();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = r.read(&mut buf)?;
            if n == 0 {
                break;
            }
            if h.size + n as u64 > max {
                return Err(FeedError::TooLarge(max));
            }
            h.update(&buf[..n]);
            f.write_all(&buf[..n])?;
        }
        f.flush()?;
        Ok(h)
    })();
    match result {
        Ok(h) => Ok(h.finish(path)),
        Err(e) => {
            let _ = std::fs::remove_file(&path);
            Err(e)
        }
    }
}

/// Minimal standard base64 decoding (NuGet package hashes), so this crate needs no extra
/// dependency for it.
mod base64_lite {
    pub fn decode(s: &str) -> Option<Vec<u8>> {
        let val = |c: u8| -> Option<u32> {
            Some(match c {
                b'A'..=b'Z' => c - b'A',
                b'a'..=b'z' => c - b'a' + 26,
                b'0'..=b'9' => c - b'0' + 52,
                b'+' | b'-' => 62,
                b'/' | b'_' => 63,
                _ => return None,
            } as u32)
        };
        let clean: Vec<u8> = s
            .bytes()
            .filter(|c| !c.is_ascii_whitespace() && *c != b'=')
            .collect();
        let mut out = Vec::with_capacity(clean.len() * 3 / 4);
        for chunk in clean.chunks(4) {
            let mut n = 0u32;
            for (i, &c) in chunk.iter().enumerate() {
                n |= val(c)? << (18 - 6 * i);
            }
            let bytes = n.to_be_bytes();
            out.extend_from_slice(&bytes[1..chunk.len()]);
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn spools_to_disk_with_a_cap() {
        let dir = std::env::temp_dir().join(format!("mdm-spool-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("a");
        let s = spool_reader(&b"hello"[..], 5, p.clone()).unwrap();
        assert_eq!(s.size, 5);
        assert_eq!(
            s.digest("SHA256"),
            Some("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
        );
        let b64 = "m3HSJL1i83hdltRq0+o9czGb+8KJDKra4t/3JRlnPKcjI8PZm6XBHXx6zG4UuMXaDEZjR1wuXDre9G9zvN7AQw==";
        assert!(s.verify_package_hash("SHA512", b64).unwrap());
        assert!(std::fs::read(&p).unwrap() == b"hello");
        drop(s);
        assert!(!p.exists(), "removed on drop");
        // Over the cap: refused and nothing left behind (a zip bomb stops at the cap).
        let p = dir.join("b");
        assert!(matches!(
            spool_reader(std::io::repeat(0).take(1000), 999, p.clone()),
            Err(FeedError::TooLarge(999))
        ));
        assert!(!p.exists());
        let kept = spool_reader(&b"x"[..], 5, dir.join("c")).unwrap().keep();
        assert!(kept.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verifies_checksums() {
        let b = b"hello";
        let c = Checksum {
            algorithm: "sha256".into(),
            hex: "2CF24DBA5FB0A30E26E83B2AC5B9E29E1B161E5C1FA7425E73043362938B9824".into(),
        };
        assert!(verify(&c, b).unwrap());
        assert!(verify(
            &Checksum {
                hex: "00".into(),
                ..c.clone()
            },
            b
        )
        .is_err());
        assert!(!verify(
            &Checksum {
                algorithm: "md5".into(),
                hex: "x".into()
            },
            b
        )
        .unwrap());
        // SHA-512 of "hello" in base64, as NuGet sends PackageHash.
        let b64 = "m3HSJL1i83hdltRq0+o9czGb+8KJDKra4t/3JRlnPKcjI8PZm6XBHXx6zG4UuMXaDEZjR1wuXDre9G9zvN7AQw==";
        assert!(verify_package_hash("SHA512", b64, b).unwrap());
        assert!(verify_package_hash("SHA512", b64, b"other").is_err());
        assert_eq!(
            host("https://Community.Chocolatey.org/api/v2/x").as_deref(),
            Some("community.chocolatey.org")
        );
    }
}
