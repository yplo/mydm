// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! An approved container image as one file for the content store (docs/design/
//! helm-and-container-updates.md, "Containers"), so a device loads it with `docker load` or
//! `podman load` and never asks a registry.
//!
//! The archive is what `docker save` writes since Docker 25: an OCI image layout (`oci-layout`,
//! `index.json`, `blobs/sha256/…`) and beside it the older `manifest.json`, which names the same
//! blobs. Docker before 25 reads `manifest.json`, Podman and newer Docker either. Layers stay as the
//! registry compressed them (gzip); zstd and foreign layers are refused, since older engines can't
//! load them. No tag is written into it: the agent tags the image as the container names it.
//!
//! Every blob is checked against its digest as it is written and the archive is given up on the
//! first mismatch, so a file in the content store always holds exactly what the manifest names.
//! The image's ID on a device is the digest of its configuration ([`ImageArchive::image_id`]);
//! engines keep that ID for a loaded image, which has no registry digest.

use crate::fetch::{self, Spooled};
use crate::oci::{platform_of, reference_of, Follow, Repo};
use crate::{FeedClient, FeedError, Result};
use serde_json::{json, Value};
use sha2::Digest;
use std::path::PathBuf;
use tokio::io::AsyncWriteExt;

/// Manifest types an archive can carry.
const MANIFEST_TYPES: &[&str] = &[
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
];
/// Layer types every engine loads: plain and gzip tar.
const LAYER_TYPES: &[&str] = &[
    "application/vnd.oci.image.layer.v1.tar",
    "application/vnd.oci.image.layer.v1.tar+gzip",
    "application/vnd.docker.image.rootfs.diff.tar.gzip",
];
/// Layers an image may have.
const MAX_LAYERS: usize = 128;
/// An image's configuration.
const MAX_CONFIG: u64 = 1 << 20;

/// An image's archive, ready for the content store.
#[derive(Debug)]
pub struct ImageArchive {
    pub file: Spooled,
    /// The digest of the image's configuration: its ID on the device after loading.
    pub image_id: String,
    /// The digest of the platform's own manifest.
    pub manifest: String,
    /// `linux/amd64`.
    pub platform: String,
    /// The tag of the version: the followed tag, or the pattern's tag of this version.
    pub tag: String,
}

/// The platform a processor name of the agent's inventory runs images of.
pub fn platform_for(arch: &str) -> Option<&'static str> {
    Some(match arch {
        "x86_64" | "amd64" | "x64" => "linux/amd64",
        "aarch64" | "arm64" => "linux/arm64",
        "armv7" | "armv7l" | "armhf" => "linux/arm/v7",
        _ => return None,
    })
}

fn blob_path(digest: &str) -> String {
    format!("blobs/sha256/{}", digest.trim_start_matches("sha256:"))
}

/// A tar header for a file of `size` bytes, readable by everyone, owned by root.
fn header(path: &str, size: u64) -> Result<[u8; 512]> {
    let mut h = tar::Header::new_ustar();
    h.set_path(path)
        .map_err(|e| FeedError::Parse(format!("{path}: {e}")))?;
    h.set_size(size);
    h.set_mode(0o644);
    h.set_uid(0);
    h.set_gid(0);
    h.set_mtime(0);
    h.set_entry_type(tar::EntryType::Regular);
    h.set_cksum();
    let mut out = [0u8; 512];
    out.copy_from_slice(h.as_bytes());
    Ok(out)
}

/// The zeros after a file so the next starts on a 512-byte block.
fn padding(size: u64) -> usize {
    ((512 - size % 512) % 512) as usize
}

struct Writer {
    f: tokio::fs::File,
    written: u64,
    max: u64,
}

impl Writer {
    async fn put(&mut self, b: &[u8]) -> Result<()> {
        self.written += b.len() as u64;
        if self.written > self.max {
            return Err(FeedError::TooLarge(self.max));
        }
        self.f.write_all(b).await?;
        Ok(())
    }

    async fn file(&mut self, path: &str, data: &[u8]) -> Result<()> {
        self.put(&header(path, data.len() as u64)?).await?;
        self.put(data).await?;
        self.put(&vec![0u8; padding(data.len() as u64)]).await
    }
}

/// One platform of `version` (as [`crate::oci::versions`] lists it) as an archive in the file
/// `path` (created; removed again on any error), at most `max` bytes.
pub async fn download(
    c: &FeedClient,
    id: &str,
    follow: &Follow,
    version: &str,
    platform: &str,
    max: u64,
    path: PathBuf,
) -> Result<ImageArchive> {
    let made = build(c, id, follow, version, platform, max, path.clone()).await;
    if made.is_err() {
        let _ = tokio::fs::remove_file(&path).await;
    }
    made
}

async fn build(
    c: &FeedClient,
    id: &str,
    follow: &Follow,
    version: &str,
    platform: &str,
    max: u64,
    path: PathBuf,
) -> Result<ImageArchive> {
    let repo = Repo::new(c, id)?;
    let (reference, tag) = reference_of(follow, version)?;
    let (top_digest, top_raw, top) = repo.manifest_raw(&reference).await?;
    // A list of platforms leads to the one asked for; a single manifest must be for it.
    let (manifest, raw, m) = match top["manifests"].as_array() {
        Some(list) => {
            let d = list
                .iter()
                .find(|x| platform_of(x).as_deref() == Some(platform))
                .and_then(|x| x["digest"].as_str())
                .ok_or_else(|| FeedError::NotFound(format!("{id} {version}: no {platform} image")))?
                .to_string();
            repo.manifest_raw(&d).await?
        }
        None => (top_digest, top_raw, top),
    };
    let kind = m["mediaType"].as_str().unwrap_or(MANIFEST_TYPES[0]);
    if !MANIFEST_TYPES.contains(&kind) {
        return Err(FeedError::Parse(format!(
            "{id} {version}: {kind} can't be loaded"
        )));
    }
    let config = m["config"]["digest"]
        .as_str()
        .ok_or_else(|| FeedError::Parse(format!("{id} {version}: no configuration")))?
        .to_string();
    let config_bytes = repo.blob(&config, MAX_CONFIG).await?;
    let cfg: Value = serde_json::from_slice(&config_bytes)
        .map_err(|e| FeedError::Parse(format!("{id} {version}: configuration: {e}")))?;
    let made_for = match (cfg["os"].as_str(), cfg["architecture"].as_str()) {
        (Some(os), Some(arch)) => match cfg["variant"].as_str() {
            Some(v) => format!("{os}/{arch}/{v}"),
            None => format!("{os}/{arch}"),
        },
        _ => String::new(),
    };
    if made_for != platform {
        return Err(FeedError::Parse(format!(
            "{id} {version}: the image is for {made_for}, not {platform}"
        )));
    }
    let layers = m["layers"].as_array().cloned().unwrap_or_default();
    if layers.is_empty() || layers.len() > MAX_LAYERS {
        return Err(FeedError::Parse(format!(
            "{id} {version}: {} layers",
            layers.len()
        )));
    }
    let mut w = Writer {
        f: tokio::fs::File::create(&path).await?,
        written: 0,
        max,
    };
    w.file("oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#)
        .await?;
    w.file(&blob_path(&config), &config_bytes).await?;
    let mut names = vec![];
    for l in &layers {
        let kind = l["mediaType"].as_str().unwrap_or_default();
        if !LAYER_TYPES.contains(&kind) {
            return Err(FeedError::Parse(format!(
                "{id} {version}: a layer of type {kind}, which older engines can't load"
            )));
        }
        let digest = l["digest"].as_str().unwrap_or_default();
        let size = l["size"]
            .as_u64()
            .ok_or_else(|| FeedError::Parse(format!("{id} {version}: a layer without its size")))?;
        if names.iter().any(|n: &String| *n == blob_path(digest)) {
            continue;
        }
        let mut resp = repo.open_blob(digest).await?;
        w.put(&header(&blob_path(digest), size)?).await?;
        let mut h = sha2::Sha256::new();
        let mut got = 0u64;
        while let Some(chunk) = resp.chunk().await? {
            got += chunk.len() as u64;
            if got > size {
                return Err(FeedError::Parse(format!(
                    "{digest}: longer than its manifest says"
                )));
            }
            h.update(&chunk);
            w.put(&chunk).await?;
        }
        let actual = format!("sha256:{}", hex::encode(h.finalize()));
        if got != size || actual != digest {
            return Err(FeedError::Checksum {
                expected: digest.into(),
                actual,
            });
        }
        w.put(&vec![0u8; padding(size)]).await?;
        names.push(blob_path(digest));
    }
    w.file(&blob_path(&manifest), &raw).await?;
    let index = json!({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{"mediaType": kind, "digest": manifest, "size": raw.len()}]});
    w.file("index.json", index.to_string().as_bytes()).await?;
    let older = json!([{"Config": blob_path(&config), "RepoTags": Value::Null,
        "Layers": layers.iter().filter_map(|l| l["digest"].as_str()).map(blob_path).collect::<Vec<_>>()}]);
    w.file("manifest.json", older.to_string().as_bytes())
        .await?;
    // The end of a tar file: two empty blocks.
    w.put(&[0u8; 1024]).await?;
    w.f.flush().await?;
    drop(w);
    let file = tokio::task::spawn_blocking(move || fetch::hash_file(path))
        .await
        .map_err(|e| FeedError::Parse(e.to_string()))??;
    Ok(ImageArchive {
        file,
        image_id: config,
        manifest,
        platform: platform.into(),
        tag,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn processors_map_to_platforms() {
        assert_eq!(platform_for("x86_64"), Some("linux/amd64"));
        assert_eq!(platform_for("aarch64"), Some("linux/arm64"));
        assert_eq!(platform_for("riscv64"), None);
    }

    #[test]
    fn headers_and_padding_make_512_byte_blocks() {
        let h = header("blobs/sha256/ab", 3).unwrap();
        assert_eq!(&h[..15], b"blobs/sha256/ab");
        assert_eq!(padding(3), 509);
        assert_eq!(padding(512), 0);
        assert_eq!(padding(0), 0);
    }
}
