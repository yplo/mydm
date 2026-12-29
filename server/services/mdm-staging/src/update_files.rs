// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The files of approved Windows updates from Microsoft
//! (docs/design/windows-updates-from-the-wsus-catalog.md, "Downloading update files"): with the
//! setting `os_catalog.download_files` on, staging downloads each file an approved or offered
//! update needs and the content store lacks, a few at a time, within the limits of the settings,
//! going on where a broken download stopped. A file counts only when its SHA-1 is the digest in
//! Microsoft's signed catalog; cabinet files must be signed by Microsoft as well. Its name and
//! address are never taken as proof of anything.

use crate::{Staging, ACTOR};
use base64::Engine;
use chrono::{DateTime, Utc};
use mdm_db::os_update_downloads as db;
use mdm_feeds::authenticode::{self, Roots};
use mdm_feeds::resume::{self, Outcome, Room, Validators};
use mdm_feeds::{msucatalog, FeedError};
use serde_json::json;
use std::path::Path;

/// Ending of the unfinished files beside the content store, after the digest in hex.
const PART: &str = ".update.part";

/// What a round did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Round {
    pub fetched: usize,
    pub failed: usize,
}

/// Why a file was not downloaded.
enum Failure {
    /// Microsoft can't be reached or the disk is full: the round ends, the next one tries others.
    Stop(String),
    /// Something with this file only.
    ThisFile(String),
}

impl Failure {
    fn stop(e: impl std::fmt::Display) -> Failure {
        Failure::Stop(format!("{e:#}"))
    }
}

/// The limits one file is downloaded under.
#[derive(Clone, Copy)]
struct Limits {
    /// Largest file of the settings.
    file: u64,
    /// What is left of the space for update files.
    left: u64,
    /// Bytes to keep free on the disk.
    reserve: u64,
    /// Files downloaded at the same time, which share the free space.
    at_once: u64,
}

/// The catalog's digest (base64 SHA-1) in hex; `None` when it isn't one.
fn hex_digest(digest: &str) -> Option<String> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(digest.trim())
        .ok()?;
    (bytes.len() == 20).then(|| hex::encode(bytes))
}

/// Where to download a file: Microsoft's address over HTTPS, or the same path on `mirror`.
fn source(catalog_url: &str, mirror: Option<&str>) -> Option<String> {
    let url = msucatalog::update_file_url(catalog_url)?;
    let Some(mirror) = mirror else {
        return Some(url);
    };
    let path = mdm_feeds::net::parse(&url)?.path().to_string();
    Some(format!("{}{path}", mirror.trim_end_matches('/')))
}

/// Check a complete download: its SHA-1 against the catalog's, and Microsoft's signature where the
/// file is a cabinet (told by its first bytes). Returns who signed it, where that was checked.
fn check(path: &Path, sha1_hex: &str, roots: &Roots) -> Result<Option<String>, String> {
    use sha1::Digest;
    use std::io::Read;
    let io = |e: std::io::Error| format!("reading the download: {e}");
    let mut f = std::fs::File::open(path).map_err(io)?;
    let mut hash = sha1::Sha1::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut start: Vec<u8> = vec![];
    loop {
        let n = f.read(&mut buf).map_err(io)?;
        if n == 0 {
            break;
        }
        if start.len() < 4 {
            start.extend(buf[..n].iter().take(4 - start.len()));
        }
        hash.update(&buf[..n]);
    }
    if hex::encode(hash.finalize()) != sha1_hex {
        return Err(
            "refused: the file isn't the one in Microsoft's signed catalog (its SHA-1 differs)"
                .into(),
        );
    }
    if start != b"MSCF" {
        return Ok(None);
    }
    authenticode::verify_cab_file(path, roots, Utc::now())
        .map(|v| Some(v.signer))
        .map_err(|e| format!("refused: {e}"))
}

impl Staging {
    /// Download what approved updates still need. Does nothing while the setting is off or PCs
    /// use the organization's own WSUS server.
    pub async fn update_files_round(&self, now: DateTime<Utc>) -> anyhow::Result<Round> {
        self.update_files_round_with(now, &Roots::microsoft(), None)
            .await
    }

    /// [`Staging::update_files_round`] trusting `roots`, with the files on `mirror` instead of
    /// Microsoft's hosts (tests).
    pub async fn update_files_round_with(
        &self,
        now: DateTime<Utc>,
        roots: &Roots,
        mirror: Option<&str>,
    ) -> anyhow::Result<Round> {
        db::tidy(&self.pool, self.tenant_id).await?;
        let mut round = Round::default();
        let mut tidied = false;
        loop {
            // Read again for every batch, so turning it off or changing a limit works at once.
            let v = mdm_db::settings::load(&self.pool, self.tenant_id).await?;
            if !v.bool("os_catalog.download_files") || mdm_db::settings::own_wsus(&v) {
                return Ok(round);
            }
            if !tidied {
                self.discard_unwanted_parts().await?;
                tidied = true;
            }
            let budget = (v.int("os_catalog.files_max_gb").max(0) as u64) << 30;
            let held = db::held_bytes(&self.pool, self.tenant_id).await?.max(0) as u64;
            let left = budget.saturating_sub(held);
            if left == 0 {
                return Ok(round);
            }
            let file =
                ((v.int("os_catalog.file_max_mb").max(1) as u64) << 20).min(self.max_bytes.max(1));
            // As many at once as fit even if each is as large as allowed, so files downloaded
            // together never go over the space for them.
            let at_once = (v.int("os_catalog.files_at_once").max(1) as u64)
                .min(left / file)
                .max(1);
            let batch = db::due(&self.pool, self.tenant_id, now, at_once as i64).await?;
            if batch.is_empty() {
                return Ok(round);
            }
            let limits = Limits {
                file,
                left,
                reserve: (v.int("storage.min_free_gb").max(0) as u64) << 30,
                at_once: batch.len() as u64,
            };
            let mut jobs = Vec::with_capacity(batch.len());
            for f in &batch {
                jobs.push(self.fetch_update_file(f, now, limits, roots, mirror));
            }
            let mut stop = false;
            for r in futures_util::future::join_all(jobs).await {
                match r? {
                    Ok(()) => round.fetched += 1,
                    Err(ends) => {
                        round.failed += 1;
                        stop |= ends;
                    }
                }
            }
            if stop {
                return Ok(round);
            }
        }
    }

    /// Download one file and record how it went. `Err(true)`: the round should end.
    async fn fetch_update_file(
        &self,
        f: &db::Wanted,
        now: DateTime<Utc>,
        limits: Limits,
        roots: &Roots,
        mirror: Option<&str>,
    ) -> anyhow::Result<Result<(), bool>> {
        // Held already for an update of an older catalog: only this one's link is missing.
        if let Some(sha) = db::held(&self.pool, self.tenant_id, &f.digest).await? {
            if self.store.exists(&sha).await {
                let mut tx = self.pool.begin().await?;
                mdm_db::os_updates::set_content(&mut tx, self.tenant_id, &f.digest, &sha).await?;
                db::done(&mut tx, self.tenant_id, &f.digest).await?;
                tx.commit().await?;
                return Ok(Ok(()));
            }
        }
        db::started(&self.pool, self.tenant_id, &f.digest).await?;
        let (why, ends) = match self.try_update_file(f, limits, roots, mirror).await {
            Ok(()) => return Ok(Ok(())),
            Err(Failure::Stop(why)) => (why, true),
            Err(Failure::ThisFile(why)) => (why, false),
        };
        tracing::warn!(file = %f.name, error = %why, "Windows update file not downloaded");
        db::failed(&self.pool, self.tenant_id, &f.digest, &why, now).await?;
        Ok(Err(ends))
    }

    async fn try_update_file(
        &self,
        f: &db::Wanted,
        limits: Limits,
        roots: &Roots,
        mirror: Option<&str>,
    ) -> Result<(), Failure> {
        let sha1_hex = hex_digest(&f.digest)
            .ok_or_else(|| Failure::ThisFile("the catalog has no usable digest for it".into()))?;
        let url = source(&f.url, mirror).ok_or_else(|| {
            Failure::ThisFile(format!(
                "{} is not on Microsoft's download servers, so it isn't downloaded",
                f.url
            ))
        })?;
        let path = self
            .store
            .tmp_path()
            .map_err(Failure::stop)?
            .with_file_name(format!("{sha1_hex}{PART}"));
        let c = self.plain_client(&url, self.current_egress().await.map_err(Failure::stop)?);
        let max = limits.file.min(limits.left);
        let room = || Room {
            max,
            free: self
                .store
                .volume()
                .map(|(_, free)| free.saturating_sub(limits.reserve) / limits.at_once),
        };
        let (pool, tenant, digest) = (&self.pool, self.tenant_id, f.digest.as_str());
        let show = |done, total| async move {
            // Only for show: the download goes on without it.
            let _ = db::progress(pool, tenant, digest, done, total).await;
        };
        let none = Validators::default();
        match self
            .download_whole(&c, &url, &path, &none, room, show)
            .await
        {
            Ok(Outcome::Complete(_)) => {}
            // Nothing was offered to compare with, so a server can't say this.
            Ok(Outcome::Unchanged) => {
                return Err(Failure::ThisFile("the server sent nothing".into()))
            }
            Err(FeedError::TooLarge(_)) if limits.left < limits.file => {
                return Err(Failure::Stop(format!(
                    "no room for it: {} MB left of the space for update files (os_catalog.files_max_gb)",
                    limits.left >> 20
                )))
            }
            Err(FeedError::TooLarge(max)) => {
                return Err(Failure::ThisFile(format!(
                    "larger than {} MB (os_catalog.file_max_mb, or MDM_CONTENT_MAX_MB if that is less)",
                    max >> 20
                )))
            }
            Err(FeedError::NotFound(_)) => {
                return Err(Failure::ThisFile(format!("Microsoft has no file at {url}")))
            }
            // A full disk stops every file; an address refused by the network rules doesn't.
            Err(e @ (FeedError::Http(_) | FeedError::Io(_) | FeedError::RateLimited { .. })) => return Err(Failure::stop(e)),
            Err(e @ FeedError::Refused(_)) if e.to_string().contains("disk space") => {
                return Err(Failure::stop(e))
            }
            Err(e) => return Err(Failure::ThisFile(e.to_string())),
        }
        let (file, trusted) = (path.clone(), roots.clone());
        let checked = tokio::task::spawn_blocking(move || check(&file, &sha1_hex, &trusted)).await;
        let signer = match checked.map_err(Failure::stop)? {
            Ok(s) => s,
            Err(why) => {
                resume::discard(&path).await;
                return Err(Failure::ThisFile(why));
            }
        };
        let stored = self.store.adopt(&path, max).await;
        resume::discard(&path).await;
        let stored = stored.map_err(|e| Failure::Stop(format!("content store: {e}")))?;
        self.link_update_file(f, &url, signer.as_deref(), &stored)
            .await
            .map_err(Failure::stop)
    }

    /// Register the stored file and link it to every update that has it.
    async fn link_update_file(
        &self,
        f: &db::Wanted,
        url: &str,
        signer: Option<&str>,
        stored: &mdm_content::Stored,
    ) -> anyhow::Result<()> {
        let size = stored.size as i64;
        let mut tx = self.pool.begin().await?;
        mdm_db::apps::register_blob(
            &mut tx,
            self.tenant_id,
            &stored.sha256,
            size,
            "application/octet-stream",
            Some(&f.name),
            ACTOR,
        )
        .await?;
        let n = mdm_db::os_updates::set_content(&mut tx, self.tenant_id, &f.digest, &stored.sha256)
            .await?;
        db::done(&mut tx, self.tenant_id, &f.digest).await?;
        mdm_db::audit::append(
            &mut tx,
            self.tenant_id,
            ACTOR,
            "os_updates.file",
            &format!("digest:{}", f.digest),
            json!({"content_sha256": stored.sha256, "updates": n, "name": f.name, "size": size,
                   "url": url, "signer": signer}),
        )
        .await?;
        tx.commit().await?;
        tracing::info!(file = %f.name, size, "Windows update file downloaded");
        Ok(())
    }

    /// Delete unfinished downloads of files nobody needs any more (their approval was revoked).
    async fn discard_unwanted_parts(&self) -> anyhow::Result<()> {
        let wanted: std::collections::HashSet<String> =
            db::wanted_digests(&self.pool, self.tenant_id)
                .await?
                .iter()
                .filter_map(|d| hex_digest(d))
                .collect();
        let probe = self.store.tmp_path()?;
        let Some(folder) = probe.parent() else {
            return Ok(());
        };
        let mut entries = tokio::fs::read_dir(folder).await?;
        while let Some(e) = entries.next_entry().await? {
            let name = e.file_name();
            let digest = name.to_str().and_then(|n| n.strip_suffix(PART));
            if digest.is_some_and(|d| !wanted.contains(d)) {
                resume::discard(&e.path()).await;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_sha1_digests_name_a_file() {
        assert_eq!(
            hex_digest("2jmj7l5rSw0yVb/vlWAYkK/YBwk=").as_deref(),
            Some("da39a3ee5e6b4b0d3255bfef95601890afd80709")
        );
        assert!(hex_digest("../../etc/passwd").is_none());
        assert!(hex_digest("YWJj").is_none());
    }

    #[test]
    fn files_come_from_microsoft_only() {
        let url = "http://download.windowsupdate.com/c/x.msu";
        assert_eq!(
            source(url, None).as_deref(),
            Some("https://catalog.s.download.windowsupdate.com/c/x.msu")
        );
        assert_eq!(
            source(url, Some("http://127.0.0.1:9000/")).as_deref(),
            Some("http://127.0.0.1:9000/c/x.msu")
        );
        assert!(source("http://example.org/x.msu", Some("http://127.0.0.1:9000")).is_none());
    }
}
