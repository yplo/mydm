// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The Windows update catalog (`wsusscn2.cab`, about 700 MB) from Microsoft
//! (docs/design/windows-updates-from-the-wsus-catalog.md, "Downloading the catalog"): when an
//! admin asks or the schedule is due, staging downloads it unless Microsoft still has the file
//! that is imported, goes on where a broken download stopped, checks Microsoft's signature and
//! puts it in the content store. `mdm-api` then checks the signature again and imports it.

use crate::{is_transient, Staging, ACTOR};
use chrono::{DateTime, Utc};
use mdm_db::os_catalog as db;
use mdm_feeds::authenticode::{self, Roots};
use mdm_feeds::resume::{self, Outcome, Room, Validators};
use mdm_feeds::{FeedClient, FeedError};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering::Relaxed};
use std::time::Duration;

/// Microsoft's published link (go.microsoft.com/fwlink/?LinkId=76054) leads to this file over
/// plain HTTP; this host serves the same file over HTTPS.
pub const DEFAULT_URL: &str =
    "https://catalog.s.download.windowsupdate.com/microsoftupdate/v6/wsusscan/wsusscn2.cab";

/// Waits before going on with a download that broke off without getting any further.
const RETRY_WAITS: [u64; 5] = [5, 15, 30, 60, 120];

/// `MDM_WSUS_CATALOG_URL` (a mirror, a lab or a test) or Microsoft's.
pub fn catalog_url() -> String {
    std::env::var("MDM_WSUS_CATALOG_URL")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_URL.into())
}

/// Whether trying again soon can help.
fn worth_another_try(e: &FeedError) -> bool {
    match e {
        FeedError::Io(io) => io.kind() == std::io::ErrorKind::UnexpectedEof,
        // The file changed between two parts: the part is gone, start over.
        FeedError::Parse(_) | FeedError::Status { status: 416, .. } => true,
        e => is_transient(e),
    }
}

impl Staging {
    /// One look: starts a scheduled run when it is due, then carries out a queued run. Returns
    /// whether a run was carried out.
    pub async fn os_catalog_round(&self, now: DateTime<Utc>) -> anyhow::Result<bool> {
        self.os_catalog_round_with(now, &catalog_url(), &Roots::microsoft())
            .await
    }

    /// [`Staging::os_catalog_round`] from `url`, trusting `roots` (tests use their own).
    pub async fn os_catalog_round_with(
        &self,
        now: DateTime<Utc>,
        url: &str,
        roots: &Roots,
    ) -> anyhow::Result<bool> {
        db::staging_seen(&self.pool, self.tenant_id).await?;
        let s = db::get(&self.pool, self.tenant_id).await?;
        if s.status == "idle" {
            let values = mdm_db::settings::load(&self.pool, self.tenant_id).await?;
            let facts = db::facts(&self.pool, self.tenant_id).await?;
            if !matches!(db::next_run(&s, &facts, &values, now), db::NextRun::At(t) if t <= now) {
                return Ok(false);
            }
            let mut conn = self.pool.acquire().await?;
            db::queue(&mut conn, self.tenant_id, "schedule", ACTOR).await?;
        }
        if !db::claim(&self.pool, self.tenant_id).await? {
            return Ok(false);
        }
        if let Err(e) = self.os_catalog(&s, url, roots).await {
            let msg = format!("{e:#}");
            tracing::warn!(error = %msg, "Windows update catalog not downloaded");
            db::failed(&self.pool, self.tenant_id, &msg).await?;
        }
        Ok(true)
    }

    async fn os_catalog(&self, s: &db::Sync, url: &str, roots: &Roots) -> anyhow::Result<()> {
        let latest = mdm_db::os_updates::latest_catalog(&self.pool, self.tenant_id).await?;
        // Skip an unchanged file only while the catalog it gave is the one in use: after an
        // import by hand of another file this one is wanted again.
        let held = if latest.is_some() && latest == s.imported_sha256 {
            Validators {
                etag: s.imported_etag.clone(),
                last_modified: s.imported_last_modified.clone(),
                size: s.imported_size.map(|n| n as u64),
            }
        } else {
            Validators::default()
        };
        let (path, now) = match self.os_catalog_file(url, &held).await? {
            Some(f) => f,
            None => {
                tracing::info!("the Windows update catalog hasn't changed");
                return Ok(db::unchanged(&self.pool, self.tenant_id, None).await?);
            }
        };
        db::verifying(&self.pool, self.tenant_id).await?;
        let (file, trusted) = (path.clone(), roots.clone());
        let checked = tokio::task::spawn_blocking(move || {
            authenticode::verify_cab_file(&file, &trusted, Utc::now())
        })
        .await?;
        let verified = match checked {
            Ok(v) => v,
            Err(e) => {
                resume::discard(&path).await;
                anyhow::bail!("the downloaded catalog was refused: {e}");
            }
        };
        let stored = self
            .store
            .adopt(&path, self.max_bytes)
            .await
            .map_err(|e| anyhow::anyhow!("content store: {e}"));
        resume::discard(&path).await;
        let stored = stored?;
        let d = db::Downloaded {
            sha256: &stored.sha256,
            etag: now.etag.as_deref(),
            last_modified: now.last_modified.as_deref(),
            size: stored.size as i64,
            signer: &verified.signer,
            signed_at: verified.signed_at,
        };
        let mut tx = self.pool.begin().await?;
        mdm_db::apps::register_blob(
            &mut tx,
            self.tenant_id,
            &stored.sha256,
            d.size,
            "application/vnd.ms-cab-compressed",
            Some("wsusscn2.cab"),
            ACTOR,
        )
        .await?;
        if latest.as_deref() == Some(stored.sha256.as_str()) {
            // The same file was uploaded and imported by hand.
            tx.commit().await?;
            return Ok(db::unchanged(&self.pool, self.tenant_id, Some(&d)).await?);
        }
        db::downloaded(&mut tx, self.tenant_id, &d).await?;
        mdm_db::audit::append(
            &mut tx,
            self.tenant_id,
            ACTOR,
            "content.upload",
            &format!("content:{}", stored.sha256),
            json!({"size": d.size, "update_catalog": true, "url": url, "signer": d.signer,
                   "signed_at": d.signed_at, "last_modified": d.last_modified}),
        )
        .await?;
        tx.commit().await?;
        tracing::info!(size = d.size, signer = %d.signer, "Windows update catalog downloaded");
        Ok(())
    }

    /// Download the file beside the content store, in as many attempts as it takes while each
    /// gets further. `None`: Microsoft still has the file described by `held`.
    async fn os_catalog_file(
        &self,
        url: &str,
        held: &Validators,
    ) -> anyhow::Result<Option<(PathBuf, Validators)>> {
        // A fixed name, so a restarted staging goes on with the part it finds. `tmp_path` makes
        // the folder.
        let path = self.store.tmp_path()?.with_file_name("wsusscn2.cab.part");
        let c = self.plain_client(url, self.current_egress().await?);
        let reserve = mdm_db::settings::load(&self.pool, self.tenant_id)
            .await?
            .int("storage.min_free_gb")
            .max(0) as u64;
        let room = || Room {
            max: self.max_bytes,
            free: self
                .store
                .volume()
                .map(|(_, free)| free.saturating_sub(reserve << 30)),
        };
        let (pool, tenant) = (&self.pool, self.tenant_id);
        let show = |done, total| async move {
            // Only for show: the download goes on without it.
            let _ = db::progress(pool, tenant, done, total).await;
        };
        let result = self.download_whole(&c, url, &path, held, room, show).await;
        match result {
            Ok(Outcome::Unchanged) => Ok(None),
            Ok(Outcome::Complete(v)) => Ok(Some((path, v))),
            Err(FeedError::TooLarge(max)) => anyhow::bail!(
                "the catalog is larger than MDM_CONTENT_MAX_MB ({} MB)",
                max >> 20
            ),
            Err(FeedError::NotFound(_)) => anyhow::bail!("there is no catalog at {url}"),
            Err(e) => Err(e.into()),
        }
    }

    /// Download `url` to `path` in as many attempts as it takes while each gets further. `room`
    /// is asked before each attempt; `show` gets the bytes there and the size about once a second.
    /// Also used for update files (`update_files.rs`).
    pub(crate) async fn download_whole<F>(
        &self,
        c: &FeedClient,
        url: &str,
        path: &Path,
        held: &Validators,
        room: impl Fn() -> Room,
        show: impl Fn(i64, Option<i64>) -> F,
    ) -> Result<Outcome, FeedError>
    where
        F: std::future::Future<Output = ()>,
    {
        let (done, total) = (AtomicI64::new(0), AtomicI64::new(-1));
        let mut stuck = 0;
        loop {
            let before = done.load(Relaxed);
            let attempt = resume::download(c, url, path, held, room(), |d, t| {
                done.store(d as i64, Relaxed);
                total.store(t.map_or(-1, |t| t as i64), Relaxed);
            });
            tokio::pin!(attempt);
            let mut every = tokio::time::interval(Duration::from_secs(1));
            let mut shown = 0;
            let result = loop {
                tokio::select! {
                    r = &mut attempt => break r,
                    _ = every.tick() => {
                        let (d, t) = (done.load(Relaxed), total.load(Relaxed));
                        if d != shown {
                            shown = d;
                            show(d, (t >= 0).then_some(t)).await;
                        }
                    }
                }
            };
            match result {
                Err(e) if worth_another_try(&e) => {
                    stuck = if done.load(Relaxed) > before {
                        0
                    } else {
                        stuck + 1
                    };
                    let Some(wait) = RETRY_WAITS.get(stuck) else {
                        return Err(e);
                    };
                    tracing::info!(error = %e, url, at = done.load(Relaxed), "download broke off; going on with it");
                    if c.lab_host().is_none() {
                        tokio::time::sleep(Duration::from_secs(*wait)).await;
                    }
                }
                r => return r,
            }
        }
    }
}
