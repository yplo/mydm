// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Firmware for Linux devices on staging (docs/design/linux-firmware-updates-fwupd.md): the only
//! place that talks to the Linux Vendor Firmware Service. Security path: a trusted publisher.
//!
//! Once a day, and only when a device reports parts fwupd can update, the whole signed list is
//! fetched and matched here, so nothing about the devices leaves the site. Its signature must
//! chain to a pinned root ([`mdm_feeds::lvfs`]), and a copy older than the one read before is
//! refused. A file is downloaded only once a group has it approved, must match size and hash of
//! the signed list, and counts towards the space for driver files.

use crate::{Staging, ACTOR};
use anyhow::Context;
use chrono::{DateTime, Duration, Utc};
use mdm_db::firmware as db;
use mdm_feeds::authenticode::Roots;
use mdm_feeds::{fetch, lvfs, FeedClient, FeedConfig, FeedKind};
use serde_json::json;
use std::collections::HashSet;

/// How often the list is read, and how soon again after a failure.
const EVERY_HOURS: i64 = 24;
const RETRY_HOURS: i64 = 4;
/// Files a day; the service allows 1,000 per address.
const DOWNLOADS_PER_DAY: i32 = 200;
/// The newest release may be withdrawn, which makes a current list look a little older.
const OLDER_DAYS: i64 = 3;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FirmwareSummary {
    pub releases: usize,
    pub fetched: usize,
    pub errors: usize,
}

/// The list's address: `MDM_FIRMWARE_LIST_URL` (a mirror; lab and tests) or the LVFS'.
pub fn list_url() -> String {
    std::env::var("MDM_FIRMWARE_LIST_URL")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| lvfs::DEFAULT_URL.into())
}

fn new_release(r: &lvfs::Release) -> db::NewRelease {
    db::NewRelease {
        release_id: r.id(),
        component_id: r.component_id.clone(),
        name: r.name.clone(),
        vendor: r.vendor.clone(),
        guids: r.guids.clone(),
        needs_guids: r.needs_guids.clone(),
        version: r.version.clone(),
        version_format: r.version_format.clone(),
        protocol: r.protocol.clone(),
        urgency: r.urgency.clone(),
        released_at: r.released_at,
        notes: r.notes.clone(),
        issues: r.issues.clone(),
        requires: r.requires.clone(),
        url: r.url.clone(),
        cab_digest: r.sha256.clone(),
        size: r.size.min(i64::MAX as u64) as i64,
    }
}

impl Staging {
    /// One round: the list when due, then approved files.
    pub async fn firmware_round(&self, now: DateTime<Utc>) -> anyhow::Result<FirmwareSummary> {
        self.firmware_round_with(now, &list_url(), &lvfs::roots())
            .await
    }

    /// [`Staging::firmware_round`] with another list and roots (tests).
    pub async fn firmware_round_with(
        &self,
        now: DateTime<Utc>,
        url: &str,
        roots: &Roots,
    ) -> anyhow::Result<FirmwareSummary> {
        let mut sum = FirmwareSummary::default();
        let values = mdm_db::settings::load(&self.pool, self.tenant_id).await?;
        let c = FeedClient::new(
            FeedKind::Unknown,
            FeedConfig {
                url: url.into(),
                egress: self.current_egress().await?,
                ..Default::default()
            },
        );
        if values.bool("drivers.discovery") {
            let guids = self.firmware_guids().await?;
            if !guids.is_empty() && self.list_due(now).await? {
                match self.read_firmware_list(&c, url, roots, now, &guids).await {
                    Ok(n) => sum.releases = n,
                    Err(e) => {
                        sum.errors += 1;
                        let msg = format!("{e:#}");
                        tracing::warn!(error = %msg, "the firmware list wasn't taken");
                        let mut conn = self.pool.acquire().await?;
                        db::set_error(&mut conn, self.tenant_id, now, &msg).await?;
                    }
                }
            }
        }
        let max = values.int("drivers.cache_max_gb") << 30;
        if max > 0 {
            let max_file = values.int("drivers.cache_max_file_mb") << 20;
            for r in db::to_fetch(&self.pool, self.tenant_id).await? {
                let mut conn = self.pool.acquire().await?;
                let day = now.date_naive();
                if !db::take_download(&mut conn, self.tenant_id, day, DOWNLOADS_PER_DAY).await? {
                    tracing::info!("firmware downloads wait for tomorrow");
                    break;
                }
                drop(conn);
                match self.fetch_firmware(&c, url, &r, max, max_file).await {
                    Ok(()) => sum.fetched += 1,
                    Err(e) => {
                        sum.errors += 1;
                        let msg = format!("{e:#}");
                        tracing::warn!(release = %r.release_id, error = %msg, "firmware download failed");
                        let mut conn = self.pool.acquire().await?;
                        db::set_fetch_error(&mut conn, self.tenant_id, &r.release_id, &msg).await?;
                    }
                }
            }
        }
        Ok(sum)
    }

    /// The parts of the fleet; a remote staging machine holds no fleet and uses those the server
    /// sent.
    async fn firmware_guids(&self) -> anyhow::Result<Vec<String>> {
        let guids = db::guids(&db::fleet(&self.pool, self.tenant_id, None).await?);
        if guids.is_empty() {
            return Ok(db::lookups(&self.pool, self.tenant_id).await?);
        }
        let mut conn = self.pool.acquire().await?;
        let new = db::add_lookups(&mut conn, self.tenant_id, &guids).await?;
        if new > 0 {
            // The list held was picked for the parts known then.
            db::list_again(&mut conn, self.tenant_id).await?;
        }
        Ok(guids)
    }

    async fn list_due(&self, now: DateTime<Utc>) -> anyhow::Result<bool> {
        let s = db::status(&self.pool, self.tenant_id).await?;
        let wait = if s.error.is_some() {
            RETRY_HOURS
        } else {
            EVERY_HOURS
        };
        Ok(s.checked_at
            .is_none_or(|at| at + Duration::hours(wait) <= now))
    }

    async fn read_firmware_list(
        &self,
        c: &FeedClient,
        url: &str,
        roots: &Roots,
        now: DateTime<Utc>,
        guids: &[String],
    ) -> anyhow::Result<usize> {
        let jcat = fetch::download_cached(c, &format!("{url}.jcat"), lvfs::MAX_JCAT)
            .await
            .context("the signature file")?;
        let list = fetch::download_cached(c, url, lvfs::MAX_LIST)
            .await
            .context("the list")?;
        let name = url.rsplit('/').next().unwrap_or_default().to_string();
        let (roots, wanted) = (roots.clone(), guids.iter().cloned().collect::<HashSet<_>>());
        // Unpacking and reading takes a few seconds of one processor.
        let (list, signer) = tokio::task::spawn_blocking(move || -> mdm_feeds::Result<_> {
            let signer = lvfs::Signatures::parse(&jcat.bytes)?
                .check(&name, &list.bytes, &roots, now)?
                .signer;
            let keep = |g: &[String]| g.iter().any(|g| wanted.contains(g));
            let l = lvfs::read_list(&list.bytes, &jcat.bytes, &name, &roots, now, keep)?;
            Ok((l, signer))
        })
        .await??;
        let held = db::status(&self.pool, self.tenant_id)
            .await?
            .newest_release_at;
        // A maker's date in the future must not make every later list look old.
        let newest = list.newest.map(|n| n.min(now));
        if let Some(h) = held {
            if newest.is_none_or(|n| n + Duration::days(OLDER_DAYS) < h) {
                anyhow::bail!("this list is older than the one read before: not taken");
            }
        }
        let mut tx = self.pool.begin().await?;
        let mut ids = vec![];
        for r in &list.releases {
            let n = new_release(r);
            db::upsert(&mut tx, self.tenant_id, &n, "lvfs").await?;
            ids.push(n.release_id);
        }
        db::unlist(&mut tx, self.tenant_id, &ids).await?;
        db::set_ok(
            &mut tx,
            self.tenant_id,
            now,
            newest.max(held),
            list.components as i32,
            &signer,
        )
        .await?;
        tx.commit().await?;
        Ok(ids.len())
    }

    async fn fetch_firmware(
        &self,
        c: &FeedClient,
        list_url: &str,
        r: &db::Release,
        max_total: i64,
        max_file: i64,
    ) -> anyhow::Result<()> {
        let from = lvfs::Release {
            url: r.url.clone(),
            ..Default::default()
        };
        let url = lvfs::file_url(&from, list_url)
            .context("the list names an address outside the Linux Vendor Firmware Service")?;
        let used = mdm_db::drivers::cache_bytes(&self.pool, self.tenant_id).await?
            + db::cache_bytes(&self.pool, self.tenant_id).await?;
        let room = (max_total - used).min(max_file);
        if r.size > room || r.size as u64 > self.max_bytes {
            anyhow::bail!(
                "larger than the space left for driver files ({} MB; Settings: Driver updates)",
                room.max(0) >> 20
            );
        }
        let spooled = fetch::download_to(c, &url, r.size as u64, self.store.tmp_path()?).await?;
        if spooled.size != r.size as u64 || spooled.digest("sha256") != Some(r.cab_digest.as_str())
        {
            anyhow::bail!("the file doesn't match the signed list");
        }
        let stored = self
            .store
            .adopt(&spooled.keep(), self.max_bytes)
            .await
            .map_err(|e| anyhow::anyhow!("content store: {e}"))?;
        let mut tx = self.pool.begin().await?;
        let name: String = url
            .rsplit('/')
            .next()
            .unwrap_or("firmware.cab")
            .chars()
            .take(200)
            .collect();
        mdm_db::apps::register_blob(
            &mut tx,
            self.tenant_id,
            &stored.sha256,
            r.size,
            "application/vnd.ms-cab-compressed",
            Some(&name),
            ACTOR,
        )
        .await?;
        db::set_file(&mut tx, self.tenant_id, &r.release_id, &stored.sha256).await?;
        mdm_db::audit::append(
            &mut tx,
            self.tenant_id,
            ACTOR,
            "content.upload",
            &format!("content:{}", stored.sha256),
            json!({"size": r.size, "firmware": r.release_id, "name": r.name, "version": r.version}),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
}
