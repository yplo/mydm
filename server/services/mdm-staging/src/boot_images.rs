// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Boot image downloads (docs/design/first-run-setup-recovery-and-system-status-in-the-web-admin.md,
//! "Demo mode"): staging takes a queued `boot_image_downloads` row, reads the preset's checksum
//! list and checks its signature with the pinned key (`mdm_feeds::boot_images`), or takes the
//! extra image's given SHA-256, downloads the ISO to disk, and stores it in the content store
//! only when its SHA-256 matches. `mdm-api` then checks the ISO and adds it as a boot image.

use crate::{Staging, ACTOR};
use mdm_db::boot_downloads as db;
use mdm_feeds::{boot_images, fetch};
use serde_json::json;

/// A download left `downloading` this long belongs to a staging that stopped: taken again.
const STALE_HOURS: i32 = 6;

impl Staging {
    /// Downloads queued boot images one after another. Returns how many were stored.
    pub async fn boot_image_round(&self) -> anyhow::Result<usize> {
        let mut stored = 0;
        while let Some(d) = db::claim(&self.pool, self.tenant_id, STALE_HOURS).await? {
            mdm_db::report_progress(&format!("Downloading boot image {}", d.name), 0, 1);
            match self.boot_image(&d).await {
                Ok(()) => {
                    stored += 1;
                    tracing::info!(image = %d.name, "boot image downloaded and checked");
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    tracing::warn!(image = %d.name, error = %msg, "boot image download failed");
                    db::set_failed(&self.pool, self.tenant_id, d.id, &msg).await?;
                }
            }
            mdm_db::report_progress(&format!("Downloading boot image {}", d.name), 1, 1);
        }
        Ok(stored)
    }

    async fn boot_image(&self, d: &db::Download) -> anyhow::Result<()> {
        let egress = self.current_egress().await?;
        let resolved = match (&d.preset_id, &d.source_url, &d.source_check) {
            (Some(id), _, _) => {
                let p = boot_images::all()
                    .into_iter()
                    .find(|p| &p.id == id)
                    .ok_or_else(|| anyhow::anyhow!("no bundled boot image `{id}`"))?;
                let c = self.plain_client(&p.base_url, egress);
                boot_images::resolve(&c, &p).await?
            }
            (None, Some(url), Some(check)) => {
                let e = boot_images::Extra {
                    os_family: d.os_family.clone(),
                    url: url.clone(),
                    check: check.clone(),
                };
                let c = self.plain_client(url, egress);
                boot_images::resolve_extra(&c, &e).await?
            }
            _ => anyhow::bail!("neither a preset nor an ISO URL"),
        };
        let checksums = Some(resolved.checksums_url.as_str()).filter(|u| !u.is_empty());
        db::set_resolved(
            &self.pool,
            self.tenant_id,
            d.id,
            &resolved.file_name,
            &resolved.url,
            checksums,
        )
        .await?;
        let sha256 = resolved.sha256.to_ascii_lowercase();
        let c = self.plain_client(&resolved.url, self.current_egress().await?);
        if !(self.store.exists(&sha256).await
            && mdm_db::apps::blob(&self.pool, self.tenant_id, &sha256)
                .await?
                .is_some())
        {
            let spooled =
                fetch::download_to(&c, &resolved.url, self.max_bytes, self.store.tmp_path()?)
                    .await
                    .map_err(|e| match e {
                        mdm_feeds::FeedError::TooLarge(_) => anyhow::anyhow!(
                            "the ISO is larger than MDM_CONTENT_MAX_MB ({} MB)",
                            self.max_bytes >> 20
                        ),
                        e => e.into(),
                    })?;
            if spooled.sha256 != sha256 {
                anyhow::bail!(
                    "SHA-256 {} doesn't match the signed checksum list's {sha256}",
                    spooled.sha256
                );
            }
            let size = spooled.size as i64;
            let stored = self
                .store
                .adopt(&spooled.keep(), self.max_bytes)
                .await
                .map_err(|e| anyhow::anyhow!("content store: {e}"))?;
            let mut tx = self.pool.begin().await?;
            mdm_db::apps::register_blob(
                &mut tx,
                self.tenant_id,
                &stored.sha256,
                size,
                "application/x-iso9660-image",
                Some(&resolved.file_name.chars().take(200).collect::<String>()),
                ACTOR,
            )
            .await?;
            tx.commit().await?;
        }
        let size = mdm_db::apps::blob(&self.pool, self.tenant_id, &sha256)
            .await?
            .map(|b| b.size)
            .unwrap_or_default();
        let mut tx = self.pool.begin().await?;
        db::set_stored(&mut tx, self.tenant_id, d.id, &sha256, size).await?;
        mdm_db::audit::append(
            &mut tx,
            self.tenant_id,
            ACTOR,
            "boot.image.downloaded",
            &format!("content:{sha256}"),
            json!({"name": d.name, "preset": d.preset_id, "file": resolved.file_name,
                   "url": resolved.url, "checksums": checksums}),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
}
