// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The Helm program devices update Helm apps with (docs/design/helm-and-container-updates.md,
//! "Helm apps"): once a chart is tracked, staging downloads the release pinned in
//! `schema/helm/program.json`, checks the archive and the program in it by SHA-256, and puts the
//! program into the content store. `mdm-api` then names it in the settings it publishes.

use crate::{Staging, ACTOR};
use anyhow::Context;
use mdm_core::helm_release::{program, ProgramFile};
use mdm_feeds::{fetch, FeedKind};
use serde_json::json;

/// Larger than any Helm release so far.
const MAX: u64 = 200 << 20;

impl Staging {
    /// Brings the programs that aren't in the content store yet. Returns how many.
    pub async fn helm_program_round(&self) -> anyhow::Result<usize> {
        let wanted = mdm_db::app_updates::sources(&self.pool, self.tenant_id)
            .await?
            .iter()
            .any(|s| FeedKind::parse(&s.feed_kind) == FeedKind::Helm);
        let mut brought = 0;
        if !wanted {
            return Ok(brought);
        }
        for f in &program().files {
            let held = self.store.exists(&f.sha256).await
                && mdm_db::apps::blob(&self.pool, self.tenant_id, &f.sha256)
                    .await?
                    .is_some();
            if !held {
                self.helm_program(f).await.with_context(|| f.url.clone())?;
                brought += 1;
            }
        }
        Ok(brought)
    }

    async fn helm_program(&self, f: &ProgramFile) -> anyhow::Result<()> {
        let c = self.plain_client(&f.url, self.current_egress().await?);
        let archive = fetch::download_to(&c, &f.url, MAX, self.store.tmp_path()?).await?;
        anyhow::ensure!(
            archive.sha256 == f.archive_sha256,
            "the archive's SHA-256 is {}, not {}",
            archive.sha256,
            f.archive_sha256
        );
        let (from, to, entry) = (
            archive.path().to_path_buf(),
            self.store.tmp_path()?,
            f.entry.clone(),
        );
        let program_file =
            tokio::task::spawn_blocking(move || -> anyhow::Result<fetch::Spooled> {
                let gz = flate2::read::GzDecoder::new(std::fs::File::open(from)?);
                let mut tar = tar::Archive::new(gz);
                for e in tar.entries()? {
                    let e = e?;
                    if e.path()?.to_string_lossy() == entry.as_str() {
                        return Ok(fetch::spool_reader(e, MAX, to)?);
                    }
                }
                anyhow::bail!("the archive has no {entry}")
            })
            .await??;
        anyhow::ensure!(
            program_file.sha256 == f.sha256,
            "the program's SHA-256 is {}, not {}",
            program_file.sha256,
            f.sha256
        );
        let stored = self
            .store
            .adopt(&program_file.keep(), MAX)
            .await
            .map_err(|e| anyhow::anyhow!("content store: {e}"))?;
        let name = format!("helm-{}-linux-{}", program().version, f.arch);
        let mut tx = self.pool.begin().await?;
        mdm_db::apps::register_blob(
            &mut tx,
            self.tenant_id,
            &stored.sha256,
            stored.size as i64,
            "application/octet-stream",
            Some(&name),
            ACTOR,
        )
        .await?;
        mdm_db::audit::append(
            &mut tx,
            self.tenant_id,
            ACTOR,
            "content.upload",
            &format!("content:{}", stored.sha256),
            json!({"size": stored.size, "program": name, "url": f.url}),
        )
        .await?;
        tx.commit().await?;
        tracing::info!(program = %name, "Helm downloaded and checked");
        Ok(())
    }
}
