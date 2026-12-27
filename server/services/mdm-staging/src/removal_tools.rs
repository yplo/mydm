// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Removal tools of antivirus makers (docs/design/remove-installed-apps.md, part 3): staging
//! downloads a tool a policy asked for from its maker, looks at who signed it and stores it.
//! Devices check the signature again, against Windows' own trusted publishers, before anybody
//! can open the tool.

use crate::{Staging, ACTOR};
use mdm_core::removal_tools::{self, Tool};
use mdm_db::removal_tools as db;
use mdm_feeds::fetch;
use serde_json::json;

impl Staging {
    /// Downloads every tool that was asked for. Returns how many were stored.
    pub async fn removal_tool_round(&self) -> anyhow::Result<usize> {
        self.removal_tool_round_from(None).await
    }

    /// The same with another address (tests).
    pub async fn removal_tool_round_from(&self, url: Option<&str>) -> anyhow::Result<usize> {
        let mut stored = 0;
        while let Some(id) = db::claim(&self.pool, self.tenant_id).await? {
            let r = match removal_tools::tool(&id) {
                Some(t) => self.removal_tool(t, url.unwrap_or(t.url)).await,
                None => Err(anyhow::anyhow!(
                    "this version of MyDM doesn't know the tool"
                )),
            };
            match r {
                Ok(()) => stored += 1,
                Err(e) => {
                    let msg = format!("{e:#}");
                    tracing::warn!(tool = %id, error = %msg, "removal tool not downloaded");
                    db::set_failed(&self.pool, self.tenant_id, &id, &msg).await?;
                }
            }
        }
        Ok(stored)
    }

    async fn removal_tool(&self, t: &Tool, url: &str) -> anyhow::Result<()> {
        let c = self.plain_client(url, self.current_egress().await?);
        let max = removal_tools::MAX_BYTES;
        let file = fetch::download_to(&c, url, max, self.store.tmp_path()?).await?;
        let path = file.path().to_path_buf();
        let signer = t.signer;
        tokio::task::spawn_blocking(move || mdm_codesign::signed_by(&path, signer))
            .await?
            .map_err(|e| anyhow::anyhow!("the file from {} isn't taken: {e}", t.maker))?;
        let size = file.size as i64;
        let blob = self
            .store
            .adopt(&file.keep(), max)
            .await
            .map_err(|e| anyhow::anyhow!("content store: {e}"))?;
        let mut tx = self.pool.begin().await?;
        mdm_db::apps::register_blob(
            &mut tx,
            self.tenant_id,
            &blob.sha256,
            size,
            "application/vnd.microsoft.portable-executable",
            Some(t.file),
            ACTOR,
        )
        .await?;
        db::set_stored(&mut tx, self.tenant_id, t.id, &blob.sha256, size, ACTOR).await?;
        mdm_db::audit::append(
            &mut tx,
            self.tenant_id,
            ACTOR,
            "removal_tool.downloaded",
            &format!("content:{}", blob.sha256),
            json!({"tool": t.id, "url": url}),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
}
