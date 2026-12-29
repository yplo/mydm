// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Agent packages from the publisher's signed index (PLAN.md, "Agent and server updates from
//! the console"). Staging reads `agent_source.url` (and its `.sig`, and its `.pq.sig` when an
//! ML-DSA key is pinned) every
//! `agent_source.check_hours`, or at once when an admin asks; checks the signature with the
//! pinned `agent_source.keys`; records the index; and downloads a package only once something
//! wants it (a device or install script asked for its hash, a signed release names it, an admin
//! clicked Fetch, or `agent_source.prefetch`). A download is stored only when its SHA-256 and size
//! match the verified index. Packages bundled in the image are mdm-api's, not staging's.

use crate::{Staging, ACTOR};
use anyhow::Context;
use chrono::{DateTime, Duration, Utc};
use mdm_core::updates::{self, IndexSignature};
use mdm_db::agent_updates as db;
use mdm_feeds::{fetch, FeedClient, FeedConfig, FeedKind};
use serde_json::json;

impl Staging {
    pub(crate) fn plain_client(&self, url: &str, egress: mdm_feeds::net::Egress) -> FeedClient {
        FeedClient::new(
            FeedKind::Unknown,
            FeedConfig {
                kind: None,
                url: url.to_string(),
                credential: None,
                credential_prev: None,
                options: serde_json::Value::Null,
                egress,
            },
        )
    }

    /// Read the index when it is due (or asked for). Returns whether it was read.
    pub async fn check_agent_index(&self, now: DateTime<Utc>) -> anyhow::Result<bool> {
        let v = mdm_db::settings::load(&self.pool, self.tenant_id).await?;
        let url = db::source_url(&v);
        if url.trim().is_empty() {
            return Ok(false);
        }
        let state = db::source_state(&self.pool, self.tenant_id).await?;
        let due = match &state {
            None => true,
            Some(s) => {
                s.refresh_requested_at.is_some()
                    || s.url != url
                    || s.checked_at.is_none_or(|t| {
                        now - t >= Duration::hours(v.int("agent_source.check_hours"))
                    })
            }
        };
        if !due {
            return Ok(false);
        }
        let held = state
            .as_ref()
            .filter(|s| s.url == url)
            .and_then(|s| s.serial)
            .map(|s| s as u64);
        let res = async {
            let keys = db::index_keys(&v).map_err(anyhow::Error::msg)?;
            let c = self.plain_client(&url, self.current_egress().await?);
            let max = updates::INDEX_MAX_BYTES as u64;
            let body = fetch::download(&c, &url, max).await?;
            let sig = fetch::download(&c, &format!("{url}.sig"), 4096).await?;
            let sig: IndexSignature = serde_json::from_slice(&sig.bytes)?;
            let pq_sig = if keys.needs_ml_dsa() {
                let pq_url = format!("{url}{}", updates::PQ_SIGNATURE_SUFFIX);
                let d = fetch::download(&c, &pq_url, updates::PQ_SIGNATURE_MAX_BYTES)
                    .await
                    .with_context(|| {
                        format!(
                            "{}, which the pinned ML-DSA key requires",
                            updates::PQ_SIGNATURE_FILE
                        )
                    })?;
                Some(d.bytes)
            } else {
                None
            };
            let idx = updates::open_index(&body.bytes, &sig, pq_sig.as_deref(), &keys, held, now)?;
            Ok::<_, anyhow::Error>((idx, sig, body.bytes, pq_sig))
        }
        .await;
        let mut tx = self.pool.begin().await?;
        match &res {
            Ok((idx, sig, bytes, pq_sig)) => {
                let verified = db::VerifiedIndex {
                    index: idx,
                    sig,
                    pq_sig: pq_sig.as_deref(),
                    bytes,
                };
                db::record_check(&mut tx, self.tenant_id, &url, Some(verified), None).await?;
                if held != Some(idx.serial) {
                    mdm_db::audit::append(
                        &mut tx,
                        self.tenant_id,
                        ACTOR,
                        "agent_source.index",
                        "agent_source",
                        json!({"serial": idx.serial, "kid": sig.kid,
                               "agents": idx.agents.iter().map(|r| &r.version).collect::<Vec<_>>(),
                               "server": idx.server.iter().map(|s| &s.version).collect::<Vec<_>>()}),
                    )
                    .await?;
                }
                if v.bool("agent_source.prefetch") {
                    if let Some(newest) = idx.agents.iter().max_by(|a, b| {
                        if mdm_core::release::is_newer(&a.version, &b.version) {
                            std::cmp::Ordering::Greater
                        } else {
                            std::cmp::Ordering::Less
                        }
                    }) {
                        for p in &newest.packages {
                            db::want(&mut tx, self.tenant_id, &p.sha256, "prefetch").await?;
                        }
                    }
                }
            }
            Err(e) => {
                let msg: String = format!("{e:#}").chars().take(500).collect();
                tracing::warn!(error = %msg, "agent index not read");
                db::record_check(&mut tx, self.tenant_id, &url, None, Some(&msg)).await?;
            }
        }
        tx.commit().await?;
        Ok(res.is_ok())
    }

    /// Download the wanted packages that come from the internet index.
    pub async fn fetch_wanted_agents(&self) -> anyhow::Result<usize> {
        let wanted = db::wanted(&self.pool, self.tenant_id, false).await?;
        if wanted.is_empty() {
            return Ok(0);
        }
        let Some(state) = db::source_state(&self.pool, self.tenant_id).await? else {
            return Ok(0);
        };
        let egress = self.current_egress().await?;
        let c = self.plain_client(&state.url, egress);
        let mut done = 0;
        for p in wanted {
            let res = async {
                let url = updates::package_url(&state.url, &p.url)
                    .ok_or_else(|| anyhow::anyhow!("unusable package URL {:?}", p.url))?;
                if p.size as u64 > self.max_bytes {
                    anyhow::bail!("package is larger than MDM_CONTENT_MAX_MB");
                }
                let d = fetch::download(&c, &url, p.size as u64).await?;
                if d.sha256 != p.sha256 || d.bytes.len() as i64 != p.size {
                    anyhow::bail!(
                        "download does not match the signed index (got {}, {} bytes)",
                        d.sha256,
                        d.bytes.len()
                    );
                }
                self.store.put_bytes(&d.bytes, p.size as u64).await?;
                Ok(())
            }
            .await;
            let mut tx = self.pool.begin().await?;
            match res {
                Ok(()) => {
                    db::mark_cached(&mut tx, self.tenant_id, &p, ACTOR).await?;
                    mdm_db::audit::append(
                        &mut tx,
                        self.tenant_id,
                        ACTOR,
                        "agent_source.cached",
                        &format!("content:{}", p.sha256),
                        json!({"flavour": p.flavour, "version": p.version, "from": "index"}),
                    )
                    .await?;
                    done += 1;
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    tracing::warn!(sha256 = %p.sha256, error = %msg, "agent package download failed");
                    db::mark_failed(&mut tx, self.tenant_id, &p.sha256, &msg).await?;
                }
            }
            tx.commit().await?;
        }
        Ok(done)
    }
}
