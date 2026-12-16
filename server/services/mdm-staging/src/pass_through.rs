// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Pass-through downloads on staging (PLAN.md, "Pass-through downloads (proxy instead of
//! storing)"): whether pass-through is in effect (the setting `content.pass_through`, or low free
//! space on the content volume, with hysteresis; each automatic switch audited), the fetch
//! endpoint `mdm-device` asks for upstream blobs (only staging reaches the internet), and storing
//! upstream blobs again when an admin asks or space is back.
//!
//! The endpoint listens on `MDM_STAGING_FETCH_LISTEN` (loopback; the supervisor sets it and the
//! per-start key `MDM_STAGING_FETCH_KEY`, which every request carries as `Mdm-Staging-Key`).
//! `GET /fetch/v1/{tenant}/{sha256}` streams the file from upstream while hashing it; when the
//! size or SHA-256 doesn't match, the stream ends with an error (the device would refuse it
//! anyway) and the blob is marked `changed`.

use crate::{Staging, ACTOR};
use axum::{
    body::Body,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use mdm_db::pass_through as pt;
use mdm_feeds::{fetch, FeedClient};
use serde_json::json;
use sha2::Digest;
use std::sync::Arc;
use uuid::Uuid;

/// Whether this process serves the fetch endpoint. Without it devices couldn't get an upstream
/// file, so nothing is passed through (every file is stored, whatever the settings say).
static SERVING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Free space of the volume holding `path`, in GB.
pub fn free_gb(path: &std::path::Path) -> Option<f64> {
    let full = std::fs::canonicalize(path).ok()?;
    let full = match full.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
        Some(rest) if !rest.starts_with("UNC") => std::path::PathBuf::from(rest),
        _ => full,
    };
    let disks = sysinfo::Disks::new_with_refreshed_list();
    disks
        .list()
        .iter()
        .filter(|d| full.starts_with(d.mount_point()))
        .max_by_key(|d| d.mount_point().as_os_str().len())
        .map(|d| d.available_space() as f64 / (1024.0 * 1024.0 * 1024.0))
}

impl Staging {
    /// Whether pass-through is in effect now. Updates the automatic state from the content
    /// volume's free space (`free` overrides the measurement, for tests) and audits a switch.
    pub async fn pass_through_active(&self, free: Option<f64>) -> anyhow::Result<bool> {
        if !SERVING.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(false);
        }
        let v = mdm_db::settings::load(&self.pool, self.tenant_id).await?;
        let below = v.int("content.pass_through_auto_below_gb");
        let free = free.or_else(|| free_gb(self.store.root()));
        let was = pt::state(&self.pool, self.tenant_id).await?.auto_on;
        let now = pt::auto_on(below, free, was);
        let mut tx = self.pool.begin().await?;
        if pt::set_state(&mut tx, self.tenant_id, now, free).await? {
            mdm_db::audit::append(
                &mut tx,
                self.tenant_id,
                ACTOR,
                "content.pass_through_auto",
                "content:pass-through",
                json!({"on": now, "free_gb": free, "below_gb": below}),
            )
            .await?;
            tracing::warn!(
                on = now,
                ?free,
                below,
                "pass-through switched by free space"
            );
        }
        tx.commit().await?;
        Ok(pt::active(&v.str("content.pass_through"), now))
    }

    /// The client that fetches an upstream blob again: its feed's (network rules, proxy,
    /// credential) or the Microsoft Update Catalog's for drivers.
    async fn upstream_client(&self, u: &pt::Upstream) -> anyhow::Result<FeedClient> {
        match (u.upstream_kind.as_deref(), u.upstream_feed_id) {
            (Some("feed"), Some(feed_id)) => {
                let feed = mdm_db::app_updates::feed(&self.pool, self.tenant_id, feed_id)
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("the feed of this package was removed"))?;
                self.client(&feed).await
            }
            (Some("driver"), _) => self.catalog().await,
            _ => anyhow::bail!("no upstream address for this file"),
        }
    }

    /// Download an upstream blob into a temporary file (deleted when the result is dropped),
    /// through its feed's client (network rules, proxy, credential), and check size and SHA-256.
    /// A failed download or a file that no longer matches is recorded on the blob (`failed`,
    /// `changed`) for the console and returned as [`Unfetched`]; never use such a file.
    pub async fn fetch_upstream(
        &self,
        u: &pt::Upstream,
    ) -> anyhow::Result<Result<fetch::Spooled, Unfetched>> {
        let url = u.upstream_url.clone().unwrap_or_default();
        let c = match self.upstream_client(u).await {
            Ok(c) => c,
            Err(e) => return Ok(Err(Unfetched::Failed(format!("{e:#}")))),
        };
        let spooled =
            match fetch::download_to(&c, &url, u.size as u64, self.store.tmp_path()?).await {
                Ok(s) => s,
                Err(e) => {
                    let changed = matches!(e, mdm_feeds::FeedError::TooLarge(_));
                    let why = e.to_string();
                    pt::set_status(
                        &self.pool,
                        self.tenant_id,
                        &u.sha256,
                        Some(if changed { "changed" } else { "failed" }),
                        Some(&why),
                    )
                    .await?;
                    return Ok(Err(if changed {
                        Unfetched::Changed(why)
                    } else {
                        Unfetched::Failed(why)
                    }));
                }
            };
        if spooled.size != u.size as u64 || spooled.digest("sha256") != Some(u.sha256.as_str()) {
            drop(spooled);
            let why = "the upstream file no longer matches the checked one";
            pt::set_status(
                &self.pool,
                self.tenant_id,
                &u.sha256,
                Some("changed"),
                Some(why),
            )
            .await?;
            return Ok(Err(Unfetched::Changed(why.into())));
        }
        // It matches at its source again: no longer listed as changed or failed.
        pt::set_status(&self.pool, self.tenant_id, &u.sha256, None, None).await?;
        Ok(Ok(spooled))
    }

    /// Download an upstream blob into the content store (Store, or space is back). Kept only
    /// when size and SHA-256 match; otherwise marked `changed`.
    pub async fn store_upstream(&self, u: &pt::Upstream) -> anyhow::Result<()> {
        let spooled = match self.fetch_upstream(u).await? {
            Ok(s) => s,
            Err(Unfetched::Changed(_)) => anyhow::bail!("upstream file changed"),
            Err(Unfetched::Failed(why)) => anyhow::bail!("upstream file not fetched: {why}"),
        };
        self.store
            .adopt(&spooled.keep(), self.max_bytes)
            .await
            .map_err(|e| anyhow::anyhow!("content store: {e}"))?;
        let mut tx = self.pool.begin().await?;
        pt::mark_stored(&mut tx, self.tenant_id, &u.sha256).await?;
        mdm_db::audit::append(
            &mut tx,
            self.tenant_id,
            ACTOR,
            "content.stored",
            &format!("content:{}", u.sha256),
            json!({"size": u.size, "from": "upstream", "requested": u.store_requested}),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Store what an admin asked for and, while pass-through is off, every upstream blob
    /// (approved items first), at most `limit` per round. Returns how many were stored.
    pub async fn store_round(&self, active: bool, limit: i64) -> anyhow::Result<usize> {
        let mut n = 0;
        for u in pt::to_store(&self.pool, self.tenant_id, !active, limit).await? {
            match self.store_upstream(&u).await {
                Ok(()) => n += 1,
                Err(e) => {
                    tracing::warn!(sha256 = %u.sha256, error = %format!("{e:#}"), "storing an upstream file failed")
                }
            }
        }
        Ok(n)
    }
}

/// Why an upstream file could not be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unfetched {
    /// The download failed (unreachable, refused, the feed is gone).
    Failed(String),
    /// The file at its source is not the one staging checked (size or SHA-256).
    Changed(String),
}

#[derive(Clone)]
struct FetchState {
    staging: Arc<Staging>,
    key: Arc<String>,
}

/// The fetch endpoint for `mdm-device` (see the module docs).
pub fn router(staging: Arc<Staging>, key: String) -> Router {
    SERVING.store(true, std::sync::atomic::Ordering::Relaxed);
    Router::new()
        .route("/fetch/v1/{tenant}/{sha256}", get(fetch_one))
        .with_state(FetchState {
            staging,
            key: Arc::new(key),
        })
}

async fn fetch_one(
    State(st): State<FetchState>,
    Path((tenant, sha256)): Path<(Uuid, String)>,
    headers: HeaderMap,
) -> Response {
    let given = headers
        .get("mdm-staging-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if st.key.is_empty()
        || !mdm_core::secrets::constant_time_eq(given.as_bytes(), st.key.as_bytes())
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    if tenant != st.staging.tenant_id || !mdm_content::is_sha256(&sha256) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let s = &st.staging;
    let u = match pt::upstream(&s.pool, s.tenant_id, &sha256).await {
        Ok(Some(u)) => u,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "pass-through lookup");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let url = u.upstream_url.clone().unwrap_or_default();
    let resp = match s.upstream_client(&u).await {
        Ok(c) => fetch::open_stream(&c, &url, u.size as u64)
            .await
            .map_err(anyhow::Error::from),
        Err(e) => Err(e),
    };
    let resp = match resp {
        Ok(r) => r,
        Err(e) => {
            let status = if e
                .downcast_ref::<mdm_feeds::FeedError>()
                .is_some_and(|e| matches!(e, mdm_feeds::FeedError::TooLarge(_)))
            {
                "changed"
            } else {
                "failed"
            };
            let _ = pt::set_status(
                &s.pool,
                s.tenant_id,
                &sha256,
                Some(status),
                Some(&format!("{e:#}")),
            )
            .await;
            return StatusCode::BAD_GATEWAY.into_response();
        }
    };
    // Stream on while hashing; a size or hash mismatch ends the stream with an error.
    struct Pump {
        resp: reqwest::Response,
        hash: sha2::Sha256,
        seen: u64,
        size: u64,
        sha256: String,
        staging: Arc<Staging>,
        done: bool,
    }
    let pump = Pump {
        resp,
        hash: sha2::Sha256::new(),
        seen: 0,
        size: u.size as u64,
        sha256: sha256.clone(),
        staging: st.staging.clone(),
        done: false,
    };
    let stream = futures_util::stream::unfold(pump, |mut p| async move {
        if p.done {
            return None;
        }
        let bad = |p: Pump, why: &'static str| async move {
            let _ = pt::set_status(
                &p.staging.pool,
                p.staging.tenant_id,
                &p.sha256,
                Some("changed"),
                Some(why),
            )
            .await;
            Some((Err(std::io::Error::other(why)), Pump { done: true, ..p }))
        };
        match p.resp.chunk().await {
            Ok(Some(chunk)) => {
                p.seen += chunk.len() as u64;
                if p.seen > p.size {
                    return bad(p, "the upstream file is larger than the checked one").await;
                }
                p.hash.update(&chunk);
                // Checked as soon as the last byte is in, before sending it: the server stops
                // reading at Content-Length, and a mismatch must not reach the device complete.
                if p.seen == p.size {
                    let got = hex::encode(p.hash.clone().finalize());
                    if got != p.sha256 {
                        return bad(p, "the upstream file no longer matches the checked one").await;
                    }
                    let _ =
                        pt::set_status(&p.staging.pool, p.staging.tenant_id, &p.sha256, None, None)
                            .await;
                }
                Some((Ok::<_, std::io::Error>(chunk), p))
            }
            Ok(None) => {
                let got = hex::encode(std::mem::take(&mut p.hash).finalize());
                if p.seen != p.size || got != p.sha256 {
                    return bad(p, "the upstream file no longer matches the checked one").await;
                }
                let _ = pt::set_status(&p.staging.pool, p.staging.tenant_id, &p.sha256, None, None)
                    .await;
                None
            }
            Err(e) => {
                let _ = pt::set_status(
                    &p.staging.pool,
                    p.staging.tenant_id,
                    &p.sha256,
                    Some("failed"),
                    Some(&e.to_string()),
                )
                .await;
                Some((
                    Err(std::io::Error::other(e.to_string())),
                    Pump { done: true, ..p },
                ))
            }
        }
    });
    Response::builder()
        .status(StatusCode::OK)
        .header("content-length", u.size)
        .header("content-type", "application/octet-stream")
        .body(Body::from_stream(stream))
        .unwrap_or_default()
}
