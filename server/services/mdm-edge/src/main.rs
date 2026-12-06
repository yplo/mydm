// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `mdm-edge`: the branch-site content cache (`MDM_ROLE=edge` with `MDM_SERVER_URL`), configured
//! from the environment:
//!
//! - `MDM_SERVER_URL` the server's device address (`https://mdm.example:8443`), required
//! - `MDM_CA_SHA256` the tenant root CA's SHA-256 (required for https, the first time)
//! - `MDM_EDGE_TOKEN` or `MDM_EDGE_TOKEN_FILE` the one-time join token, first start only
//!   (never on the command line)
//! - `MDM_EDGE_DIR` state and cache (default `/var/lib/mdm/edge`)
//! - `MDM_EDGE_LISTEN` the LAN address devices download from (default `0.0.0.0:8081`)
//! - `MDM_EDGE_CACHE_GB` the cache limit (default 50), `MDM_EDGE_SYNC_SECS` how often it asks the
//!   server what its site needs (default 600)

use anyhow::{Context, Result};
use std::time::Duration;

fn var(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

#[tokio::main]
async fn main() -> Result<()> {
    mdm_http::init_tracing();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let server = var("MDM_SERVER_URL").context("MDM_SERVER_URL is required for an edge")?;
    let cache_gb: u64 = var("MDM_EDGE_CACHE_GB")
        .and_then(|v| v.parse().ok())
        .unwrap_or(50);
    let cfg = mdm_edge::Config {
        server,
        ca_sha256: var("MDM_CA_SHA256"),
        dir: var("MDM_EDGE_DIR")
            .unwrap_or_else(|| "/var/lib/mdm/edge".into())
            .into(),
        cache_max: cache_gb.max(1) * 1024 * 1024 * 1024,
        blob_max: 64 * 1024 * 1024 * 1024,
    };
    let token = match var("MDM_EDGE_TOKEN") {
        Some(t) => Some(t),
        None => match var("MDM_EDGE_TOKEN_FILE") {
            Some(f) => Some(
                std::fs::read_to_string(&f)
                    .with_context(|| format!("reading {f}"))?
                    .trim()
                    .to_string(),
            ),
            None => None,
        },
    };
    let every = Duration::from_secs(
        var("MDM_EDGE_SYNC_SECS")
            .and_then(|v| v.parse().ok())
            .unwrap_or(600)
            .max(30),
    );
    let listen = var("MDM_EDGE_LISTEN").unwrap_or_else(|| "0.0.0.0:8081".into());
    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .with_context(|| format!("listening on {listen}"))?;
    tracing::info!(listen, "edge serving the site");
    let edge = mdm_edge::Edge::new(cfg).await?;
    mdm_edge::run(edge, token, listener, every).await
}
