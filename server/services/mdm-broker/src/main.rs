// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Entry point; the broker itself is in lib.rs.

use anyhow::Context;
use mdm_broker::{forward, handle, Registry};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    mdm_http::init_tracing();
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
    let db_url = env("MDM_DATABASE_URL").context("MDM_DATABASE_URL is not set")?;
    let listen = env("MDM_BROKER_LISTEN").unwrap_or_else(|| "127.0.0.1:8883".into());
    let pool = mdm_db::connect(&db_url, mdm_db::pool_size(10))
        .await
        .context("connecting to PostgreSQL")?;
    mdm_db::migrate_or_wait(&pool)
        .await
        .context("preparing the database")?;
    let mut st = mdm_device::AppState::new(pool.clone());
    if let Some(spec) = env("MDM_KEK") {
        st = st.with_kek(mdm_signer::Kek::parse(&spec)?);
    }
    // The broker only speaks TLS. Until it has names and a server TLS CA it waits (rather than
    // exiting, which would make the supervisor mark the container unhealthy on a fresh install).
    let Some(names) = env("MDM_TLS_NAMES") else {
        tracing::warn!("MDM_TLS_NAMES is not set; MQTT push is off (devices poll over HTTPS)");
        mdm_http::shutdown_signal().await;
        return Ok(());
    };
    let names: Vec<String> = names.split(',').map(|s| s.trim().to_string()).collect();
    // Certificate health shows the broker's certificate, or why it has none.
    let mut served = mdm_device::tls::reporter(&st, mdm_db::served_certs::MQTT, &listen);
    let first = loop {
        match mdm_device::tls::issue_from_ca(&st, &names).await {
            Ok(v) => break v,
            Err(e) => {
                tracing::warn!(error = %e, "no server certificate yet; MQTT push waits for the server TLS CA");
                served
                    .report(vec![mdm_http::served::missing(
                        mdm_http::served::MAIN,
                        mdm_db::served_certs::FROM_CA,
                        &names,
                        format!("{e:#}"),
                    )])
                    .await;
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(60)) => {}
                    _ = mdm_http::shutdown_signal() => return Ok(()),
                }
            }
        }
    };
    let cfg = mdm_device::tls::keep_issued(&st, names, first, served)?;
    let reg: Registry = Arc::new(RwLock::new(HashMap::new()));
    tokio::spawn({
        let (pool, reg) = (pool.clone(), reg.clone());
        async move {
            loop {
                if let Err(e) = forward(pool.clone(), reg.clone()).await {
                    tracing::error!(error = %e, "push listener failed; retrying");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
    });
    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .with_context(|| format!("binding {listen}"))?;
    tracing::info!(%listen, "mdm-broker listening (MQTT over TLS)");
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (tcp, peer) = accepted?;
                // The latest certificate: it is replaced while the broker runs.
                let acceptor = tokio_rustls::TlsAcceptor::from(cfg.borrow().clone());
                let (pool, reg) = (pool.clone(), reg.clone());
                tokio::spawn(async move {
                    let tls = match acceptor.accept(tcp).await {
                        Ok(t) => t,
                        Err(e) => { tracing::debug!(%peer, error = %e, "TLS handshake failed"); return; }
                    };
                    let sha = tls.get_ref().1.peer_certificates().and_then(|c| c.first()).map(|c| mdm_pki::sha256_hex(c.as_ref()));
                    if let Err(e) = handle(tls, sha, pool, reg).await {
                        tracing::debug!(%peer, error = %e, "connection ended");
                    }
                });
            }
            _ = mdm_http::shutdown_signal() => return Ok(()),
        }
    }
}
