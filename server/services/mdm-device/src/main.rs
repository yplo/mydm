// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
use anyhow::Context;
use mdm_device::{router, AppState};

/// How often the TLS listener looks for the server TLS CA while it has none.
const TLS_WAIT_SECS: u64 = 15;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    mdm_http::init_tracing();

    let db_url = std::env::var("MDM_DATABASE_URL").context("MDM_DATABASE_URL is not set")?;
    let listen = std::env::var("MDM_DEVICE_LISTEN").unwrap_or_else(|_| "127.0.0.1:8081".into());

    let connections = mdm_db::pool_size(20);
    let pool = mdm_db::connect(&db_url, connections)
        .await
        .context("connecting to PostgreSQL")?;
    // Safe to run from several services: sqlx serialises migrations with a lock.
    mdm_db::migrate(&pool).await.context("running migrations")?;
    // The old database-connected edge (`MDM_ROLE=edge` without `MDM_SERVER_URL`, deprecated): say
    // so in the log and note it in the central audit log, at the start and then every day while it
    // runs, so the upgrade wizard keeps showing admins it still runs
    // (docs/design/network-edge-and-staging-sites.md, "Migration").
    if std::env::var("MDM_ROLE").is_ok_and(|r| r.trim() == "edge") {
        tracing::warn!("{}", mdm_db::edges::LEGACY_EDGE_WARNING);
        let host = std::env::var("HOSTNAME")
            .ok()
            .filter(|h| !h.trim().is_empty())
            .unwrap_or_else(|| listen.clone());
        let pool = pool.clone();
        tokio::spawn(async move {
            let tenant = mdm_core::DEFAULT_TENANT_ID;
            loop {
                let noted = mdm_db::tenant_scope::scope(
                    tenant,
                    mdm_db::edges::note_legacy_edge(&pool, tenant, &host),
                )
                .await;
                if let Err(e) = noted {
                    tracing::warn!(error = %e, "could not note the old edge in the audit log");
                }
                tokio::time::sleep(mdm_db::edges::LEGACY_EDGE_NOTE_EVERY).await;
            }
        });
    }

    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .with_context(|| format!("binding {listen}"))?;
    tracing::info!(%listen, "mdm-device listening");
    let mut state = AppState::new(pool.clone());
    // Quiet answers, rate limits and bans: MDM_TRUSTED_PROXIES and admins' MDM_DIAGNOSTIC_KEYS.
    state = state.with_shield(mdm_http::guard::Shield::from_env(
        pool,
        mdm_core::DEFAULT_TENANT_ID,
    ));
    // Same MDM_KEK as mdm-api (see there); seals per-device offline secrets.
    match std::env::var("MDM_KEK") {
        Ok(spec) => state = state.with_kek(mdm_signer::Kek::parse(&spec)?),
        Err(_) => tracing::warn!("MDM_KEK is not set; devices enroll without offline unlock"),
    }
    let num = |k: &str, d: i64| -> anyhow::Result<i64> {
        match std::env::var(k).ok().filter(|v| !v.trim().is_empty()) {
            Some(v) => v
                .trim()
                .parse()
                .with_context(|| format!("{k} must be a number")),
            None => Ok(d),
        }
    };
    // MDM_VAULT_RETENTION_DAYS / MDM_VAULT_KEEP_MIN lock the `vault.retention_days` and
    // `vault.keep_min` settings; checked here so a typo stops the start.
    num("MDM_VAULT_RETENTION_DAYS", 365)?;
    num("MDM_VAULT_KEEP_MIN", 10)?;
    let content_dir = std::env::var("MDM_CONTENT_DIR").unwrap_or_else(|_| "content".into());
    state = state.with_content(mdm_content::ContentStore::new(content_dir.clone()));
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
    // Pass-through downloads through staging's fetch endpoint (PLAN.md "Pass-through downloads").
    if let Some(url) = env("MDM_STAGING_FETCH_URL") {
        let key = env("MDM_STAGING_FETCH_KEY").ok_or_else(|| {
            anyhow::anyhow!("MDM_STAGING_FETCH_KEY must be set with MDM_STAGING_FETCH_URL")
        })?;
        let dir = std::path::Path::new(&content_dir).join("pass-through");
        state =
            state.with_pass_through(mdm_device::pass_through::PassThrough::new(&url, key, dir)?);
        tracing::info!(%url, "pass-through downloads through staging");
    }
    // The sign-in broker's page is on the console's address (contract §34).
    if let Some(url) = env("MDM_CONSOLE_URL").or_else(|| env("MDM_PUBLIC_URL")) {
        state = state.with_signin_url(&url);
    }
    if let Some(url) = env("MDM_WSUS_URL") {
        state = state.with_wsus_url(url);
    }
    // Network boot installs (PLAN.md, Network boot installs and recovery): `/boot/v1` and, interim
    // until mdm-netboot is its own service, the TFTP listener.
    if let Some(base) = env("MDM_NETBOOT_URL") {
        let base = mdm_core::install::validate_url(&base).map_err(anyhow::Error::msg)?;
        let tenant_id = match env("MDM_NETBOOT_TENANT") {
            Some(t) => t.parse().context("MDM_NETBOOT_TENANT must be a UUID")?,
            None => mdm_core::DEFAULT_TENANT_ID,
        };
        let loader_dir = env("MDM_NETBOOT_DIR").map(std::path::PathBuf::from);
        let base6 = match env("MDM_NETBOOT_URL6") {
            Some(u) => Some(mdm_core::install::validate_url(&u).map_err(anyhow::Error::msg)?),
            None => None,
        };
        let cfg = mdm_device::boot::BootConfig {
            bootstrap_url: env("MDM_BOOTSTRAP_URL").unwrap_or_else(|| base.clone()),
            server_url: env("MDM_PUBLIC_URL").context(
                "MDM_NETBOOT_URL needs MDM_PUBLIC_URL (the HTTPS address agents enroll with)",
            )?,
            ca_sha256: env("MDM_CA_SHA256"),
            upstream: env("MDM_NETBOOT_UPSTREAM").is_some_and(|v| v == "1" || v == "true"),
            loader_dir: loader_dir.clone(),
            tenant_id,
            base_url: base.clone(),
            base_url6: base6.clone(),
        };
        if let Some(listen) = env("MDM_NETBOOT_TFTP_LISTEN") {
            // Answers from the listening port, for container hosts that relay UDP in a program.
            let ports = match env("MDM_NETBOOT_TFTP_SINGLE_PORT").as_deref() {
                Some("1" | "true") => mdm_netboot::tftp::Ports::Single,
                _ => mdm_netboot::tftp::Ports::PerTransfer,
            };
            mdm_device::boot::spawn_tftp(
                &listen,
                mdm_device::boot::TftpFiles {
                    base_url: base.clone(),
                    base_url6: base6.clone(),
                    loader_dir,
                },
                ports,
            )
            .await?;
        }
        tracing::info!(%base, "network boot enabled");
        state = state.with_boot(cfg);
    }
    // Reports taken while busy are applied here, on at most a quarter of the connections.
    mdm_device::ingest::spawn(&state, connections / 4);
    // Devices through a reverse proxy on 443 (docs/design/device-api-behind-a-reverse-proxy.md).
    if let Some(keys) = env("MDM_DEVICE_PROXY_KEYS") {
        let trusted = mdm_http::guard::TrustedProxies::from_env();
        let certs =
            mdm_http::proxy_cert::ProxyCerts::parse(&keys, trusted).map_err(anyhow::Error::msg)?;
        state = state.with_proxy_certs(certs);
        tracing::info!("device certificates passed on by the trusted reverse proxy are accepted");
    }
    if let Some(dir) = env("MDM_DEVICE_PROXY_CERT_DIR") {
        let names = env("MDM_TLS_NAMES")
            .context("MDM_DEVICE_PROXY_CERT_DIR needs MDM_TLS_NAMES (the names devices use)")?
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        mdm_device::proxy_tls::spawn(state.clone(), dir.into(), names);
    }
    // HTTPS with optional device client certificates (interim until mdm-gateway; see tls.rs).
    if let Some(tls_listen) = env("MDM_DEVICE_TLS_LISTEN") {
        let files = match (env("MDM_TLS_CERT"), env("MDM_TLS_KEY")) {
            (Some(c), Some(k)) => Some(mdm_device::tls::from_files(&c, &k)?),
            _ => None,
        };
        let names: Vec<String> = match &files {
            Some(_) => vec![],
            None => env("MDM_TLS_NAMES")
                .context("set MDM_TLS_CERT and MDM_TLS_KEY, or MDM_TLS_NAMES to issue from the server TLS CA")?
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
        };
        let tls_listener = tokio::net::TcpListener::bind(&tls_listen)
            .await
            .with_context(|| format!("binding {tls_listen}"))?;
        let app = router(state.clone());
        let st = state.clone();
        tokio::spawn(async move {
            // Without certificate files the listener waits for the server TLS CA, which the
            // console's key setup makes after the first start (docs/design/key-setup-and-upgrade-
            // wizards.md, "Server changes"): no restart needed once it exists.
            let (issued, (chain, key)) = match files {
                Some(v) => (false, v),
                None => {
                    let mut warned = false;
                    loop {
                        match mdm_device::tls::issue_from_ca(&st, &names).await {
                            Ok(v) => break (true, v),
                            Err(e) => {
                                if !warned {
                                    tracing::warn!(error = %e, "no server certificate yet; the HTTPS device API waits for the server TLS CA");
                                    warned = true;
                                }
                                tokio::time::sleep(std::time::Duration::from_secs(TLS_WAIT_SECS))
                                    .await;
                            }
                        }
                    }
                }
            };
            // One from the CA is replaced while the service runs (docs/design/root-ca-rotation.md).
            let cfg = if issued {
                mdm_device::tls::keep_issued(&st, names, (chain, key))
            } else {
                mdm_device::tls::server_config(chain, key)
                    .map(|c| tokio::sync::watch::channel(std::sync::Arc::new(c)).1)
            };
            let cfg = match cfg {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!(error = %e, "TLS listener not started");
                    return;
                }
            };
            tracing::info!(listen = %tls_listen, "mdm-device listening (TLS, client certificates optional)");
            if let Err(e) = mdm_device::tls::serve_changing(tls_listener, cfg, app).await {
                tracing::error!(error = %e, "TLS listener stopped");
            }
        });
    }
    // Not axum::serve: silenced answers must close the connection (protection.answer = drop).
    mdm_http::serve::serve(listener, router(state), mdm_http::shutdown_signal()).await?;
    Ok(())
}
