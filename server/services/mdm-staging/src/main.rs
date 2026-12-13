// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
use anyhow::Context;
use mdm_staging::Staging;

fn getrandom_fill(buf: &mut [u8]) -> anyhow::Result<()> {
    use rand::RngCore;
    rand::rngs::OsRng.fill_bytes(buf);
    Ok(())
}

/// MDM_PROXY_CA must hold at least one PEM certificate.
fn reqwest_check_pem(pem: &[u8]) -> anyhow::Result<()> {
    if !String::from_utf8_lossy(pem).contains("-----BEGIN CERTIFICATE-----") {
        anyhow::bail!("MDM_PROXY_CA is not a PEM certificate file");
    }
    Ok(())
}

/// Read the agent index when due and download the agent packages something needs.
async fn agent_round(staging: &Staging) {
    if let Err(e) = staging.check_agent_index(chrono::Utc::now()).await {
        tracing::warn!(error = %format!("{e:#}"), "agent index check failed");
    }
    match staging.fetch_wanted_agents().await {
        Ok(n) if n > 0 => tracing::info!(n, "agent packages downloaded"),
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %format!("{e:#}"), "agent package downloads failed"),
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    mdm_http::init_tracing();
    let _ = rustls::crypto::ring::default_provider().install_default();
    // `mdm-staging --new-feed-key <kid>`: make a feed-credential key pair and print both settings.
    let args: Vec<String> = std::env::args().collect();
    // `mdm-staging --db-grants <role>`: the SQL that gives a login role exactly what staging
    // needs (run it as the schema owner after mdm-api has migrated).
    if args.get(1).map(String::as_str) == Some("--db-grants") {
        let role = args.get(2).cloned().unwrap_or_else(|| "mdm_staging".into());
        for stmt in mdm_db::roles::staging_grants(&role).map_err(anyhow::Error::msg)? {
            println!("{stmt};");
        }
        return Ok(());
    }
    if args.get(1).map(String::as_str) == Some("--new-feed-key") {
        let kid = args.get(2).cloned().unwrap_or_else(|| "feed-1".into());
        let mut secret = [0u8; 32];
        getrandom_fill(&mut secret)?;
        let public = mdm_core::vault::public_key_of(&secret);
        println!(
            "MDM_FEED_KEYS={kid}:{}   (mdm-staging only; newest first)",
            mdm_core::envelope::b64(&secret)
        );
        println!(
            "MDM_FEED_SEAL_KEY={kid}:{}   (mdm-api)",
            mdm_core::envelope::b64(&public)
        );
        return Ok(());
    }
    let db_url = std::env::var("MDM_DATABASE_URL").context("MDM_DATABASE_URL is not set")?;
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
    let opts = mdm_db::roles::staging_connect_options(
        &db_url,
        env("MDM_STAGING_DATABASE_URL").as_deref(),
        env("MDM_STAGING_DB_PASSWORD").as_deref(),
    )
    .context("MDM_DATABASE_URL / MDM_STAGING_DATABASE_URL")?;
    // The role may not exist yet: mdm-api creates it after migrating. Retry until it can connect.
    let pool = loop {
        match sqlx::postgres::PgPoolOptions::new()
            .max_connections(5)
            .connect_with(opts.clone())
            .await
        {
            Ok(p) => break p,
            Err(e) => {
                tracing::warn!(error = %e, "waiting for the database (and the staging role mdm-api creates)");
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            }
        }
    };
    // Staging never changes the schema (it runs as a restricted role, `--db-grants`): it waits
    // until mdm-api has applied every migration this build knows. MDM_STAGING_MIGRATE=1 (one-host
    // lab setups with an owner role) migrates instead.
    if std::env::var("MDM_STAGING_MIGRATE").as_deref() == Ok("1") {
        mdm_db::MIGRATOR
            .run(&pool)
            .await
            .context("running migrations")?;
    } else {
        let mut waited = 0u64;
        while !mdm_db::roles::schema_ready(&pool)
            .await
            .context("checking the schema")?
        {
            if waited.is_multiple_of(60) {
                tracing::info!(
                    need = mdm_db::roles::latest_migration(),
                    "waiting for mdm-api to apply the database migrations"
                );
            }
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            waited += 5;
        }
    }
    // MDM_FEED_KEYS: private halves of the feed-credential keys, newest first (never MDM_KEK).
    let feed_keys = match std::env::var("MDM_FEED_KEYS") {
        Ok(spec) if !spec.trim().is_empty() => {
            mdm_db::app_updates::parse_feed_keys(&spec).map_err(anyhow::Error::msg)?
        }
        _ => {
            tracing::warn!("MDM_FEED_KEYS is not set; feeds with credentials can't be polled");
            vec![]
        }
    };
    let dir = std::env::var("MDM_CONTENT_DIR").unwrap_or_else(|_| "content".into());
    let max_mb: u64 = std::env::var("MDM_CONTENT_MAX_MB")
        .ok()
        .map(|v| v.parse())
        .transpose()
        .context("MDM_CONTENT_MAX_MB")?
        .unwrap_or(4096);
    // How often to look for due feeds (each feed has its own poll interval).
    let tick: u64 = std::env::var("MDM_STAGING_TICK_SECS")
        .ok()
        .map(|v| v.parse())
        .transpose()
        .context("MDM_STAGING_TICK_SECS")?
        .unwrap_or(300)
        .max(10);
    // MDM_PROXY: forward proxy for feed traffic (http(s)://host:port), MDM_PROXY_USER and
    // MDM_PROXY_PASSWORD for basic authentication, MDM_NO_PROXY for hosts reached directly,
    // MDM_PROXY_CA: a PEM file of roots for a proxy that inspects TLS. Environment proxies
    // (HTTP_PROXY…) are not used implicitly.
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
    // The proxy itself comes from the global settings (network.*; MDM_PROXY, MDM_NO_PROXY,
    // MDM_PROXY_USER and MDM_PROXY_PASSWORD override them). MDM_PROXY_CA: a PEM file of roots
    // for a proxy that inspects TLS.
    let mut egress = mdm_feeds::net::Egress::default();
    if let Some(path) = env("MDM_PROXY_CA") {
        let pem = std::fs::read(&path).with_context(|| format!("MDM_PROXY_CA {path}"))?;
        reqwest_check_pem(&pem)?;
        egress.extra_roots_pem.push(pem);
    }
    let staging = Staging {
        pool,
        tenant_id: mdm_core::DEFAULT_TENANT_ID,
        store: mdm_content::ContentStore::new(dir),
        feed_keys,
        max_bytes: max_mb * 1024 * 1024,
        egress,
    };
    let staging = std::sync::Arc::new(staging);
    // Pass-through downloads: the fetch endpoint mdm-device asks for upstream files (PLAN.md,
    // "Pass-through downloads"). Loopback only; the supervisor sets the address and a per-start key.
    if let Some(listen) = env("MDM_STAGING_FETCH_LISTEN") {
        let key = env("MDM_STAGING_FETCH_KEY")
            .context("MDM_STAGING_FETCH_KEY must be set with MDM_STAGING_FETCH_LISTEN")?;
        anyhow::ensure!(
            key.len() >= 32,
            "MDM_STAGING_FETCH_KEY: at least 32 characters"
        );
        let addr: std::net::SocketAddr = listen.parse().context("MDM_STAGING_FETCH_LISTEN")?;
        anyhow::ensure!(
            addr.ip().is_loopback(),
            "MDM_STAGING_FETCH_LISTEN must be a loopback address"
        );
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .context("MDM_STAGING_FETCH_LISTEN")?;
        let app = mdm_staging::pass_through::router(staging.clone(), key);
        tracing::info!(%addr, "pass-through fetch endpoint");
        tokio::spawn(async move {
            if let Err(e) = mdm_http::serve::serve(listener, app, mdm_http::shutdown_signal()).await
            {
                tracing::warn!(error = %e, "pass-through fetch endpoint stopped");
            }
        });
    }
    // Boot images (bundled Linux presets, demo mode): their own task, since an ISO takes minutes.
    {
        let staging = staging.clone();
        tokio::spawn(async move {
            // What this staging was downloading before a restart starts again at once.
            match mdm_db::boot_downloads::requeue_interrupted(&staging.pool, staging.tenant_id)
                .await
            {
                Ok(n) if n > 0 => tracing::info!(downloads = n, "boot image downloads resumed"),
                Ok(_) => {}
                Err(e) => tracing::warn!(error = %e, "boot image downloads not resumed"),
            }
            let mut every = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                every.tick().await;
                if let Err(e) = staging.boot_image_round().await {
                    tracing::warn!(error = %format!("{e:#}"), "boot image downloads failed");
                }
            }
        });
    }
    // Icons of web apps: woken when one is added, every minute for retries.
    {
        let staging = staging.clone();
        let mut listener = sqlx::postgres::PgListener::connect_with(&staging.pool).await?;
        listener.listen(mdm_db::web_apps::LOOKUP_CHANNEL).await?;
        tokio::spawn(async move {
            let mut every = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                tokio::select! {
                    _ = every.tick() => {}
                    n = listener.recv() => if let Err(e) = n {
                        tracing::warn!(error = %e, "web app icon listener");
                        every.tick().await;
                    }
                }
                if let Err(e) = staging.web_app_icon_round(false).await {
                    tracing::warn!(error = %format!("{e:#}"), "web app icon lookups failed");
                }
            }
        });
    }
    // Feed catalogs for offline search (Chocolatey pages slowly): their own task, checked every
    // minute for due feeds and refresh requests, so they never hold up searches or rounds.
    {
        let staging = staging.clone();
        tokio::spawn(async move {
            let mut every = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                every.tick().await;
                if let Err(e) = staging
                    .refresh_catalogs(chrono::Utc::now(), Default::default())
                    .await
                {
                    tracing::warn!(error = %format!("{e:#}"), "feed catalog refresh failed");
                }
            }
        });
    }
    tracing::info!(tick, "mdm-staging polling app feeds");
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(tick));
    // Package searches from the console wake staging at once (NOTIFY mdm_feed_lookup); the tick
    // picks up any that arrived while the listener was down.
    let mut listener = sqlx::postgres::PgListener::connect_with(&staging.pool).await?;
    listener.listen("mdm_feed_lookup").await?;
    // Agent packages someone needs, and index checks an admin asked for (PLAN.md, "Agent and
    // server updates from the console").
    listener
        .listen(mdm_db::agent_updates::FETCH_CHANNEL)
        .await?;
    loop {
        tokio::select! {
            n = listener.recv() => {
                let agents = match &n {
                    Ok(n) => n.channel() == mdm_db::agent_updates::FETCH_CHANNEL,
                    Err(e) => {
                        tracing::warn!(error = %e, "lookup listener");
                        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                        false
                    }
                };
                if agents {
                    agent_round(&staging).await;
                    continue;
                }
                if let Err(e) = staging.run_lookups().await {
                    tracing::warn!(error = %format!("{e:#}"), "package search failed");
                }
                if let Err(e) = staging.refresh_indexes(chrono::Utc::now()).await {
                    tracing::warn!(error = %format!("{e:#}"), "package index refresh failed");
                }
                // Packages just imported or tracked are due now: check them at once.
                if let Err(e) = staging.poll_due(chrono::Utc::now()).await {
                    tracing::warn!(error = %format!("{e:#}"), "feed round failed");
                }
                // Rescans an admin asked for (malware scan).
                if let Err(e) = staging.rescan_round(20).await {
                    tracing::warn!(error = %format!("{e:#}"), "rescan round failed");
                }
            }
            _ = interval.tick() => {
                agent_round(&staging).await;
                if let Err(e) = staging.run_lookups().await {
                    tracing::warn!(error = %format!("{e:#}"), "package search failed");
                }
                if let Err(e) = staging.refresh_indexes(chrono::Utc::now()).await {
                    tracing::warn!(error = %format!("{e:#}"), "package index refresh failed");
                }
                match staging.poll_due(chrono::Utc::now()).await {
                    Ok(s) if s.sources > 0 => tracing::info!(?s, "feed round done"),
                    Ok(_) => {}
                    Err(e) => tracing::warn!(error = %format!("{e:#}"), "feed round failed"),
                }
                if let Err(e) = staging.rescan_round(20).await {
                    tracing::warn!(error = %format!("{e:#}"), "rescan round failed");
                }
                if let Err(e) = staging.file_lookup_round(20).await {
                    tracing::warn!(error = %format!("{e:#}"), "file lookups failed");
                }
                // Pass-through: keep the state current, store what an admin asked for, and
                // everything again once pass-through is off.
                match staging.pass_through_active(None).await {
                    Ok(active) => {
                        if let Err(e) = staging.store_round(active, 5).await {
                            tracing::warn!(error = %format!("{e:#}"), "storing upstream files failed");
                        }
                    }
                    Err(e) => tracing::warn!(error = %format!("{e:#}"), "pass-through state"),
                }
                // Driver updates: catalog lookups for the fleet's hardware, approved files.
                match staging.driver_round(chrono::Utc::now()).await {
                    Ok(s) if s != Default::default() => tracing::info!(?s, "driver round done"),
                    Ok(_) => {}
                    Err(e) => tracing::warn!(error = %format!("{e:#}"), "driver round failed"),
                }
            }
            _ = mdm_http::shutdown_signal() => return Ok(()),
        }
    }
}
