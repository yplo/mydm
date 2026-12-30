// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
use anyhow::Context;
use mdm_staging::{remote, Staging};
use std::path::{Path, PathBuf};

const USAGE: &str = "mdm-staging: the staging service, and the commands of a remote staging machine

  mdm-staging                              run the service
  mdm-staging setup <file> [--offline] [--request <file>]
                                           pair with the server, from its setup file; --offline
                                           writes a join request to bring to the server
  mdm-staging status                       what this machine is paired with, and how far it got
  mdm-staging sync                         exchange bundles with the server now
  mdm-staging sync-folder <folder> [--part-mb <n>]
                                           exchange through a carried or mirrored folder
  mdm-staging import-work <file>           take in a work bundle
  mdm-staging export-results <file or folder> [--full]
                                           write a results bundle; --full: files sent before too
  mdm-staging rotate-key                   start replacing the key that signs results bundles
  mdm-staging --new-feed-key [kid]         make a feed-credential key pair
  mdm-staging --db-grants [role]           SQL grants for a login role";

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.trim().is_empty())
}

/// Where a remote staging machine keeps its state (its database is elsewhere).
fn state_dir() -> PathBuf {
    env("MDM_STAGING_STATE_DIR")
        .unwrap_or_else(|| "/var/lib/mdm/staging".into())
        .into()
}

/// Pair from the setup file; without a connection, write the join request to `request`.
async fn run_setup(dir: &Path, file: &Path, offline: bool, request: &Path) -> anyhow::Result<()> {
    let b = std::fs::read(file).with_context(|| format!("reading {}", file.display()))?;
    let setup: remote::Setup = serde_json::from_slice(&b).context("not a setup file")?;
    let name = setup.name.clone();
    match remote::setup(dir, setup, offline).await? {
        remote::Joined::Online => println!(
            "Paired as {name}. The service exchanges bundles with the server by itself now."
        ),
        remote::Joined::Request(body) => {
            remote::write_private(request, &serde_json::to_vec_pretty(&body)?)?;
            println!(
                "Join request written to {} (it holds the one-time join token: keep it secret).\n\
                 On the server's side: mydmctl staging join {name} {}",
                request.display(),
                request.file_name().unwrap_or_default().to_string_lossy()
            );
        }
    }
    println!("The setup file isn't needed any more: delete it.");
    Ok(())
}

/// A whole number from the environment.
fn number(k: &str, default: u64) -> anyhow::Result<u64> {
    match env(k) {
        Some(v) => v.trim().parse().with_context(|| k.to_string()),
        None => Ok(default),
    }
}

/// This machine's rounds, with their database, content store and network settings.
fn staging_for(pool: sqlx::PgPool, tenant_id: uuid::Uuid) -> anyhow::Result<Staging> {
    // MDM_FEED_KEYS: private halves of the feed-credential keys, newest first (never MDM_KEK).
    let feed_keys = match env("MDM_FEED_KEYS") {
        Some(spec) => mdm_db::app_updates::parse_feed_keys(&spec).map_err(anyhow::Error::msg)?,
        None => {
            tracing::warn!("MDM_FEED_KEYS is not set; feeds with credentials can't be polled");
            vec![]
        }
    };
    // The proxy itself comes from the global settings (network.*; MDM_PROXY, MDM_NO_PROXY,
    // MDM_PROXY_USER and MDM_PROXY_PASSWORD override them). MDM_PROXY_CA: a PEM file of roots
    // for a proxy that inspects TLS. Environment proxies (HTTP_PROXY…) are not used implicitly.
    let mut egress = mdm_feeds::net::Egress::default();
    if let Some(path) = env("MDM_PROXY_CA") {
        let pem = std::fs::read(&path).with_context(|| format!("MDM_PROXY_CA {path}"))?;
        reqwest_check_pem(&pem)?;
        egress.extra_roots_pem.push(pem);
    }
    Ok(Staging {
        pool,
        tenant_id,
        store: mdm_content::ContentStore::new(
            std::env::var("MDM_CONTENT_DIR").unwrap_or_else(|_| "content".into()),
        ),
        feed_keys,
        max_bytes: number("MDM_CONTENT_MAX_MB", 4096)? * 1024 * 1024,
        egress,
    })
}

/// A remote staging machine's own database, with its schema up to date.
async fn own_database(st: &remote::State) -> anyhow::Result<sqlx::PgPool> {
    let url = env("MDM_DATABASE_URL").context(
        "MDM_DATABASE_URL is not set (a remote staging machine has a database of its own)",
    )?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(mdm_db::pool_size(8))
        .connect(&url)
        .await
        .context("connecting to this machine's database")?;
    remote::prepare_database(&pool, st).await?;
    Ok(pool)
}

/// The commands of a remote staging machine; `false` when `args` is none of them.
async fn remote_command(dir: &Path, args: &[String]) -> anyhow::Result<bool> {
    let Some(cmd) = args.first() else {
        return Ok(false);
    };
    let flag = |f: &str| args.iter().any(|a| a == f);
    let value = |f: &str| -> Option<String> {
        let i = args.iter().position(|a| a == f)?;
        args.get(i + 1).cloned()
    };
    let path = |what: &str| -> anyhow::Result<PathBuf> {
        args.get(1)
            .filter(|a| !a.starts_with("--"))
            .map(PathBuf::from)
            .with_context(|| format!("{what} is missing\n\n{USAGE}"))
    };
    let cmd = cmd.trim_start_matches("--");
    match cmd {
        "help" => println!("{USAGE}"),
        "setup" => {
            let file = path("the setup file")?;
            let request = value("--request").unwrap_or_else(|| "join-request.json".into());
            run_setup(dir, &file, flag("--offline"), Path::new(&request)).await?;
        }
        "status" | "sync" | "sync-folder" | "import-work" | "export-results" | "rotate-key" => {
            let st = remote::State::load(dir)
                .context("this isn't a remote staging machine yet: run setup first")?;
            if cmd == "status" {
                println!("{}", serde_json::to_string_pretty(&st.summary())?);
                return Ok(true);
            }
            let staging = staging_for(own_database(&st).await?, st.tenant_id)?;
            let done = match cmd {
                "sync" => remote::sync(&staging, dir).await?,
                "sync-folder" => {
                    let mb = value("--part-mb")
                        .map(|v| v.parse::<u64>().context("--part-mb"))
                        .transpose()?;
                    anyhow::ensure!(
                        mb.is_none_or(|m| (1..=4096).contains(&m)),
                        "--part-mb must be between 1 and 4096 (for FAT32 media at most 4095)"
                    );
                    remote::sync_folder(&staging, dir, &path("the folder")?, mb).await?
                }
                "import-work" => {
                    remote::import_work(&staging.pool, dir, &path("the work bundle")?).await?
                }
                "export-results" => {
                    let dest = path("where to write the results bundle")?;
                    match remote::export_results(&staging, dir, &dest, flag("--full")).await? {
                        Some(p) => serde_json::json!({ "file": p }),
                        None => serde_json::json!({ "file": null, "nothing_new": true }),
                    }
                }
                _ => {
                    serde_json::json!({ "next_bundle_key": remote::rotate_key(&staging.pool, dir).await? })
                }
            };
            println!("{}", serde_json::to_string_pretty(&done)?);
        }
        _ => return Ok(false),
    }
    Ok(true)
}

/// A remote staging machine exchanges bundles on a timer: over HTTPS when it is paired that way,
/// and through `MDM_STAGING_TRANSFER_DIR` when that is set.
fn spawn_exchange(staging: std::sync::Arc<Staging>, dir: PathBuf, every: u64) {
    let folder = env("MDM_STAGING_TRANSFER_DIR").map(PathBuf::from);
    tokio::spawn(async move {
        let mut every = tokio::time::interval(std::time::Duration::from_secs(every));
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            every.tick().await;
            let online = remote::State::load(&dir).is_ok_and(|s| s.server_url.is_some());
            if online {
                match remote::sync(&staging, &dir).await {
                    Ok(r) => tracing::info!(result = %r, "exchanged bundles with the server"),
                    Err(e) => {
                        tracing::warn!(error = %format!("{e:#}"), "exchange with the server failed")
                    }
                }
            }
            if let Some(f) = &folder {
                match remote::sync_folder(&staging, &dir, f, None).await {
                    Ok(r) => tracing::info!(result = %r, "exchanged bundles through the folder"),
                    Err(e) => {
                        tracing::warn!(error = %format!("{e:#}"), "exchange through the folder failed")
                    }
                }
            }
        }
    });
}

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
    let dir = state_dir();
    if remote_command(&dir, &args[1..]).await? {
        return Ok(());
    }
    if let Some(a) = args.get(1) {
        anyhow::bail!("unknown command `{a}`\n\n{USAGE}");
    }
    // A container set up without a shell: the setup file named here is used once.
    if let Some(file) = env("MDM_STAGING_SETUP_FILE").filter(|_| !remote::is_set_up(&dir)) {
        std::fs::create_dir_all(&dir)?;
        run_setup(
            &dir,
            Path::new(&file),
            false,
            &dir.join("join-request.json"),
        )
        .await?;
    }
    if remote::is_set_up(&dir) {
        let st = remote::State::load(&dir)?;
        let pool = loop {
            match own_database(&st).await {
                Ok(p) => break p,
                Err(e) => {
                    tracing::warn!(error = %format!("{e:#}"), "waiting for this machine's database");
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                }
            }
        };
        tracing::info!(name = %st.name, staging_id = %st.staging_id, "remote staging machine");
        let staging = std::sync::Arc::new(staging_for(pool, st.tenant_id)?);
        let every = number("MDM_STAGING_SYNC_SECS", 600)?.max(30);
        spawn_exchange(staging.clone(), dir, every);
        return serve(staging).await;
    }
    serve_beside_the_server().await
}

/// Staging beside the server: its database, through the restricted role `mdm-api` makes.
async fn serve_beside_the_server() -> anyhow::Result<()> {
    let db_url = std::env::var("MDM_DATABASE_URL").context("MDM_DATABASE_URL is not set")?;
    let opts = mdm_db::roles::staging_connect_options(
        &db_url,
        env("MDM_STAGING_DATABASE_URL").as_deref(),
        env("MDM_STAGING_DB_PASSWORD").as_deref(),
    )
    .context("MDM_DATABASE_URL / MDM_STAGING_DATABASE_URL")?;
    // The role may not exist yet: mdm-api creates it after migrating. Retry until it can connect.
    let pool = loop {
        match sqlx::postgres::PgPoolOptions::new()
            .max_connections(mdm_db::pool_size(5))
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
    let staging = staging_for(pool, mdm_core::DEFAULT_TENANT_ID)?;
    serve(std::sync::Arc::new(staging)).await
}

/// How many `PgListener`s (counted by the supervisor too: `STAGING_LISTENERS`) [`serve`] opens: web app icons, the Windows update catalog, agent packages
/// and package searches.
const LISTENERS: u32 = 4;

/// The rounds, until the process is told to stop.
async fn serve(staging: std::sync::Arc<Staging>) -> anyhow::Result<()> {
    // How often to look for due feeds (each feed has its own poll interval).
    let tick = number("MDM_STAGING_TICK_SECS", 300)?.max(10);
    // Every listener keeps its connection for as long as staging runs, so they get a pool of their
    // own: out of the working pool they would leave the rounds too few. One per listener below.
    let listeners = sqlx::postgres::PgPoolOptions::new()
        .max_connections(LISTENERS)
        .connect_with((*staging.pool.connect_options()).clone())
        .await
        .context("connecting the listeners")?;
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
                if let Err(e) = staging.removal_tool_round().await {
                    tracing::warn!(error = %format!("{e:#}"), "removal tool downloads failed");
                }
                if let Err(e) = staging.boot_image_round().await {
                    tracing::warn!(error = %format!("{e:#}"), "boot image downloads failed");
                }
            }
        });
    }
    // Helm for devices, once a chart is tracked: its own task, since it is a large download.
    // Every minute: settings that update Helm apps aren't published until it is here.
    {
        let staging = staging.clone();
        tokio::spawn(async move {
            let mut every = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                every.tick().await;
                if let Err(e) = staging.helm_program_round().await {
                    tracing::warn!(error = %format!("{e:#}"), "Helm not downloaded");
                }
            }
        });
    }
    // Icons of web apps: woken when one is added, every minute for retries.
    {
        let staging = staging.clone();
        let mut listener = sqlx::postgres::PgListener::connect_with(&listeners).await?;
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
    // Installers an admin fetches by their address: their own task, since a large one takes
    // minutes. A look every few seconds instead of a listener, which would take one more database
    // connection for good.
    {
        let staging = staging.clone();
        tokio::spawn(async move {
            match mdm_db::app_downloads::requeue_interrupted(&staging.pool, staging.tenant_id).await
            {
                Ok(n) if n > 0 => tracing::info!(downloads = n, "app downloads resumed"),
                Ok(_) => {}
                Err(e) => tracing::warn!(error = %e, "app downloads not resumed"),
            }
            if let Err(e) = staging.app_download_leftovers().await {
                tracing::warn!(error = %format!("{e:#}"), "old parts of app downloads not removed");
            }
            let mut every = tokio::time::interval(std::time::Duration::from_secs(5));
            every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut tidied: Option<std::time::Instant> = None;
            loop {
                every.tick().await;
                if tidied.is_none_or(|t| t.elapsed().as_secs() > 3600) {
                    tidied = Some(std::time::Instant::now());
                    if let Err(e) =
                        mdm_db::app_downloads::tidy(&staging.pool, staging.tenant_id).await
                    {
                        tracing::warn!(error = %e, "app downloads not tidied");
                    }
                }
                if let Err(e) = staging.app_download_round(false).await {
                    tracing::warn!(error = %format!("{e:#}"), "app downloads failed");
                }
            }
        });
    }
    // Windows update catalog: its own task, since 700 MB take minutes. Woken by the console's
    // button; every minute for the schedule.
    {
        let staging = staging.clone();
        let mut listener = sqlx::postgres::PgListener::connect_with(&listeners).await?;
        listener.listen(mdm_db::os_catalog::CHANNEL).await?;
        tokio::spawn(async move {
            match mdm_db::os_catalog::requeue_interrupted(&staging.pool, staging.tenant_id).await {
                Ok(true) => tracing::info!("Windows update catalog download resumed"),
                Ok(false) => {}
                Err(e) => tracing::warn!(error = %e, "Windows update catalog download not resumed"),
            }
            let mut every = tokio::time::interval(std::time::Duration::from_secs(60));
            every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = every.tick() => {}
                    n = listener.recv() => if let Err(e) = n {
                        tracing::warn!(error = %e, "Windows update catalog listener");
                        every.tick().await;
                    }
                }
                if let Err(e) = staging.os_catalog_round(chrono::Utc::now()).await {
                    tracing::warn!(error = %format!("{e:#}"), "Windows update catalog round failed");
                }
            }
        });
    }
    // Files of approved Windows updates: their own task, since they can take hours. Looked at every
    // minute; no listener, since nobody waits for an update file at the console.
    {
        let staging = staging.clone();
        tokio::spawn(async move {
            let mut every = tokio::time::interval(std::time::Duration::from_secs(60));
            every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                every.tick().await;
                match staging.update_files_round(chrono::Utc::now()).await {
                    Ok(r) if r != Default::default() => {
                        tracing::info!(?r, "Windows update file round done")
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!(error = %format!("{e:#}"), "Windows update file round failed")
                    }
                }
            }
        });
    }
    // Agent packages someone needs, and index checks an admin asked for (PLAN.md, "Agent and
    // server updates from the console"): their own task, woken at once and every minute, so an
    // install script waiting for a package never waits behind a feed round (the first refresh of
    // every preset feed after a start takes many minutes).
    {
        let staging = staging.clone();
        let mut listener = sqlx::postgres::PgListener::connect_with(&listeners).await?;
        listener
            .listen(mdm_db::agent_updates::FETCH_CHANNEL)
            .await?;
        tokio::spawn(async move {
            let mut every = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                tokio::select! {
                    _ = every.tick() => {}
                    n = listener.recv() => if let Err(e) = n {
                        tracing::warn!(error = %e, "agent package listener");
                        every.tick().await;
                    }
                }
                agent_round(&staging).await;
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
    // picks up any that arrived while the listener was down. They run apart from the rounds: a
    // search never waits for a feed round or a download to finish.
    let search = {
        let staging = staging.clone();
        move || {
            let staging = staging.clone();
            tokio::spawn(async move {
                if let Err(e) = staging.run_lookups().await {
                    tracing::warn!(error = %format!("{e:#}"), "package search failed");
                }
            });
        }
    };
    let mut listener = sqlx::postgres::PgListener::connect_with(&listeners).await?;
    listener.listen("mdm_feed_lookup").await?;
    let woken = std::sync::Arc::new(tokio::sync::Notify::new());
    {
        let (search, woken) = (search.clone(), woken.clone());
        tokio::spawn(async move {
            loop {
                if let Err(e) = listener.recv().await {
                    tracing::warn!(error = %e, "lookup listener");
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                }
                search();
                woken.notify_one();
            }
        });
    }
    loop {
        tokio::select! {
            _ = woken.notified() => {
                if let Err(e) = staging.refresh_indexes(chrono::Utc::now()).await {
                    tracing::warn!(error = %format!("{e:#}"), "package index refresh failed");
                }
                // Packages just imported or tracked are due now: check them at once.
                if let Err(e) = staging.poll_due(chrono::Utc::now()).await {
                    tracing::warn!(error = %format!("{e:#}"), "feed round failed");
                }
                // Rescans an admin asked for (malware scan).
                if let Err(e) = staging.rework_package_sets().await {
                    tracing::warn!(error = %format!("{e:#}"), "packages not worked out again");
                }
                if let Err(e) = staging.rescan_round(20).await {
                    tracing::warn!(error = %format!("{e:#}"), "rescan round failed");
                }
            }
            _ = interval.tick() => {
                search();
                if let Err(e) = staging.refresh_indexes(chrono::Utc::now()).await {
                    tracing::warn!(error = %format!("{e:#}"), "package index refresh failed");
                }
                match staging.poll_due(chrono::Utc::now()).await {
                    Ok(s) if s.sources > 0 => tracing::info!(?s, "feed round done"),
                    Ok(_) => {}
                    Err(e) => tracing::warn!(error = %format!("{e:#}"), "feed round failed"),
                }
                if let Err(e) = staging.rework_package_sets().await {
                    tracing::warn!(error = %format!("{e:#}"), "packages not worked out again");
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
                // Firmware of Linux devices: the signed list once a day, approved files.
                match staging.firmware_round(chrono::Utc::now()).await {
                    Ok(s) if s != Default::default() => tracing::info!(?s, "firmware round done"),
                    Ok(_) => {}
                    Err(e) => tracing::warn!(error = %format!("{e:#}"), "firmware round failed"),
                }
                match staging.release_memory().await {
                    Ok(0) => {}
                    Ok(n) => tracing::debug!(indexes = n, "package indexes let go"),
                    Err(e) => tracing::warn!(error = %format!("{e:#}"), "memory not released"),
                }
            }
            _ = mdm_http::shutdown_signal() => return Ok(()),
        }
    }
}
