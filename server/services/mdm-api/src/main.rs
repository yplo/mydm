// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
use anyhow::{bail, Context};
use mdm_api::{package_icons, router, AppState};

/// Limits only the process that reads a package (`mdm_pkgicon::limits`).
#[global_allocator]
static ALLOCATOR: mdm_pkgicon::limits::Capped = mdm_pkgicon::limits::Capped;

fn main() -> anyhow::Result<()> {
    // Before anything is set up: this process reads one package and ends.
    let mut args = std::env::args_os().skip(1);
    let what = args.next();
    if what.as_ref().is_some_and(|a| a == package_icons::READ_ONE) {
        return package_icons::read_one(args);
    }
    if what.is_some_and(|a| a == package_icons::READ_PICTURE) {
        use mdm_core::app_icon::{MAX_BYTES, MAX_PX};
        mdm_pkgicon::limits::read_picture(MAX_PX, MAX_BYTES as u64);
    }
    match std::env::current_exe() {
        Ok(program) => package_icons::read_with(program),
        Err(e) => tracing::warn!(error = %e, "packages are read inside the service"),
    }
    serve()
}

/// Create or update the other services' login roles (`MDM_SERVICE_LOGINS` from the supervisor:
/// `<service>=<role>:<password>`, comma-separated; `MDM_STAGING_DB_PASSWORD` from the admin), and
/// tell the supervisor (`MDM-DB-ROLES`). A database login that may not create roles leaves every
/// service on this one.
async fn service_logins(pool: &sqlx::PgPool) -> anyhow::Result<()> {
    use mdm_db::roles;
    let var = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
    let mut wanted: Vec<(String, String, Vec<String>)> = vec![];
    for login in var("MDM_SERVICE_LOGINS").unwrap_or_default().split(',') {
        if login.trim().is_empty() {
            continue;
        }
        let (service, rest) = login.split_once('=').context("MDM_SERVICE_LOGINS")?;
        let (role, password) = rest.split_once(':').context("MDM_SERVICE_LOGINS")?;
        let grants = match service.trim() {
            "mdm-device" => roles::device_grants(role),
            "mdm-broker" => roles::broker_grants(role),
            "mdm-staging" => roles::staging_grants(role),
            other => bail!("MDM_SERVICE_LOGINS: no service `{other}`"),
        };
        wanted.push((
            role.to_string(),
            password.to_string(),
            grants.map_err(anyhow::Error::msg)?,
        ));
    }
    if let Some(pw) = var("MDM_STAGING_DB_PASSWORD") {
        if pw.len() < 16 {
            bail!("MDM_STAGING_DB_PASSWORD must be at least 16 characters");
        }
        let grants = roles::staging_grants(roles::STAGING_ROLE).map_err(anyhow::Error::msg)?;
        wanted.push((roles::STAGING_ROLE.to_string(), pw, grants));
    }
    if wanted.is_empty() {
        return Ok(());
    }
    for (role, pw, grants) in wanted {
        match roles::provision(pool, &role, &pw, grants).await {
            Ok(()) => {}
            // insufficient_privilege: a managed database whose login may not create roles.
            Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("42501") => {
                tracing::warn!(%role, error = %e, "this database login may not create roles: every service uses it");
                println!("MDM-DB-ROLES unavailable");
                return Ok(());
            }
            Err(e) => {
                return Err(e).with_context(|| format!("setting up the database role {role}"))
            }
        }
    }
    println!("MDM-DB-ROLES ready");
    Ok(())
}

#[tokio::main]
async fn serve() -> anyhow::Result<()> {
    mdm_http::init_tracing();
    // One TLS crypto provider for the process (OIDC calls to the identity provider).
    let _ = rustls::crypto::ring::default_provider().install_default();

    let db_url = std::env::var("MDM_DATABASE_URL").context("MDM_DATABASE_URL is not set")?;
    let listen = std::env::var("MDM_API_LISTEN").unwrap_or_else(|_| "127.0.0.1:8080".into());
    // MDM_ADMIN_TOKENS: comma-separated, so old and new can overlap during a roll. Optional:
    // way_in::check below makes sure somebody can sign in.
    let admin_tokens =
        mdm_api::way_in::admin_tokens(|k| std::env::var(k).ok()).map_err(anyhow::Error::msg)?;

    let pool = mdm_db::connect(&db_url, mdm_db::pool_size(10))
        .await
        .context("connecting to PostgreSQL")?;
    mdm_db::migrate(&pool).await.context("running migrations")?;
    // The other services' logins (docs/design/database-roles-per-service.md): roles with only the
    // rights each needs, with the passwords the supervisor derived (or MDM_STAGING_DB_PASSWORD).
    service_logins(&pool).await?;

    let mut state = AppState::new(pool, mdm_core::DEFAULT_TENANT_ID, &admin_tokens);
    // One-line enrollment: MDM_PUBLIC_URL is the HTTPS address devices enroll with
    // (e.g. https://mdm.corp.lan); MDM_BOOTSTRAP_URL is where they fetch
    // /mdm/install.sh and .ps1 (default: MDM_PUBLIC_URL, or the console's address when that is
    // mydm-device.<console name>, which needs no DNS record; http:// on the LAN is fine);
    // MDM_CA_SHA256 is the root CA hash the agent pins.
    // Empty values count as unset (compose passes empty strings for optional settings).
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
    if let Some(url) = env("MDM_PUBLIC_URL") {
        let boot =
            env("MDM_BOOTSTRAP_URL").unwrap_or_else(|| mdm_core::device_address::shown(&url));
        let ca = env("MDM_CA_SHA256");
        state = state
            .with_install(&boot, &url, ca.as_deref())
            .map_err(anyhow::Error::msg)?;
    } else {
        tracing::warn!("MDM_PUBLIC_URL is not set; one-line enrollment is disabled");
    }
    // MDM_KEK: key-encryption keys `kid:<base64url 32 bytes>`, newest first,
    // comma-separated so the KEK can be rolled. Interim until mdm-supervisor
    // unlocks it from a TPM or passphrase. Without it, signing is disabled.
    match std::env::var("MDM_KEK") {
        Ok(spec) => {
            let kek = mdm_signer::Kek::parse(&spec)?;
            state = state.with_kek(kek);
        }
        Err(_) => tracing::warn!("MDM_KEK is not set; policy publishing and commands are disabled"),
    }
    // What is sealed under an older KEK moves to the newest one in the background; a KEK that is
    // missing is reported, also when none is set (mdm_api::kek_rewrap).
    mdm_api::kek_rewrap::spawn(state.clone());
    // MDM_CONTENT_DIR: where blobs live, by SHA-256 (default ./content).
    let content_dir = std::env::var("MDM_CONTENT_DIR").unwrap_or_else(|_| "content".into());
    state = state.with_content(mdm_content::ContentStore::new(content_dir));
    // MDM_APP_LOGOS_DIR: substitute icons (schema/app-logos). A server without them only shows small icons.
    if let Some(dir) = env("MDM_APP_LOGOS_DIR") {
        match mdm_api::substitute_icons::Set::load(dir.as_ref()) {
            Ok(set) => state = state.with_app_logos(set),
            Err(e) => tracing::warn!(error = %format!("{e:#}"), "no substitute app icons"),
        }
    }
    if let Some(url) = env("MDM_NETBOOT_URL") {
        state = state.with_netboot_url(&url);
    }
    // MDM_BOOT_IMAGE_DIR: a mounted folder of installation ISOs, added as boot images on request.
    if let Some(dir) = env("MDM_BOOT_IMAGE_DIR") {
        state = state.with_boot_image_dir(dir);
    }
    // MDM_CONTENT_MAX_MB locks the `content.max_upload_mb` setting; checked here so a typo stops the start.
    if let Some(mb) = env("MDM_CONTENT_MAX_MB") {
        mb.trim().parse::<u64>().context("MDM_CONTENT_MAX_MB")?;
    }
    // MDM_CONSOLE_DIR: the built console (console/dist); served at / when set.
    if let Some(dir) = env("MDM_CONSOLE_DIR") {
        state.console_dir = Some(dir.into());
    }
    // MDM_VAULT_APPROVAL=required: a second admin approves every vault password view (four-eyes).
    match env("MDM_VAULT_APPROVAL").as_deref() {
        None | Some("off") => {}
        Some("required") => state = state.with_vault_approval(true),
        Some(other) => {
            anyhow::bail!("MDM_VAULT_APPROVAL must be `required` or `off`, not `{other}`")
        }
    }
    // MDM_CONSOLE_URL: the console's address as browsers see it; enables security-key sign-in.
    if let Some(url) = env("MDM_CONSOLE_URL") {
        state = state.with_console_url(&url).map_err(anyhow::Error::msg)?;
    }
    // Windows Update has neither the agent's fallback for `mydm-device.<console name>` nor a route
    // through the devices' proxy host: it uses the console's address there. MDM_INTERNAL_KEY means
    // the supervisor owns the console port and passes Windows Update on to mdm-device.
    if let (Some(url), Some(_)) = (env("MDM_PUBLIC_URL"), env("MDM_INTERNAL_KEY")) {
        state.windows_update_url = mdm_api::windows_update::own_address(
            &url,
            env("MDM_CONSOLE_URL").as_deref(),
            env("MDM_DEVICE_PROXY_KEYS").is_some(),
        );
    }
    // MDM_SSO_DEVICE_URL: where browsers of managed devices show their certificate (contract §41),
    // after MDM_CONSOLE_URL. MDM_SSO_DEVICE_LISTEN below serves it.
    if let Some(url) = env("MDM_SSO_DEVICE_URL") {
        state = state
            .with_sso_device_url(&url)
            .map_err(anyhow::Error::msg)?;
    }
    // MDM_FEED_SEAL_KEY: public half of the key feed credentials are sealed to (staging holds the
    // private half in MDM_FEED_KEYS). Without it, feeds can't have credentials.
    if let Some(spec) = env("MDM_FEED_SEAL_KEY") {
        state = state
            .with_feed_seal_key(&spec)
            .map_err(anyhow::Error::msg)?;
    }
    // Upstream app updates: quarantine, approval and rollout engine (MDM_APP_UPDATES_TICK_SECS,
    // default 300; 0 turns it off, e.g. when another mdm-api process runs it).
    let tick: u64 = env("MDM_APP_UPDATES_TICK_SECS")
        .map(|v| v.parse())
        .transpose()
        .context("MDM_APP_UPDATES_TICK_SECS")?
        .unwrap_or(300);
    if tick > 0 && state.signer.is_some() {
        mdm_api::app_updates::spawn_engine(
            state.clone(),
            std::time::Duration::from_secs(tick.max(10)),
        );
    }
    // Quiet answers, rate limits and bans: MDM_TRUSTED_PROXIES, the supervisor's MDM_INTERNAL_KEY
    // and admins' MDM_DIAGNOSTIC_KEYS.
    let mut shield = mdm_http::guard::Shield::from_env(state.pool.clone(), state.tenant_id);
    // MDM_INTERNAL_KEY: set by the supervisor when it owns the console port; every request must
    // then come through it (other local callers get a bare 404).
    if let Some(key) = env("MDM_INTERNAL_KEY") {
        shield = shield.with_internal_key(key.trim());
    }
    state = state.with_shield(shield);
    // The upgrade wizard compares this version with the one that ran before (before
    // first_start, so a new installation, demo or not, counts as new).
    if let Err(e) = mdm_api::upgrade::record_start(&state).await {
        tracing::warn!(error = %e, "could not record the server version for the upgrade wizard");
    }
    // A database that came back from a backup, before anything publishes: its next versions start
    // above those the lost server gave out, and every group is signed again (mdm_api::restored).
    if let Err(e) = mdm_api::restored::run(&state).await {
        tracing::warn!(error = %format!("{e:#}"), "could not check for a restored database; trying again in a minute");
    }
    mdm_api::restored::spawn(state.clone());
    // Since when each key from the environment is in use, for the reminders to replace it. Before
    // first_start as well: a new installation's keys are new.
    if let Some(signer) = &state.signer {
        let keys = mdm_api::environment_keys::present(&signer.kek, &admin_tokens, env);
        if let Err(e) = mdm_api::environment_keys::record(&state, &keys).await {
            tracing::warn!(error = %e, "could not record the keys of the environment; reminders to replace them may be late");
        }
    }
    // First start of a new installation: the public feed presets as feeds (MDM_DEFAULT_FEEDS,
    // default `all`) and, with MDM_DEMO=1, demo data (a `demo` Owner, device users, a group per
    // platform). Each step runs once per tenant (mdm_api::setup).
    let default_feeds = mdm_api::setup::DefaultFeeds::parse(env("MDM_DEFAULT_FEEDS").as_deref())
        .map_err(anyhow::Error::msg)?;
    let demo =
        mdm_api::setup::demo_requested(env("MDM_DEMO").as_deref()).map_err(anyhow::Error::msg)?;
    let report = mdm_api::setup::first_start(&state, default_feeds, demo)
        .await
        .context("first-start setup")?;
    if let Some(n) = report.feeds_added {
        tracing::info!(feeds = n, "added the default feeds");
    }
    if report.demo {
        tracing::info!("added the demo data");
    }
    // The first-run wizard (mdm_api::wizard): only on a new installation without MDM_DEMO, with a
    // one-time setup code made at each start (or MDM_SETUP_CODE). Existing installs skip it.
    let preset = mdm_api::wizard::parse_preset(env("MDM_SETUP_CODE").as_deref())
        .map_err(anyhow::Error::msg)?;
    match mdm_api::wizard::open(&state, preset, demo)
        .await
        .context("first-run wizard")?
    {
        mdm_api::wizard::Opened::NewCode(code) => {
            tracing::warn!(
                "first-run setup: open the console and enter the setup code {code} (valid until setup finishes; a restart makes a new one)"
            );
        }
        mdm_api::wizard::Opened::Preset => {
            tracing::warn!(
                "first-run setup: open the console and enter the setup code set as MDM_SETUP_CODE in the container's environment (usually the .env file beside the compose file); it is never written to this log"
            );
        }
        mdm_api::wizard::Opened::Closed(_) => {}
    }
    // Without a bootstrap token somebody else must be able to sign in.
    mdm_api::way_in::check(&state).await?;
    // Started by the host updater: let it see the new version until it reports (the updater of
    // v26.12.2 reads it without a credential and would otherwise put the old image back).
    if mdm_api::agent_updates::host_update_running(&state)
        .await
        .context("host update state")?
    {
        mdm_db::report_host_update(true);
    }
    mdm_api::policy::prepare_schemas();
    // Demo steps that wait for signing keys (the kiosk policies) are retried every minute.
    mdm_api::setup::spawn_pending(state.clone());
    mdm_api::setup::spawn_boot_downloads(state.clone());
    // Copies from the boot image folder that a restart cut off.
    mdm_db::boot_downloads::fail_interrupted_copies(&state.pool, state.tenant_id).await?;
    // Icons inside app packages.
    mdm_api::package_icons::spawn(state.clone());
    mdm_api::app_icon_publish::spawn(state.clone());
    mdm_api::app_icons::spawn(state.clone());
    // Icons staging found on web apps' sites.
    mdm_api::web_app_detect::spawn(state.clone());
    // Imports the Windows update catalog staging downloaded.
    mdm_api::os_catalog::spawn(state.clone());
    // Points groups at the Windows Update server chosen before the signing keys existed.
    if state.signer.is_some() {
        mdm_api::windows_update::spawn(state.clone());
    }
    // Nightly cleanup (replaced update approvals, old app versions, unused files).
    mdm_api::cleanup::spawn(state.clone());
    mdm_api::compliance_trend::spawn(state.clone());
    mdm_api::sso::spawn(state.clone());
    mdm_api::storage::spawn(state.clone());
    // The audit log goes on to the organization's log server.
    mdm_api::syslog::spawn(state.clone());
    // SAML identity provider metadata, fetched again daily.
    mdm_api::saml::spawn(state.clone());
    // People's groups at Microsoft Entra ID, checked daily where the setting is on.
    mdm_api::directory_groups::spawn(state.clone());
    mdm_api::backups::spawn(state.clone());
    // Compliance by framework: index policy versions published before the index existed.
    {
        let pool = state.pool.clone();
        tokio::spawn(async move {
            match mdm_db::compliance_refs::backfill(&pool).await {
                Ok(0) => {}
                Ok(n) => tracing::info!(versions = n, "compliance framework index filled"),
                Err(e) => tracing::warn!(error = %e, "compliance framework index"),
            }
        });
    }
    // An approved update this server is already past (updated by hand) would only take it back.
    match mdm_api::agent_updates::supersede_outdated(&state).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(closed = n, "outdated server update approvals closed"),
        Err(e) => tracing::warn!(error = %e, "closing outdated server update approvals"),
    }
    // Agent packages bundled in the image (the -agents variant), copied when first needed.
    mdm_api::agent_updates::spawn_bundle(state.clone());
    // Trial, A/B and gradual rollout of agent releases.
    mdm_api::agent_updates::spawn_rollouts(state.clone(), std::time::Duration::from_secs(300));
    // Trial, A/B and gradual deployment of app versions and Windows updates.
    mdm_api::deployments::spawn(state.clone());
    // App control: auto-approve rules, request expiry, retention of training data and events.
    mdm_api::app_control::spawn(state.clone());
    // Compliance actions: notify, quarantine and lock after each group's grace periods.
    mdm_api::compliance_actions::spawn(state.clone());
    mdm_api::work_profile_sweep::spawn(state.clone());
    // Removal requests: automatic approvals for personal phones, failed and expired commands.
    mdm_api::removal_requests::spawn(state.clone());
    mdm_api::network_certs::spawn(state.clone());
    // Replace device: wipes when due, expiry, closing (docs/contracts/v1.md §43).
    mdm_api::replace::spawn(state.clone());
    // Device naming rules: once a minute.
    mdm_api::naming::spawn(state.clone());
    // Requests for a second admin on roles and accounts that nobody decided: once a minute.
    mdm_api::role_approval::spawn(state.clone());
    // Branch sites: each site's `Edges:` policy follows its edges (also after mdm-device revoked one).
    if state.signer.is_some() {
        mdm_api::sites::spawn(state.clone());
    }
    // Remote staging: end old bundle key overlaps, drop expired uploads.
    mdm_api::staging_machines::spawn(state.clone());
    // The signed list of trusted roots follows the roots and the policy key (contract §50).
    mdm_api::server_trust::spawn(state.clone());
    // What a replaced signing key signed is signed again (also after a round that was cut off).
    mdm_api::resign::spawn(state.clone());
    {
        // Categories of feed packages stored before they had one (migration 20261205000500).
        let pool = state.pool.clone();
        tokio::spawn(async move {
            match mdm_db::feed_packages::fill_categories(&pool).await {
                Ok(0) => {}
                Ok(n) => tracing::info!(rows = n, "feed package categories filled"),
                Err(e) => tracing::warn!(error = %e, "filling feed package categories failed"),
            }
        });
    }
    // MDM_SSO_DEVICE_LISTEN: the certificate address itself, with a certificate from the server
    // TLS CA or from MDM_SSO_DEVICE_CERT / MDM_SSO_DEVICE_KEY.
    if let Some(addr) = env("MDM_SSO_DEVICE_LISTEN") {
        let files = match (env("MDM_SSO_DEVICE_CERT"), env("MDM_SSO_DEVICE_KEY")) {
            (Some(c), Some(k)) => Some((c, k)),
            (None, None) => None,
            _ => bail!("set both MDM_SSO_DEVICE_CERT and MDM_SSO_DEVICE_KEY, or neither"),
        };
        mdm_api::sso::device::listen(state.clone(), addr.trim(), files).await?;
    }
    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .with_context(|| format!("binding {listen}"))?;
    tracing::info!(%listen, "mdm-api listening");
    // Not axum::serve: silenced answers must close the connection (protection.answer = drop).
    mdm_http::serve::serve(listener, router(state), mdm_http::shutdown_signal()).await?;
    Ok(())
}
