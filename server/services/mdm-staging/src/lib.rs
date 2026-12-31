// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Staging: the only process that talks to app feeds (PLAN.md, "Upstream updates: quarantine,
//! then automatic or manual approval"; ARCHITECTURE.md §5.2).
//!
//! Each round, for every tracked app whose feed is due:
//!
//! 1. list the package's versions on the feed;
//! 2. record versions not seen before (`first_seen_at` = now; the first round of a newly
//!    tracked app records only the newest version, as the baseline);
//! 3. refresh `listed` / moderation for known versions, and mark versions gone from the feed
//!    as unlisted (the server then withdraws them or halts rollout);
//! 4. fetch and convert versions not converted yet: download, check the published checksum,
//!    store the installer in the content store and write the `desktop.applications@1` value;
//!    anything that can't be converted or verified lands in `review`.
//!
//! Status changes (ready, approved, withdrawn, needs review) are made by the server's engine,
//! not here.
//!
//! It runs beside the server, sharing its database and content directory, or away from it on a
//! machine of its own with its own database, exchanging signed bundles (`remote.rs`); the rounds
//! are the same.

pub mod agent_source;
pub mod app_downloads;
pub mod boot_images;
pub mod drivers;
pub mod feed_search;
pub mod firmware;
pub mod held;
pub mod helm_program;
pub mod os_catalog;
pub mod package_sets;
pub mod pass_through;
pub mod remote;
mod remote_https;
pub mod removal_tools;
pub mod scan;
pub mod update_files;
pub mod web_app_icons;

use anyhow::Context;
use chrono::{DateTime, Utc};
use held::Held;
use mdm_codesign::publisher::Publisher;
use mdm_core::archive_app;
use mdm_core::helm_release::Release;
use mdm_core::store::{shorten, MAX_DESCRIPTION};
use mdm_db::app_updates as db;
use mdm_feeds::{
    archive, choco, fetch, winget, FeedClient, FeedConfig, FeedError, FeedKind, Format, Resolved,
};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, LazyLock};
use uuid::Uuid;

/// The apt index each feed was read at last, kept between rounds so tracked apps and searches
/// don't download the repository's index again (only its signed `Release`, to see whether it
/// changed). Which of them stay: [`held`].
static APT_INDEXES: LazyLock<Held<mdm_feeds::apt::Index>> = LazyLock::new(Default::default);
/// The same for F-Droid indexes (only the signed `entry.jar` is fetched while unchanged).
static FDROID_INDEXES: LazyLock<Held<mdm_feeds::fdroid::Index>> = LazyLock::new(Default::default);
/// The same for rpm indexes (only the signed `repomd.xml` is fetched while unchanged).
static RPM_INDEXES: LazyLock<Held<mdm_feeds::rpm::Index>> = LazyLock::new(Default::default);
/// The same for Alpine indexes (only the index file is fetched; parsed again when it changed).
static ALPINE_INDEXES: LazyLock<Held<mdm_feeds::alpine::Index>> = LazyLock::new(Default::default);
/// The same for FreeBSD pkg repositories.
static FREEBSD_INDEXES: LazyLock<Held<mdm_feeds::freebsd::Index>> = LazyLock::new(Default::default);
/// The same for Helm chart repositories.
static HELM_INDEXES: LazyLock<Held<mdm_feeds::helm::Index>> = LazyLock::new(Default::default);

/// Forgets every index held between rounds, as if they were all older than their ten minutes:
/// for tests that move a feed's time forward without waiting.
#[doc(hidden)]
pub fn forget_held_indexes() {
    forget_indexes();
    FDROID_INDEXES.clear();
    FREEBSD_INDEXES.clear();
    HELM_INDEXES.clear();
}

/// The wait in seconds a rate-limited feed asked for, anywhere in an error's chain (the client's
/// [`mdm_feeds::FeedError::RateLimited`]); `None` for any other failure. `mdm_db::app_updates::
/// mark_polled` bounds it.
pub fn asked_wait(e: &anyhow::Error) -> Option<u64> {
    e.chain()
        .find_map(|c| match c.downcast_ref::<mdm_feeds::FeedError>() {
            Some(mdm_feeds::FeedError::RateLimited { retry_after, .. }) => Some(*retry_after),
            _ => None,
        })
}

/// How long a held apt index is used without asking the repository whether it changed.
fn apt_max_age() -> chrono::Duration {
    chrono::Duration::minutes(10)
}

/// Read every Linux repository again at its next use: an admin asked for today's packages.
pub fn forget_indexes() {
    APT_INDEXES.clear();
    RPM_INDEXES.clear();
    ALPINE_INDEXES.clear();
}

/// Largest icon copied from a feed.
const ICON_MAX: u64 = 256 * 1024;
/// Review note for a NuGet version that comes without a `PackageHash`: nothing checks the
/// `.nupkg` against the feed's own record of it.
pub const NO_PACKAGE_HASH: &str =
    "the feed gives no package hash: the .nupkg can't be checked against it";
/// Actor written to the audit log for staging's own writes.
pub const ACTOR: &str = "system:staging";

pub struct Staging {
    pub pool: PgPool,
    pub tenant_id: Uuid,
    pub store: mdm_content::ContentStore,
    /// Feed-credential keys (`MDM_FEED_KEYS`: X25519 private halves, newest first). Staging
    /// never holds the server's `MDM_KEK`.
    pub feed_keys: Vec<(String, [u8; 32])>,
    /// Largest installer or package accepted (`MDM_CONTENT_MAX_MB`).
    pub max_bytes: u64,
    /// Default proxy and extra trusted roots (`MDM_PROXY`, `MDM_NO_PROXY`, `MDM_PROXY_CA`).
    pub egress: mdm_feeds::net::Egress,
}

/// The egress a feed uses: the default, or its own `options.proxy` (`"none"` = direct, or a
/// proxy URL, which gets no credentials: the default proxy's never go to another proxy).
pub fn feed_egress(default: &mdm_feeds::net::Egress, options: &Value) -> mdm_feeds::net::Egress {
    let mut e = default.clone();
    match options["proxy"].as_str() {
        Some("none") => e.proxy = None,
        Some(url) if mdm_feeds::net::ProxySettings::validate(url).is_ok() => {
            e.proxy = Some(mdm_feeds::net::ProxySettings {
                url: url.into(),
                auth: None,
                no_proxy: default.proxy.as_ref().and_then(|p| p.no_proxy.clone()),
            })
        }
        _ => {}
    }
    e
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Summary {
    pub sources: usize,
    pub new_versions: usize,
    pub converted: usize,
    pub errors: usize,
}

impl Staging {
    /// Poll every due tracked app once.
    pub async fn poll_due(&self, now: DateTime<Utc>) -> anyhow::Result<Summary> {
        let mut sum = Summary::default();
        for src in db::due_sources(&self.pool, self.tenant_id, now).await? {
            sum.sources += 1;
            match self.poll_source(&src, now).await {
                Ok((n, c)) => {
                    sum.new_versions += n;
                    sum.converted += c;
                }
                Err(e) => {
                    sum.errors += 1;
                    tracing::warn!(source = %src.id, package = %src.package_id, error = %format!("{e:#}"), "feed poll failed");
                    let mut conn = self.pool.acquire().await?;
                    db::mark_polled(
                        &mut conn,
                        self.tenant_id,
                        src.id,
                        now,
                        Some(&format!("{e:#}").chars().take(500).collect::<String>()),
                        false,
                        asked_wait(&e),
                    )
                    .await?;
                }
            }
        }
        Ok(sum)
    }

    async fn client(&self, feed: &db::Feed) -> anyhow::Result<FeedClient> {
        self.client_from(feed, None).await
    }

    /// [`Self::client`] for a refresh of the stored package list: with the list's hash in `stored`
    /// an index that is still the same comes back without its packages when it isn't held.
    async fn client_from(
        &self,
        feed: &db::Feed,
        stored: Option<&str>,
    ) -> anyhow::Result<FeedClient> {
        let kind = FeedKind::parse(&feed.kind);
        let open = |sealed: &Option<String>| -> anyhow::Result<Option<(String, String)>> {
            match sealed {
                None => Ok(None),
                Some(_) if self.feed_keys.is_empty() => {
                    anyhow::bail!("feed has a credential but MDM_FEED_KEYS is not set")
                }
                Some(s) => db::open_credential(&self.feed_keys, self.tenant_id, feed.id, s)
                    .map(Some)
                    .map_err(|e| anyhow::anyhow!("feed credential: {e}")),
            }
        };
        let cur = open(&feed.credential_enc)?;
        let prev = open(&feed.credential_prev_enc)?;
        // Re-seal credentials still under an older feed key to the newest one, so the old key can
        // be dropped (rotation).
        if let Some((newest, secret)) = self.feed_keys.first() {
            let stale = |c: &Option<(String, String)>| c.as_ref().is_some_and(|(_, k)| k != newest);
            if stale(&cur) || stale(&prev) {
                let public = mdm_core::vault::public_key_of(secret);
                let reseal = |c: &Option<(String, String)>| {
                    c.as_ref().map(|(p, _)| {
                        db::seal_credential(newest, &public, self.tenant_id, feed.id, p)
                    })
                };
                let (a, b) = (reseal(&cur), reseal(&prev));
                let mut tx = self.pool.begin().await?;
                if db::reseal_credentials(
                    &mut tx,
                    self.tenant_id,
                    feed.id,
                    (
                        feed.credential_enc.as_deref(),
                        feed.credential_prev_enc.as_deref(),
                    ),
                    (a.as_deref(), b.as_deref()),
                )
                .await?
                {
                    mdm_db::audit::append(
                        &mut tx,
                        self.tenant_id,
                        ACTOR,
                        "app_feed.credential_resealed",
                        &format!("app_feed:{}", feed.id),
                        json!({"kid": newest}),
                    )
                    .await?;
                }
                tx.commit().await?;
            }
        }
        let key = (self.tenant_id, feed.id);
        fn of<I: held::Index>(
            wanted: bool,
            held: &Held<I>,
            key: held::Key,
            stored: Option<&str>,
        ) -> Option<Arc<I>> {
            wanted.then(|| held.get(key, stored)).flatten()
        }
        Ok(FeedClient::new(
            kind,
            FeedConfig {
                kind: Some(kind),
                url: feed.url.clone(),
                credential: cur.map(|c| c.0),
                credential_prev: prev.map(|c| c.0),
                options: feed.options.clone(),
                egress: feed_egress(&self.current_egress().await?, &feed.options),
            },
        )
        .with_apt_index(of(kind == FeedKind::Apt, &APT_INDEXES, key, stored))
        .with_fdroid_index(of(kind == FeedKind::Fdroid, &FDROID_INDEXES, key, stored))
        .with_rpm_index(of(kind == FeedKind::Rpm, &RPM_INDEXES, key, stored))
        .with_alpine_index(of(kind == FeedKind::Alpine, &ALPINE_INDEXES, key, stored))
        .with_freebsd_index(of(kind == FeedKind::Freebsd, &FREEBSD_INDEXES, key, stored))
        .with_helm_index(of(kind == FeedKind::Helm, &HELM_INDEXES, key, stored)))
    }

    /// After a credential change the previous credential stays usable as a fallback; once the
    /// feed has accepted the new one it is forgotten, so a leaked old credential stops working
    /// here and needn't be kept sealed.
    async fn retire_previous_credential(
        &self,
        feed: &db::Feed,
        client: &FeedClient,
    ) -> anyhow::Result<()> {
        if feed.credential_prev_enc.is_none() || !client.current_credential_accepted() {
            return Ok(());
        }
        // Read again: building the client may have re-sealed both under a newer feed key.
        let Some(feed) = db::feed(&self.pool, self.tenant_id, feed.id).await? else {
            return Ok(());
        };
        let (Some(current), Some(_)) = (&feed.credential_enc, &feed.credential_prev_enc) else {
            return Ok(());
        };
        let mut tx = self.pool.begin().await?;
        if db::retire_previous_credential(&mut tx, self.tenant_id, feed.id, current).await? {
            mdm_db::audit::append(
                &mut tx,
                self.tenant_id,
                ACTOR,
                "app_feed.previous_credential_retired",
                &format!("app_feed:{}", feed.id),
                json!({}),
            )
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Keep the index a client read for the next round (and for searches).
    async fn keep_apt_index(&self, feed: &db::Feed, c: &FeedClient) {
        self.keep_index(feed, c, true).await
    }

    /// Keep the index a client read, or only what tells whether it changed (`whole` = false).
    async fn keep_index(&self, feed: &db::Feed, c: &FeedClient, whole: bool) {
        let key = (self.tenant_id, feed.id);
        let age = apt_max_age();
        match c.kind {
            FeedKind::Helm => {
                if let Some(i) = c.held_helm_index() {
                    HELM_INDEXES.put(key, i, whole);
                }
            }
            FeedKind::Apt => {
                if let Ok(i) = c.apt_index(age).await {
                    APT_INDEXES.put(key, i, whole);
                }
            }
            FeedKind::Fdroid => {
                if let Ok(i) = c.fdroid_index(age).await {
                    FDROID_INDEXES.put(key, i, whole);
                }
            }
            FeedKind::Rpm => {
                if let Ok(i) = c.rpm_index(age).await {
                    RPM_INDEXES.put(key, i, whole);
                }
            }
            FeedKind::Alpine => {
                if let Ok(i) = c.alpine_index(age).await {
                    ALPINE_INDEXES.put(key, i, whole);
                }
            }
            FeedKind::Freebsd => {
                if let Ok(i) = c.freebsd_index(age).await {
                    FREEBSD_INDEXES.put(key, i, whole);
                }
            }
            _ => {}
        }
    }

    /// The feeds a tracked app comes from: their indexes are read every round, so they stay held.
    async fn tracked_feeds(&self) -> sqlx::Result<HashSet<Uuid>> {
        let sources = db::sources(&self.pool, self.tenant_id).await?;
        Ok(sources.into_iter().map(|s| s.feed_id).collect())
    }

    /// Let go of the package indexes nothing needed for a while ([`held`]) and give freed memory
    /// back to the system: after each round.
    pub async fn release_memory(&self) -> anyhow::Result<usize> {
        let tracked = self.tracked_feeds().await?;
        let wanted = |k: &held::Key| k.0 != self.tenant_id || tracked.contains(&k.1);
        let now = std::time::Instant::now();
        let gone = APT_INDEXES.sweep(now, wanted)
            + FDROID_INDEXES.sweep(now, wanted)
            + RPM_INDEXES.sweep(now, wanted)
            + ALPINE_INDEXES.sweep(now, wanted)
            + FREEBSD_INDEXES.sweep(now, wanted)
            + HELM_INDEXES.sweep(now, wanted);
        tokio::task::spawn_blocking(held::give_back).await?;
        Ok(gone)
    }

    /// Read the package index of every enabled apt feed that is due (its poll interval passed,
    /// or an admin asked for a refresh), and store its package list for the console's browser
    /// when the signed `Release` changed (PLAN.md, "Upstream updates", package browser).
    /// Returns how many indexes changed.
    pub async fn refresh_indexes(&self, now: DateTime<Utc>) -> anyhow::Result<usize> {
        let states: HashMap<Uuid, mdm_db::feed_packages::IndexState> =
            mdm_db::feed_packages::states(&self.pool, self.tenant_id)
                .await?
                .into_iter()
                .map(|s| (s.feed_id, s))
                .collect();
        let mut changed = 0;
        let feeds = db::feeds(&self.pool, self.tenant_id).await?;
        let indexed = feeds
            .iter()
            .filter(|f| f.enabled && FeedKind::parse(&f.kind).has_index())
            .count() as u64;
        let tracked = self.tracked_feeds().await?;
        let (mut read, mut failed, mut first_error) = (0u64, 0u64, None::<String>);
        for feed in feeds {
            let kind = FeedKind::parse(&feed.kind);
            if !feed.enabled || !kind.has_index() {
                continue;
            }
            let st = states.get(&feed.id);
            let due = match st.and_then(|s| s.refreshed_at) {
                None => true,
                Some(at) => {
                    st.and_then(|s| s.requested_at).is_some_and(|r| r > at)
                        || now - at >= chrono::Duration::minutes(feed.poll_minutes as i64)
                }
            };
            if !due {
                continue;
            }
            let progress = RefreshProgress::start(&self.pool, self.tenant_id, feed.id).await;
            let res = progress
                .scope(async {
                    let stored = st.and_then(|s| s.release_sha256.as_deref());
                    let c = self
                        .client_from(&feed, Some(stored.unwrap_or_default()))
                        .await?;
                    // Always ask the repository: a held index is reused only if its signed Release
                    // (apt) or entry (F-Droid) is unchanged.
                    let i = match kind {
                        FeedKind::Fdroid => {
                            let i = c.fdroid_index(chrono::Duration::zero()).await?;
                            IndexRows::from_fdroid(&i)
                        }
                        FeedKind::Rpm => {
                            let i = c.rpm_index(chrono::Duration::zero()).await?;
                            IndexRows::from_rpm(&i)
                        }
                        FeedKind::Alpine => {
                            let i = c.alpine_index(chrono::Duration::zero()).await?;
                            IndexRows::from_alpine(&i)
                        }
                        FeedKind::Freebsd => {
                            let i = c.freebsd_index(chrono::Duration::zero()).await?;
                            IndexRows::from_freebsd(&i)
                        }
                        _ => {
                            let i = c.apt_index(chrono::Duration::zero()).await?;
                            IndexRows::from_apt(&i)
                        }
                    };
                    self.keep_index(&feed, &c, tracked.contains(&feed.id)).await;
                    Ok::<_, anyhow::Error>(i)
                })
                .await;
            match &res {
                Ok(_) => read += 1,
                Err(e) => {
                    failed += 1;
                    first_error.get_or_insert_with(|| format!("{}: {e:#}", feed.name));
                }
            }
            // A new installation's first read of every feed shows on the status page.
            if states.is_empty() {
                mdm_db::report_progress("Reading the app feeds", read + failed, indexed);
            }
            let mut tx = self.pool.begin().await?;
            match res {
                Ok(i)
                    if st.and_then(|s| s.release_sha256.as_deref())
                        == Some(i.release_sha256.as_str()) =>
                {
                    mdm_db::feed_packages::mark_checked(&mut tx, self.tenant_id, feed.id, None)
                        .await?;
                }
                Ok(i) => {
                    let rows: Vec<mdm_db::feed_packages::NewPackage> = i
                        .rows
                        .iter()
                        .map(|p| mdm_db::feed_packages::NewPackage {
                            package_id: &p.0,
                            name: p.1.as_deref(),
                            version: &p.2,
                            publisher: p.3.as_deref(),
                            description: p.4.as_deref(),
                            section: p.5.as_deref(),
                            homepage: p.6.as_deref(),
                            keywords: None,
                        })
                        .collect();
                    progress.storing(rows.len());
                    mdm_db::feed_packages::replace_counted(
                        &mut tx,
                        self.tenant_id,
                        feed.id,
                        &i.release_sha256,
                        i.date,
                        i.signed,
                        &rows,
                        Some(&progress.stored),
                    )
                    .await?;
                    if let Some(style) = Some(i.hardware.0).filter(|s| !s.is_empty()) {
                        let release = mdm_feeds::closure::release(
                            FeedKind::parse(&feed.kind),
                            &feed.url,
                            &feed.options,
                        );
                        mdm_db::driver_packages::replace_hardware(
                            &mut tx,
                            self.tenant_id,
                            feed.id,
                            style,
                            release.as_deref(),
                            &i.hardware.1,
                        )
                        .await?;
                    }
                    mdm_db::audit::append(
                        &mut tx,
                        self.tenant_id,
                        ACTOR,
                        "app_feed.index_read",
                        &format!("app_feed:{}", feed.id),
                        json!({"packages": rows.len(), "release_sha256": i.release_sha256,
                               "release_date": i.date, "signed": i.signed}),
                    )
                    .await?;
                    tracing::info!(feed = %feed.name, packages = rows.len(), "index read");
                    changed += 1;
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    tracing::warn!(feed = %feed.name, error = %msg, "index not read");
                    mdm_db::feed_packages::mark_checked(
                        &mut tx,
                        self.tenant_id,
                        feed.id,
                        Some(&msg.chars().take(500).collect::<String>()),
                    )
                    .await?;
                }
            }
            tx.commit().await?;
        }
        if read + failed > 0 {
            self.internet_check(read, failed, first_error).await;
        }
        Ok(changed)
    }

    /// The first start's internet check (first-run design, "Internet access check"): once staging
    /// has tried the feeds, record whether it reached them, so the status page and the wizard
    /// can say so plainly. Only while the step waits; a failure is kept with the first error.
    async fn internet_check(&self, read: u64, failed: u64, first_error: Option<String>) {
        let outcome = if read > 0 {
            format!("reached: {read} feeds read, {failed} failed")
        } else {
            format!(
                "failed: no feed answered ({}); check the proxy (Settings, Network) or use the air-gapped route",
                first_error.unwrap_or_default().chars().take(300).collect::<String>()
            )
        };
        let r = sqlx::query(
            "UPDATE setup_steps SET outcome = $3 WHERE tenant_id = $1 AND step = $2 AND outcome = 'pending'",
        )
        .bind(self.tenant_id)
        .bind("internet_check")
        .bind(&outcome)
        .execute(&self.pool)
        .await;
        match r {
            Ok(r) if r.rows_affected() > 0 => tracing::info!(%outcome, "internet check"),
            Ok(_) => {}
            Err(e) => tracing::debug!(error = %e, "internet check not recorded"),
        }
    }

    /// Copy the whole catalog of Chocolatey (NuGet v2) and winget community feeds into
    /// `feed_packages` for offline search (PLAN.md, "Upstream updates", offline search cache):
    /// metadata only, at most once per `updates.catalog_refresh_hours` per feed (or when an
    /// admin asks), skipped while `updates.catalog_cache` is off. Runs apart from the feed
    /// rounds because a Chocolatey read pages slowly. Returns how many catalogs changed.
    pub async fn refresh_catalogs(
        &self,
        now: DateTime<Utc>,
        limits: mdm_feeds::catalog::Limits,
    ) -> anyhow::Result<usize> {
        let settings = mdm_db::settings::load(&self.pool, self.tenant_id).await?;
        if !settings.bool("updates.catalog_cache") {
            return Ok(0);
        }
        let every = chrono::Duration::hours(settings.int("updates.catalog_refresh_hours").max(1));
        let states: HashMap<Uuid, mdm_db::feed_packages::IndexState> =
            mdm_db::feed_packages::states(&self.pool, self.tenant_id)
                .await?
                .into_iter()
                .map(|s| (s.feed_id, s))
                .collect();
        let mut changed = 0;
        for feed in db::feeds(&self.pool, self.tenant_id).await? {
            let kind = FeedKind::parse(&feed.kind);
            if !feed.enabled
                || !kind.has_catalog()
                || mdm_feeds::catalog::source(kind, &feed.url, &feed.options).is_none()
            {
                continue;
            }
            let st = states.get(&feed.id);
            let due = match st.and_then(|s| s.refreshed_at) {
                None => true,
                Some(at) => {
                    st.and_then(|s| s.requested_at).is_some_and(|r| r > at) || now - at >= every
                }
            };
            if !due {
                continue;
            }
            let progress = RefreshProgress::start(&self.pool, self.tenant_id, feed.id).await;
            let res = progress
                .scope(async {
                    let c = self.client(&feed).await?;
                    Ok::<_, anyhow::Error>(mdm_feeds::catalog::fetch(&c, limits).await?)
                })
                .await;
            let mut tx = self.pool.begin().await?;
            match res {
                Ok(cat)
                    if st.and_then(|s| s.release_sha256.as_deref())
                        == Some(cat.digest.as_str()) =>
                {
                    mdm_db::feed_packages::mark_checked(&mut tx, self.tenant_id, feed.id, None)
                        .await?;
                }
                Ok(cat) => {
                    let rows: Vec<mdm_db::feed_packages::NewPackage> = cat
                        .packages
                        .iter()
                        .map(|p| mdm_db::feed_packages::NewPackage {
                            package_id: &p.id,
                            name: p.name.as_deref(),
                            version: &p.version,
                            publisher: p.publisher.as_deref(),
                            description: p.description.as_deref(),
                            section: None,
                            homepage: p.homepage.as_deref(),
                            keywords: p.keywords.as_deref(),
                        })
                        .collect();
                    // Not signed: a catalog only finds packages; versions and installers are
                    // still read from the feed and checked when an app is tracked.
                    progress.storing(rows.len());
                    mdm_db::feed_packages::replace_counted(
                        &mut tx,
                        self.tenant_id,
                        feed.id,
                        &cat.digest,
                        None,
                        false,
                        &rows,
                        Some(&progress.stored),
                    )
                    .await?;
                    use mdm_db::feed_packages::IdKind;
                    let ids: Vec<(&str, IdKind, &str)> = cat
                        .packages
                        .iter()
                        .flat_map(|p| {
                            let products = p.products.iter().map(|v| (IdKind::Product, v));
                            products
                                .chain(p.makers.iter().map(|v| (IdKind::Maker, v)))
                                .map(|(kind, v)| (p.id.as_str(), kind, v.as_str()))
                        })
                        .collect();
                    mdm_db::feed_packages::replace_ids(&mut tx, self.tenant_id, feed.id, &ids)
                        .await?;
                    mdm_db::audit::append(
                        &mut tx,
                        self.tenant_id,
                        ACTOR,
                        "app_feed.catalog_read",
                        &format!("app_feed:{}", feed.id),
                        json!({"packages": rows.len(), "digest": cat.digest}),
                    )
                    .await?;
                    tracing::info!(feed = %feed.name, packages = rows.len(), "catalog read");
                    changed += 1;
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    tracing::warn!(feed = %feed.name, error = %msg, "catalog not read");
                    mdm_db::feed_packages::mark_checked(
                        &mut tx,
                        self.tenant_id,
                        feed.id,
                        Some(&msg.chars().take(500).collect::<String>()),
                    )
                    .await?;
                }
            }
            tx.commit().await?;
        }
        Ok(changed)
    }

    /// The outbound proxy from the global settings (`network.*`, which `MDM_PROXY`,
    /// `MDM_NO_PROXY` and `MDM_PROXY_USER` override), on top of the base egress (extra roots, or
    /// a proxy given directly, as in tests). The password is staging's own sealed copy
    /// (`staging_secrets`), or `MDM_PROXY_PASSWORD`.
    pub async fn current_egress(&self) -> anyhow::Result<mdm_feeds::net::Egress> {
        let v = mdm_db::settings::load(&self.pool, self.tenant_id).await?;
        let mut e = self.egress.clone();
        let url = v.str("network.proxy_url");
        if url.trim().is_empty() {
            return Ok(e);
        }
        mdm_feeds::net::ProxySettings::validate(&url)
            .map_err(|m| anyhow::anyhow!("network.proxy_url: {m}"))?;
        let user = v.str("network.proxy_username");
        let auth = if user.trim().is_empty() {
            None
        } else {
            let pass = match db::staging_secret(
                &self.pool,
                self.tenant_id,
                "network.proxy_password",
                &self.feed_keys,
            )
            .await
            .map_err(|m| anyhow::anyhow!("proxy password: {m}"))?
            {
                Some(p) => p,
                None => std::env::var("MDM_PROXY_PASSWORD").unwrap_or_default(),
            };
            Some((user, pass))
        };
        let no_proxy = v.str("network.no_proxy");
        e.proxy = Some(mdm_feeds::net::ProxySettings {
            url,
            auth,
            no_proxy: (!no_proxy.trim().is_empty()).then_some(no_proxy),
        });
        Ok(e)
    }

    /// Poll one tracked app. Returns (new versions, versions converted).
    pub async fn poll_source(
        &self,
        src: &db::Source,
        now: DateTime<Utc>,
    ) -> anyhow::Result<(usize, usize)> {
        let feed = db::feed(&self.pool, self.tenant_id, src.feed_id)
            .await?
            .context("feed is gone")?;
        let client = self.client(&feed).await?;
        let known = db::upstream_versions(&self.pool, self.tenant_id, src.id).await?;
        let recorded: Vec<String> = known.iter().map(|k| k.version.clone()).collect();
        let listed = client
            .tracked_versions(&src.package_id, &src.prefs, &recorded, now)
            .await
            .with_context(|| format!("listing {}", src.package_id))?;
        self.keep_apt_index(&feed, &client).await;
        self.retire_previous_credential(&feed, &client).await?;
        let offered_at_all = listed.len();
        let wanted: Vec<_> = listed
            .into_iter()
            .filter(|v| src.include_prerelease || !v.prerelease)
            .collect();
        // Nothing recorded yet: also an app whose feed had no version to take at first.
        let baseline = !src.baseline_done || known.is_empty();
        let mut new = 0;
        // New versions. The baseline round records only the newest offered version.
        // Older versions than the baseline are history, not updates.
        let floor = known
            .iter()
            // An app tracked again starts above the version it was approved with.
            .filter(|k| k.baseline || (baseline && k.status == "approved"))
            .map(|k| k.version.as_str())
            .max_by(|a, b| mdm_feeds::version::compare(a, b));
        // The last line for an older OS: versions from this one on are never taken in. What is
        // recorded already keeps its state, so changing the limit never withdraws a version.
        let below = src.prefs["version_below"].as_str();
        let fresh: Vec<_> = wanted
            .iter()
            .filter(|v| below.is_none_or(|b| mdm_feeds::version::compare(&v.version, b).is_lt()))
            .filter(|v| !known.iter().any(|k| k.version == v.version))
            .filter(|v| floor.is_none_or(|f| mdm_feeds::version::compare(&v.version, f).is_gt()))
            .filter(|v| v.listed)
            .take(if baseline { 1 } else { usize::MAX })
            .collect();
        for v in fresh {
            let mut published = v.published_at;
            if published.is_none() {
                published = client
                    .published_at(&src.package_id, &v.version)
                    .await
                    .unwrap_or(None);
            }
            let mut tx = self.pool.begin().await?;
            if db::insert_seen(
                &mut tx,
                self.tenant_id,
                src.id,
                &v.version,
                published,
                now,
                baseline,
                v.listed,
                v.moderated_ok,
                v.prerelease,
            )
            .await?
            {
                new += 1;
                tracing::info!(package = %src.package_id, version = %v.version, baseline, "new upstream version");
                mdm_db::audit::append(
                    &mut tx,
                    self.tenant_id,
                    ACTOR,
                    "app_update.seen",
                    &format!("app_source:{}", src.id),
                    json!({"version": v.version, "published_at": published, "baseline": baseline,
                           "moderated_ok": v.moderated_ok}),
                )
                .await?;
            }
            tx.commit().await?;
        }
        // Taken only now: each new version above has a transaction of its own, and holding a second
        // connection meanwhile stalls every poll once the pool has one left.
        let mut conn = self.pool.acquire().await?;
        // Known versions: still offered?
        for k in &known {
            let now_offered = wanted
                .iter()
                .find(|v| v.version == k.version)
                .map(|v| (v.listed, v.moderated_ok))
                .unwrap_or((false, k.moderated_ok));
            if now_offered != (k.listed, k.moderated_ok) {
                mdm_db::audit::append(
                    &mut conn,
                    self.tenant_id,
                    ACTOR,
                    "app_update.listing_changed",
                    &format!("app_source:{}", src.id),
                    json!({"version": k.version, "listed": now_offered.0, "moderated_ok": now_offered.1,
                           "was_listed": k.listed}),
                )
                .await?;
            }
            match wanted.iter().find(|v| v.version == k.version) {
                Some(v) => {
                    db::seen_again(
                        &mut conn,
                        self.tenant_id,
                        src.id,
                        &k.version,
                        v.listed,
                        v.moderated_ok,
                        now,
                    )
                    .await?
                }
                None if k.listed => {
                    // Gone from the feed (deleted, or now filtered as pre-release: then keep it).
                    if !k.prerelease || src.include_prerelease {
                        db::seen_again(
                            &mut conn,
                            self.tenant_id,
                            src.id,
                            &k.version,
                            false,
                            k.moderated_ok,
                            now,
                        )
                        .await?;
                    }
                }
                None => {}
            }
        }
        drop(conn);
        // Convert what isn't yet.
        let mut converted = 0;
        // The shortest wait a rate-limited download asked for: the next check comes then, not
        // after the feed's poll interval.
        let mut retry: Option<u64> = None;
        for u in db::unconverted(&self.pool, self.tenant_id, src.id).await? {
            let offered = wanted.iter().find(|v| v.version == u.version).cloned();
            match self
                .convert(&client, src, &u.version, offered.as_ref())
                .await
            {
                Ok(()) => converted += 1,
                Err(e) => {
                    if let Some(w) = asked_wait(&e) {
                        retry = Some(retry.map_or(w, |r| r.min(w)));
                    }
                    let msg = format!("{e:#}");
                    tracing::warn!(package = %src.package_id, version = %u.version, error = %msg, "conversion failed");
                    let mut conn = self.pool.acquire().await?;
                    // An approved version is only read again: it stays as it is, and where the
                    // feed has another file by now it isn't downloaded once more.
                    if u.status == "approved" {
                        if msg.contains("checksum mismatch") || msg.contains("not replaced") {
                            db::read_in_vain(&mut conn, self.tenant_id, src.id, &u.version).await?;
                        }
                        continue;
                    }
                    // A checksum mismatch is permanent: review, not retry.
                    let (review, error) = if msg.contains("checksum mismatch") {
                        (json!([msg]), None)
                    } else {
                        (json!([]), Some(msg.chars().take(500).collect::<String>()))
                    };
                    db::set_converted(
                        &mut conn,
                        self.tenant_id,
                        src.id,
                        &u.version,
                        &json!(null),
                        &review,
                        None,
                        None,
                        None,
                        error.as_deref(),
                    )
                    .await?;
                }
            }
        }
        // Apps tracked before details were synced (or linked from devices) get the newest
        // version's icon and description once.
        if src.sync_details && src.details_synced_at.is_none() && converted == 0 {
            if let Err(e) = self.backfill_details(&client, src, &wanted).await {
                tracing::warn!(source = %src.id, error = %format!("{e:#}"), "icon and description not fetched");
            }
            let mut conn = self.pool.acquire().await?;
            db::set_app_details(&mut conn, self.tenant_id, src.app_id, None, None).await?;
        }
        self.refresh_icon(&client, src, now).await?;
        let mut tx = self.pool.begin().await?;
        let pruned = db::prune(&mut tx, self.tenant_id, src.id, src.keep_versions).await?;
        if !pruned.is_empty() {
            mdm_db::audit::append(
                &mut tx,
                self.tenant_id,
                ACTOR,
                "app_update.pruned",
                &format!("app_source:{}", src.id),
                json!({"versions": pruned, "keep_versions": src.keep_versions}),
            )
            .await?;
        }
        // An app without any version would otherwise wait for its first one without a word.
        let none = (known.is_empty() && new == 0).then(|| match offered_at_all {
            0 => "the feed lists no version of this app".to_string(),
            _ if wanted.is_empty() => {
                "the feed lists only pre-releases of this app: allow pre-releases to get them"
                    .to_string()
            }
            _ => "none of the feed's versions of this app can be taken".to_string(),
        });
        let (now_known, why) = (none.is_none(), none.as_deref());
        db::mark_polled(&mut tx, self.tenant_id, src.id, now, why, now_known, retry).await?;
        tx.commit().await?;
        Ok((new, converted))
    }

    async fn convert(
        &self,
        client: &FeedClient,
        src: &db::Source,
        version: &str,
        offered: Option<&mdm_feeds::UpstreamVersion>,
    ) -> anyhow::Result<()> {
        // Images are described. One whose containers MyDM updates (`prefs.platform`, set by
        // Manage) is also downloaded for that platform as one archive, which makes a
        // `linux.container_update@1` setting to approve; the others have nothing to approve.
        if client.kind.tracks_only() {
            let mut r = client
                .describe(&src.package_id, &src.prefs, version)
                .await?;
            let mut file = None;
            if let Some(platform) = src.prefs["platform"].as_str() {
                let follow =
                    mdm_feeds::oci::Follow::of(&src.prefs).map_err(|e| anyhow::anyhow!(e))?;
                let a = mdm_feeds::oci_archive::download(
                    client,
                    &src.package_id,
                    &follow,
                    version,
                    platform,
                    self.max_bytes,
                    self.store.tmp_path()?,
                )
                .await?;
                let img = r.image.get_or_insert_with(Default::default);
                img.image_id = Some(a.image_id);
                img.platform = Some(a.platform.clone());
                img.manifest = Some(a.manifest);
                img.tag = a.tag;
                r.installer = Some(image_plan(&a.platform));
                file = Some(a.file);
            }
            self.store_converted(src, version, r.clone(), file, package_sets::Sets::default())
                .await?;
            if let Err(e) = self.sync_details(client, src, version, &r, None).await {
                tracing::warn!(source = %src.id, error = %format!("{e:#}"), "description not updated");
            }
            return Ok(());
        }
        let prefs: winget::Prefs = serde_json::from_value(src.prefs.clone()).unwrap_or_default();
        let arch64 = prefs
            .architectures
            .first()
            .map(|a| a != "x86")
            .unwrap_or(true);
        let mut icon_bytes: Option<Vec<u8>> = None;
        // What an apt, dnf or Alpine package needs.
        let mut sets = package_sets::Sets::default();
        let (resolved, bytes) = if client.kind.is_nuget() {
            let offered = offered.context("version is no longer on the feed")?;
            let url = offered
                .download_url
                .clone()
                .context("feed gives no download URL")?;
            // The .nupkg and an embedded installer go to disk, never into memory (they can be
            // gigabytes).
            let nupkg =
                fetch::download_to(client, &url, self.max_bytes, self.store.tmp_path()?).await?;
            let mut extra_review = Vec::new();
            match &offered.package_hash {
                Some((algo, b64)) => {
                    if !nupkg.verify_package_hash(algo, b64)? {
                        extra_review.push(format!("package hash ({algo}) can't be checked"));
                    }
                }
                None => extra_review.push(NO_PACKAGE_HASH.to_string()),
            }
            let (feed_url, package_id, wanted, max) = (
                client.cfg.url.clone(),
                src.package_id.clone(),
                version.to_string(),
                self.max_bytes,
            );
            let nupkg_path = nupkg.path().to_path_buf();
            let embedded_tmp = self.store.tmp_path()?;
            let (mut r, icon, embedded) = tokio::task::spawn_blocking(
                move || -> anyhow::Result<(Resolved, Option<Vec<u8>>, Option<fetch::Spooled>)> {
                    let mut pkg = choco::Package::open_file(&nupkg_path)?;
                    let icon = pkg
                        .nuspec
                        .icon_file
                        .clone()
                        .and_then(|p| pkg.file(&p, ICON_MAX).ok());
                    let mut r = choco::convert(&pkg, arch64);
                    relax_lab_http(&mut r, &feed_url);
                    r.review.extend(extra_review);
                    if !pkg.nuspec.id.eq_ignore_ascii_case(&package_id)
                        || mdm_feeds::version::compare(&pkg.nuspec.version, &wanted).is_ne()
                    {
                        r.review.push(format!(
                            "package is {} {}, not {package_id} {wanted}",
                            pkg.nuspec.id, pkg.nuspec.version
                        ));
                    }
                    let embedded = match r.installer.as_ref() {
                        Some(p) if downloadable(&r) => match &p.embedded {
                            Some(path) => Some(pkg.spool_file(path, max, embedded_tmp)?),
                            None => None,
                        },
                        _ => None,
                    };
                    Ok((r, icon, embedded))
                },
            )
            .await??;
            icon_bytes = icon;
            // A package that carries its programs is the archive itself.
            let itself = r
                .installer
                .as_ref()
                .is_some_and(|p| p.archive.is_some() && p.url.is_none() && p.embedded.is_none());
            let nupkg = (itself && downloadable(&r)).then_some(nupkg);
            let file = match (embedded.or(nupkg), r.installer.clone()) {
                (Some(e), _) => Some(e),
                (None, Some(p)) if downloadable(&r) => match &p.url {
                    Some(url) => Some(
                        self.download_checked(client, url, p.checksum.as_ref())
                            .await?,
                    ),
                    None => anyhow::bail!("no installer source"),
                },
                _ => None,
            };
            r.review.dedup();
            (r, file)
        } else if client.kind == FeedKind::Apt || client.kind == FeedKind::Rpm {
            // The .deb or .rpm from the repository, checked against the SHA-256 its signed index
            // gives.
            let mut r = if client.kind == FeedKind::Rpm {
                client.resolve_rpm(&src.package_id, version).await?
            } else {
                client.resolve_apt(&src.package_id, version).await?
            };
            let bytes = match r.installer.clone() {
                Some(p) => Some(
                    self.download_checked(
                        client,
                        p.url.as_deref().context("no URL")?,
                        p.checksum.as_ref(),
                    )
                    .await?,
                ),
                None => None,
            };
            // Repositories that sign their packages rather than repomd.xml (Fedora, EPEL): the
            // .rpm's own signature. A failure puts the version in review with the reason.
            if let Some(f) = &bytes {
                if let Some(note) = client.check_rpm_package(f.path()).await? {
                    r.review.push(note);
                }
            }
            sets = self.package_sets(src, &r.id, version).await?;
            r.package_sets = std::mem::take(&mut sets.notes);
            (r, bytes)
        } else if client.kind == FeedKind::Alpine {
            // The .apk from the repository, checked against what its signed index says (the
            // control member's or ADB's digest, then the data) and the feed's keys.
            let mut r = client.resolve_alpine(&src.package_id, version).await?;
            let bytes = match r.installer.clone() {
                Some(p) => {
                    let f = self
                        .download_checked(client, p.url.as_deref().context("no URL")?, None)
                        .await?;
                    let plan = p.alpine.clone().context("no package plan")?;
                    let o = mdm_feeds::alpine::options(&client.cfg.options)
                        .map_err(|e| anyhow::anyhow!(e))?;
                    let ks = if o.signed_by.is_empty() {
                        vec![]
                    } else {
                        mdm_feeds::alpine::keys(&o.signed_by).map_err(|e| anyhow::anyhow!(e))?
                    };
                    let path = f.path().to_path_buf();
                    let checked = tokio::task::spawn_blocking(move || {
                        mdm_feeds::alpine::verify_package(&path, &plan, &ks)
                    })
                    .await??;
                    r.review.extend(checked.review);
                    Some(f)
                }
                None => None,
            };
            sets = self.package_sets(src, &r.id, version).await?;
            r.package_sets = std::mem::take(&mut sets.notes);
            (r, bytes)
        } else if client.kind == FeedKind::Freebsd {
            // The .pkg from the repository, checked against the checksum its signed catalogue
            // gives, and against what the file says it is.
            let mut r = client.resolve_freebsd(&src.package_id, version).await?;
            let bytes = match r.installer.clone() {
                Some(p) => {
                    let f = self
                        .download_checked(
                            client,
                            p.url.as_deref().context("no URL")?,
                            p.checksum.as_ref(),
                        )
                        .await?;
                    let path = f.path().to_path_buf();
                    let (name, ver) = (r.id.clone(), r.version.clone());
                    let notes = tokio::task::spawn_blocking(move || {
                        mdm_feeds::freebsd::check_package(&path, &name, &ver)
                    })
                    .await?;
                    r.review.extend(notes);
                    Some(f)
                }
                None => None,
            };
            (r, bytes)
        } else if client.kind == FeedKind::Helm {
            let r = client
                .describe(&src.package_id, &src.prefs, version)
                .await?;
            let plan = r.installer.as_ref().context("no chart plan")?;
            let f =
                mdm_feeds::helm::download(client, &src.package_id, plan, self.store.tmp_path()?)
                    .await?;
            (r, Some(f))
        } else if client.kind == FeedKind::Fdroid {
            // The APK from the repository, checked against the SHA-256 its signed index gives;
            // package, version code and signer are checked on the file in store_converted.
            let abis = mdm_feeds::fdroid::abis(&src.prefs).map_err(|e| anyhow::anyhow!(e))?;
            let r = client
                .resolve_fdroid(&src.package_id, version, &abis)
                .await?;
            let bytes = match r.installer.clone() {
                Some(p) => Some(
                    self.download_checked(
                        client,
                        p.url.as_deref().context("no URL")?,
                        p.checksum.as_ref(),
                    )
                    .await?,
                ),
                None => None,
            };
            (r, bytes)
        } else {
            let mut r = client
                .resolve_winget(&src.package_id, version, &prefs)
                .await?;
            // Tracked as portable, and the package now has an installer too: the app stays as it
            // is until an admin chooses the installer (`prefs.installer`).
            let archive = |r: &Resolved| r.installer.as_ref().is_some_and(|p| p.archive.is_some());
            if src.portable && prefs.installer.is_none() && !archive(&r) {
                let keep = winget::Prefs {
                    installer: Some(winget::PORTABLE.into()),
                    ..prefs.clone()
                };
                let portable = client
                    .resolve_winget(&src.package_id, version, &keep)
                    .await?;
                if archive(&portable) {
                    let mut tx = self.pool.begin().await?;
                    if db::keep_portable(&mut tx, self.tenant_id, src.id).await? {
                        mdm_db::audit::append(
                            &mut tx,
                            self.tenant_id,
                            ACTOR,
                            "app_source.kept_portable",
                            &format!("app_source:{}", src.id),
                            json!({"package": src.package_id, "version": version}),
                        )
                        .await?;
                    }
                    tx.commit().await?;
                    r = portable;
                }
            }
            relax_lab_http(&mut r, &client.cfg.url);
            let bytes = match r.installer.clone() {
                Some(p) if downloadable(&r) => {
                    let file = self
                        .download_checked(
                            client,
                            p.url.as_deref().context("no URL")?,
                            p.checksum.as_ref(),
                        )
                        .await?;
                    match p.nested {
                        // The installer in the zip; the checksum above covered the whole zip.
                        Some(name) => {
                            let (max, to) = (self.max_bytes, self.store.tmp_path()?);
                            let got = tokio::task::spawn_blocking(move || {
                                archive::take_file(file.path(), &name, max, to)
                            })
                            .await?;
                            match got {
                                Ok(f) => Some(f),
                                Err(e) if is_transient(&e) => return Err(e.into()),
                                Err(e) => {
                                    r.review.push(format!("installer inside the zip: {e}"));
                                    None
                                }
                            }
                        }
                        None => Some(file),
                    }
                }
                _ => None,
            };
            (r, bytes)
        };
        let mut resolved = resolved;
        // Who signed it, from the file as downloaded.
        if let (Some(f), Some(p)) = (&bytes, &resolved.installer) {
            if matches!(p.format, Format::Msi | Format::Exe) {
                resolved.signer = Some(publisher_of(f.path()).await);
            }
        }
        if let (Some(f), Some(plan)) = (
            &bytes,
            resolved.installer.as_ref().and_then(|p| p.archive.clone()),
        ) {
            let (path, tmp) = (f.path().to_path_buf(), self.store.tmp_path()?);
            let read =
                tokio::task::spawn_blocking(move || read_archive(&path, &tmp, &plan)).await?;
            match (read, resolved.installer.as_mut()) {
                (Ok((plan, dropped)), Some(i)) => {
                    i.archive = Some(plan);
                    resolved.dropped.extend(dropped);
                }
                (Err(e), _) => resolved.review.push(format!("archive: {e}")),
                _ => {}
            }
        }
        let msix = resolved
            .installer
            .as_ref()
            .is_some_and(|p| p.format == Format::Msix);
        if let (Some(f), true) = (&bytes, msix) {
            let path = f.path().to_path_buf();
            let read =
                tokio::task::spawn_blocking(move || mdm_pkginfo::inspect_path(&path)).await?;
            match (read.map(|i| i.msix), resolved.installer.as_mut()) {
                (Ok(Some(m)), Some(plan)) => {
                    let named = plan.product_code.as_deref();
                    if let Some(n) = named.filter(|n| *n != m.package_family_name) {
                        resolved.review.push(format!(
                            "the package is {}, not {n} as the feed says",
                            m.package_family_name
                        ));
                    }
                    plan.product_code = Some(m.package_family_name);
                    plan.display_name = Some(m.signer);
                }
                (Ok(_), _) => resolved
                    .review
                    .push("the downloaded file isn't an MSIX package".into()),
                (Err(e), _) => resolved.review.push(format!("MSIX package: {e}")),
            }
        }
        if let Some(prev) = self.previous_approved(src, version).await? {
            resolved.review.extend(changed_since(&prev, &resolved));
        }
        let details = resolved.clone();
        self.store_converted(src, version, resolved, bytes, sets)
            .await?;
        // The catalog's icon and description follow the newest version; a failure here never
        // fails the conversion.
        if let Err(e) = self
            .sync_details(client, src, version, &details, icon_bytes)
            .await
        {
            tracing::warn!(source = %src.id, error = %format!("{e:#}"), "icon and description not updated");
        }
        Ok(())
    }

    /// Fetch the newest offered version's metadata (the `.nupkg`, or the winget manifests) for
    /// [`Self::sync_details`].
    async fn backfill_details(
        &self,
        client: &FeedClient,
        src: &db::Source,
        wanted: &[mdm_feeds::UpstreamVersion],
    ) -> anyhow::Result<()> {
        let Some(v) = wanted
            .iter()
            .filter(|v| v.listed)
            .max_by(|a, b| mdm_feeds::version::compare(&a.version, &b.version))
        else {
            return Ok(());
        };
        if client.kind.tracks_only() || client.kind == FeedKind::Helm {
            let r = client
                .describe(&src.package_id, &src.prefs, &v.version)
                .await?;
            self.sync_details(client, src, &v.version, &r, None).await
        } else if client.kind.is_nuget() {
            let url = v
                .download_url
                .clone()
                .context("feed gives no download URL")?;
            let nupkg =
                fetch::download_to(client, &url, self.max_bytes, self.store.tmp_path()?).await?;
            let path = nupkg.path().to_path_buf();
            let (r, icon) = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
                let mut pkg = choco::Package::open_file(&path)?;
                let icon = pkg
                    .nuspec
                    .icon_file
                    .clone()
                    .and_then(|p| pkg.file(&p, ICON_MAX).ok());
                Ok((choco::convert(&pkg, true), icon))
            })
            .await??;
            drop(nupkg);
            self.sync_details(client, src, &v.version, &r, icon).await
        } else if client.kind == FeedKind::Apt {
            let r = client.resolve_apt(&src.package_id, &v.version).await?;
            self.sync_details(client, src, &v.version, &r, None).await
        } else if client.kind == FeedKind::Rpm {
            let r = client.resolve_rpm(&src.package_id, &v.version).await?;
            self.sync_details(client, src, &v.version, &r, None).await
        } else if client.kind == FeedKind::Alpine {
            let r = client.resolve_alpine(&src.package_id, &v.version).await?;
            self.sync_details(client, src, &v.version, &r, None).await
        } else if client.kind == FeedKind::Freebsd {
            let r = client.resolve_freebsd(&src.package_id, &v.version).await?;
            self.sync_details(client, src, &v.version, &r, None).await
        } else if client.kind == FeedKind::Fdroid {
            let abis = mdm_feeds::fdroid::abis(&src.prefs).map_err(|e| anyhow::anyhow!(e))?;
            let r = client
                .resolve_fdroid(&src.package_id, &v.version, &abis)
                .await?;
            self.sync_details(client, src, &v.version, &r, None).await
        } else {
            let prefs: winget::Prefs =
                serde_json::from_value(src.prefs.clone()).unwrap_or_default();
            let r = client
                .resolve_winget(&src.package_id, &v.version, &prefs)
                .await?;
            self.sync_details(client, src, &v.version, &r, None).await
        }
    }

    /// Copy the package's description and icon into the catalog app (PLAN.md, "Installed apps
    /// linked to feed packages", details), when the tracked app follows the feed and `version`
    /// is the newest it has seen. The icon is stored in the content store (raster images only,
    /// at most 256 KB, fetched like any feed-supplied link) and fetched again only when the feed
    /// names another one.
    pub async fn sync_details(
        &self,
        client: &FeedClient,
        src: &db::Source,
        version: &str,
        r: &Resolved,
        embedded_icon: Option<Vec<u8>>,
    ) -> anyhow::Result<()> {
        if !src.sync_details {
            return Ok(());
        }
        let newest = db::upstream_versions(&self.pool, self.tenant_id, src.id)
            .await?
            .into_iter()
            .map(|v| v.version)
            .max_by(|a, b| mdm_feeds::version::compare(a, b));
        if newest.is_some_and(|n| mdm_feeds::version::compare(&n, version).is_gt()) {
            return Ok(());
        }
        let description: Option<String> = r
            .description
            .as_deref()
            .and_then(|d| shorten(d, MAX_DESCRIPTION));
        let (icon_src, icon) = match (embedded_icon, r.icon_url.as_deref()) {
            (Some(b), _) => (Some("package".to_string()), Some(b)),
            (None, Some(url)) if src.icon_url.as_deref() != Some(url) => (
                Some(url.to_string()),
                Some(fetch::download(client, url, ICON_MAX).await?.bytes),
            ),
            _ => (None, None),
        };
        let mut stored = None;
        if let (Some(src_name), Some(bytes)) = (icon_src, icon) {
            match mdm_feeds::matching::icon_type(&bytes) {
                Some(kind) => {
                    let sha256 = self.store_icon(&bytes, kind).await?;
                    stored = Some((sha256, kind, src_name));
                }
                None => {
                    tracing::warn!(source = %src.id, "icon is not a PNG, JPEG, GIF, WebP or ICO image: skipped")
                }
            }
        }
        if description.is_none() && stored.is_none() {
            return Ok(());
        }
        let mut tx = self.pool.begin().await?;
        // Apps tracked without a name (bulk import) are named after the package's title.
        if let Some(title) = r.name.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
            if src.name.eq_ignore_ascii_case(&src.package_id)
                && !title.eq_ignore_ascii_case(&src.package_id)
            {
                sqlx::query("UPDATE apps SET name = $3 WHERE tenant_id = $1 AND id = $2 AND details_edited_at IS NULL")
                    .bind(self.tenant_id)
                    .bind(src.app_id)
                    .bind(title.chars().take(200).collect::<String>())
                    .execute(&mut *tx)
                    .await?;
            }
        }
        db::set_app_details(
            &mut tx,
            self.tenant_id,
            src.app_id,
            description.as_deref(),
            stored
                .as_ref()
                .map(|(s, k, u)| (s.as_str(), *k, u.as_str())),
        )
        .await?;
        mdm_db::audit::append(
            &mut tx,
            self.tenant_id,
            ACTOR,
            "app.details_synced",
            &format!("app:{}", src.app_id),
            json!({"source": src.id, "version": version, "description": description.is_some(),
                   "icon_sha256": stored.as_ref().map(|s| &s.0)}),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Put an icon of a feed into the content store; its SHA-256.
    async fn store_icon(&self, bytes: &[u8], kind: &str) -> anyhow::Result<String> {
        let b = self
            .store
            .put_bytes(bytes, ICON_MAX)
            .await
            .map_err(|e| anyhow::anyhow!("content store: {e}"))?;
        let mut tx = self.pool.begin().await?;
        mdm_db::apps::register_blob(
            &mut tx,
            self.tenant_id,
            &b.sha256,
            b.size as i64,
            kind,
            Some("icon"),
            ACTOR,
        )
        .await?;
        tx.commit().await?;
        Ok(b.sha256)
    }

    /// Fetch an app's icon from its feed again once it is as old as the setting
    /// `app_icons.refresh_days` says: the picture at an address changes without a new address. The
    /// icon the app has stays when that fails, and it is tried again a day later. Icons from inside
    /// a package change with the package only.
    async fn refresh_icon(
        &self,
        client: &FeedClient,
        src: &db::Source,
        now: DateTime<Utc>,
    ) -> anyhow::Result<()> {
        let settings = mdm_db::settings::load(&self.pool, self.tenant_id).await?;
        let days = settings.int("app_icons.refresh_days");
        let checked = src.icon_checked_at.or(src.details_synced_at);
        let (Some(url), Some(checked)) = (src.icon_url.as_deref(), checked) else {
            return Ok(());
        };
        let every = chrono::Duration::days(days);
        let from_web = url.starts_with("https://") || url.starts_with("http://");
        if !src.sync_details || !from_web || days == 0 || now - checked < every {
            return Ok(());
        }
        let fetched = async {
            let bytes = fetch::download(client, url, ICON_MAX).await?.bytes;
            let kind = mdm_feeds::matching::icon_type(&bytes)
                .context("not a PNG, JPEG, GIF, WebP or ICO image")?;
            anyhow::Ok((self.store_icon(&bytes, kind).await?, kind))
        };
        let (icon, checked) = match fetched.await {
            Ok((sha, kind)) => (Some((sha, kind)), now),
            Err(e) => {
                tracing::warn!(source = %src.id, error = %format!("{e:#}"), "icon not fetched again");
                (None, now - every + chrono::Duration::days(1))
            }
        };
        let mut tx = self.pool.begin().await?;
        let icon_ref = icon.as_ref().map(|(sha, kind)| (sha.as_str(), *kind));
        let new = db::set_app_icon(&mut tx, self.tenant_id, src.app_id, icon_ref, checked).await?;
        if let (true, Some((sha, _))) = (new, icon) {
            mdm_db::audit::append(
                &mut tx,
                self.tenant_id,
                ACTOR,
                "app.icon_refreshed",
                &format!("app:{}", src.app_id),
                json!({"source": src.id, "icon_sha256": sha}),
            )
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// The newest approved version other than `version`, as converted.
    async fn previous_approved(
        &self,
        src: &db::Source,
        version: &str,
    ) -> anyhow::Result<Option<(String, Resolved)>> {
        let mut approved: Vec<db::Upstream> =
            db::upstream_versions(&self.pool, self.tenant_id, src.id)
                .await?
                .into_iter()
                .filter(|v| v.status == "approved" && v.version != version)
                .collect();
        approved.sort_by_key(|v| v.approved_at);
        Ok(approved.pop().and_then(|v| {
            let r: Resolved = serde_json::from_value(v.resolved?).ok()?;
            Some((v.version, r))
        }))
    }

    async fn download_checked(
        &self,
        client: &FeedClient,
        url: &str,
        checksum: Option<&mdm_feeds::Checksum>,
    ) -> anyhow::Result<fetch::Spooled> {
        let d = fetch::download_to(client, url, self.max_bytes, self.store.tmp_path()?).await?;
        if let Some(c) = checksum {
            d.verify(c)?;
        }
        Ok(d)
    }

    async fn store_converted(
        &self,
        src: &db::Source,
        version: &str,
        mut resolved: Resolved,
        file: Option<fetch::Spooled>,
        sets: package_sets::Sets,
    ) -> anyhow::Result<()> {
        let mut setting = None;
        let mut blob = None;
        let mut scanned: Option<(String, Vec<mdm_feeds::scan::ScanResult>, Option<String>)> = None;
        if let (Some(file), Some(plan)) = (file, resolved.installer.clone()) {
            // Read the package's own metadata from disk, whatever its size.
            let path = file.path().to_path_buf();
            let info = tokio::task::spawn_blocking(move || mdm_pkginfo::inspect_path(&path))
                .await?
                .ok();
            // Pass-through: a file kept nowhere else before is checked here, then fetched again from
            // upstream when a device needs it (PLAN.md "Pass-through downloads").
            let known = match file.digest("sha256") {
                Some(sha) => {
                    self.store.exists(sha).await
                        || mdm_db::apps::blob(&self.pool, self.tenant_id, sha)
                            .await?
                            .is_some()
                }
                None => true,
            };
            let upstream_url = plan
                .url
                .clone()
                .filter(|_| plan.embedded.is_none() && plan.nested.is_none() && !known);
            let pass_through = upstream_url.is_some() && self.pass_through_active(None).await?;
            let stored = self
                .store
                .adopt(&file.keep(), self.max_bytes)
                .await
                .map_err(|e| anyhow::anyhow!("content store: {e}"))?;
            // Malware scan before the version can be approved (PLAN.md "Malware scan of staged
            // packages before approval").
            let cfg = self.scan_config().await?;
            let mode = src.scan_mode.clone().unwrap_or_else(|| cfg.mode.clone());
            if mode != "off" && (cfg.clamd.is_some() || cfg.vt.is_some()) {
                let cfg = scan::ScanConfig { mode, ..cfg };
                let private = match db::feed(&self.pool, self.tenant_id, src.feed_id).await? {
                    Some(f) => scan::feed_is_private(&f),
                    None => true,
                };
                let path = self
                    .store
                    .path(&stored.sha256)
                    .ok_or_else(|| anyhow::anyhow!("content store: stored file not found"))?;
                let results = self
                    .scan_package(&cfg, &path, &stored.sha256, private, plan.url.as_deref())
                    .await;
                let out = scan::outcome(&cfg, &results, private);
                resolved.review.extend(out.notes);
                scanned = Some((stored.sha256.clone(), results, out.reject));
            }
            let (s, notes) = if plan.format == Format::Apk {
                // Checked against the signed index (F-Droid feeds).
                let path = self
                    .store
                    .path(&stored.sha256)
                    .ok_or_else(|| anyhow::anyhow!("content store: stored file not found"))?;
                let apk = tokio::task::spawn_blocking(move || {
                    let f = std::fs::File::open(path).map_err(|e| e.to_string())?;
                    mdm_apk::parse(std::io::BufReader::new(f)).map_err(|e| e.to_string())
                })
                .await?;
                build_android_setting(
                    &resolved,
                    &plan,
                    apk,
                    src.app_id,
                    &stored.sha256,
                    stored.size as i64,
                )
            } else {
                let expect = match plan.format {
                    Format::Msi => "msi",
                    Format::Exe => "exe",
                    Format::Deb | Format::Apk => "deb",
                    Format::Unknown => "unknown",
                    Format::Rpm => "rpm",
                    // Checked against the index when downloaded (convert).
                    Format::Alpine => "alpine",
                    Format::Freebsd => "pkg",
                    Format::Chart => "chart",
                    // Read whole in convert (read_archive).
                    Format::Archive => "zip",
                    Format::Msix => "msix",
                    // Each blob checked against its digest as it was written (oci_archive).
                    Format::Image => "image",
                };
                let checked = matches!(
                    plan.format,
                    Format::Alpine
                        | Format::Freebsd
                        | Format::Chart
                        | Format::Archive
                        | Format::Msix
                        | Format::Image
                );
                if !checked && info.as_ref().map(|i| i.format) != Some(expect) {
                    resolved.review.push(format!(
                        "downloaded file is not an {}",
                        expect.to_uppercase()
                    ));
                }
                build_setting(
                    &resolved,
                    &plan,
                    info.as_ref(),
                    &src.prefs,
                    src.app_id,
                    &stored.sha256,
                    stored.size as i64,
                )
            };
            let mut s = s;
            if !sets.sets.is_empty() {
                s["mdm"]["package_sets"] = json!(sets.sets);
            }
            resolved.review.extend(notes);
            let mut tx = self.pool.begin().await?;
            let filename = plan
                .url
                .as_deref()
                .or(plan.embedded.as_deref())
                .and_then(|u| u.rsplit('/').next())
                .map(|f| f.chars().take(200).collect::<String>());
            if let (true, Some(url)) = (pass_through, upstream_url.as_deref()) {
                mdm_db::pass_through::register_upstream(
                    &mut tx,
                    self.tenant_id,
                    &stored.sha256,
                    stored.size as i64,
                    "application/octet-stream",
                    filename.as_deref(),
                    "feed",
                    url,
                    Some(src.feed_id),
                    ACTOR,
                )
                .await?;
            } else {
                mdm_db::apps::register_blob(
                    &mut tx,
                    self.tenant_id,
                    &stored.sha256,
                    stored.size as i64,
                    "application/octet-stream",
                    filename.as_deref(),
                    ACTOR,
                )
                .await?;
            }
            mdm_db::audit::append(
                &mut tx,
                self.tenant_id,
                ACTOR,
                "content.upload",
                &format!("content:{}", stored.sha256),
                json!({"size": stored.size, "source": src.id, "package": src.package_id, "version": version,
                       "pass_through": pass_through}),
            )
            .await?;
            tx.commit().await?;
            if pass_through {
                // Checked and recorded: only the hash, size, scan results and address are kept.
                self.store.remove(&stored.sha256).await?;
            }
            blob = Some((stored.sha256, stored.size as i64));
            setting = Some(s);
        }
        let mut tx = self.pool.begin().await?;
        if !db::set_converted(
            &mut tx,
            self.tenant_id,
            src.id,
            version,
            &{
                let mut v = serde_json::to_value(&resolved)?;
                v["reader"] = json!(db::READER);
                v
            },
            &json!(resolved.review),
            setting.as_ref(),
            blob.as_ref().map(|b| b.0.as_str()),
            blob.as_ref().map(|b| b.1),
            None,
        )
        .await?
        {
            anyhow::bail!(
                "{} {version} is approved with another installer: not replaced",
                src.package_id
            );
        }
        db::readable_now(&mut tx, self.tenant_id, src.id, version).await?;
        if let Some((hash, results, reject)) = &scanned {
            for r in results {
                mdm_db::scans::insert(
                    &mut tx,
                    self.tenant_id,
                    src.id,
                    version,
                    hash,
                    &mdm_db::scans::NewScan {
                        scanner: &r.scanner,
                        verdict: r.verdict.as_str(),
                        names: &r.names,
                        detections: r.detections,
                        engines: r.engines,
                        engine_version: r.engine_version.as_deref(),
                        signature_version: r.signature_version.as_deref(),
                        report_url: r.report_url.as_deref(),
                        detail: r.detail.as_deref(),
                    },
                )
                .await?;
            }
            mdm_db::audit::append(
                &mut tx,
                self.tenant_id,
                ACTOR,
                "app_update.scanned",
                &format!("app_source:{}", src.id),
                json!({"version": version, "sha256": hash,
                       "results": results.iter().map(|r| json!({"scanner": r.scanner, "verdict": r.verdict, "names": r.names})).collect::<Vec<_>>()}),
            )
            .await?;
            if let Some(reason) = reject.as_ref().or(sets.reject.as_ref()) {
                if mdm_db::scans::reject_detected(&mut tx, self.tenant_id, src.id, version, reason)
                    .await?
                {
                    mdm_db::audit::append(
                        &mut tx,
                        self.tenant_id,
                        ACTOR,
                        "app_update.rejected",
                        &format!("app_source:{}", src.id),
                        json!({"version": version, "reason": reason}),
                    )
                    .await?;
                }
            }
        }
        mdm_db::audit::append(
            &mut tx,
            self.tenant_id,
            ACTOR,
            "app_update.converted",
            &format!("app_source:{}", src.id),
            json!({"version": version, "sha256": blob.as_ref().map(|b| &b.0), "review": resolved.review,
                   "installer": resolved.installer.as_ref().map(|p| json!({"url": p.url, "embedded": p.embedded, "type": p.installer_type}))}),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
}

/// One index as package-browser rows: (package, name, version, publisher, description, section,
/// homepage).
struct IndexRows {
    release_sha256: String,
    /// The hardware driver packages declare (apt `Modaliases:`, rpm `modalias(...)`), with the
    /// package style; empty for other kinds (docs/design/driver-updates-on-every-platform.md).
    hardware: (&'static str, Vec<mdm_db::driver_packages::Declared>),
    date: Option<DateTime<Utc>>,
    signed: bool,
    #[allow(clippy::type_complexity)]
    rows: Vec<(
        String,
        Option<String>,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    )>,
}

impl IndexRows {
    fn from_apt(i: &mdm_feeds::apt::Index) -> IndexRows {
        let hardware = i
            .newest()
            .into_iter()
            .filter(|p| !p.modaliases.is_empty())
            .map(|p| mdm_db::driver_packages::Declared {
                package_id: p.package.clone(),
                version: p.version.clone(),
                patterns: p.modaliases.clone(),
            })
            .collect();
        IndexRows {
            hardware: ("deb", hardware),
            release_sha256: i.release_sha256.clone(),
            date: i.date,
            signed: i.signed,
            rows: i
                .newest()
                .into_iter()
                .map(|p| {
                    (
                        p.package.clone(),
                        None,
                        p.version.clone(),
                        p.maintainer.clone(),
                        p.description.clone(),
                        p.section.clone(),
                        p.homepage.clone(),
                    )
                })
                .collect(),
        }
    }

    /// rpm: the section is the licence (the group is "Unspecified" on most repositories).
    fn from_rpm(i: &mdm_feeds::rpm::Index) -> IndexRows {
        let hardware = i
            .newest()
            .into_iter()
            .filter_map(|p| {
                let patterns = mdm_feeds::modalias::of_rpm(&p.provides);
                (!patterns.is_empty()).then(|| mdm_db::driver_packages::Declared {
                    package_id: p.name.clone(),
                    version: p.version.clone(),
                    patterns,
                })
            })
            .collect();
        IndexRows {
            hardware: ("rpm", hardware),
            release_sha256: i.release_sha256.clone(),
            date: i.date,
            signed: i.signed,
            rows: i
                .newest()
                .into_iter()
                .map(|p| {
                    (
                        p.name.clone(),
                        None,
                        p.version.clone(),
                        p.packager.clone(),
                        p.summary.clone(),
                        p.license.clone(),
                        p.url.clone(),
                    )
                })
                .collect(),
        }
    }

    /// Alpine: the section is the licence, the publisher the maintainer.
    fn from_alpine(i: &mdm_feeds::alpine::Index) -> IndexRows {
        IndexRows {
            hardware: ("", vec![]),
            release_sha256: i.release_sha256.clone(),
            date: i.date,
            signed: i.signed,
            rows: i
                .newest()
                .into_iter()
                .map(|p| {
                    (
                        p.name.clone(),
                        None,
                        p.version.clone(),
                        p.maintainer.clone(),
                        p.description.clone(),
                        p.license.clone(),
                        p.url.clone(),
                    )
                })
                .collect(),
        }
    }

    /// FreeBSD: the section is the port's category and the licence, the publisher the maintainer.
    fn from_freebsd(i: &mdm_feeds::freebsd::Index) -> IndexRows {
        IndexRows {
            hardware: ("", vec![]),
            release_sha256: i.release_sha256.clone(),
            date: i.date,
            signed: i.signed,
            rows: i
                .newest()
                .into_iter()
                .map(|p| {
                    let section: Vec<String> = p
                        .categories
                        .first()
                        .into_iter()
                        .chain(p.license.as_ref())
                        .cloned()
                        .collect();
                    (
                        p.name.clone(),
                        None,
                        p.version.clone(),
                        p.maintainer.clone(),
                        p.comment.clone(),
                        (!section.is_empty()).then(|| section.join(", ")),
                        p.www.clone(),
                    )
                })
                .collect(),
        }
    }

    /// F-Droid: always signed (the entry is refused otherwise); the section is the categories
    /// and the licence, so the browser shows them.
    fn from_fdroid(i: &mdm_feeds::fdroid::Index) -> IndexRows {
        IndexRows {
            hardware: ("", vec![]),
            release_sha256: i.release_sha256.clone(),
            date: i.date,
            signed: true,
            rows: i
                .apps
                .iter()
                .map(|a| {
                    let mut section: Vec<String> = a.categories.clone();
                    if let Some(l) = &a.license {
                        section.push(l.clone());
                    }
                    (
                        a.id.clone(),
                        a.name.clone(),
                        a.newest().unwrap_or_default().to_string(),
                        a.author.clone(),
                        a.summary.clone(),
                        (!section.is_empty()).then(|| section.join(", ")),
                        a.website.clone(),
                    )
                })
                .collect(),
        }
    }
}

/// The `android.applications@1` value for a converted F-Droid version, and review notes. The
/// APK itself must be what the signed index says: package name, version code and a signer the
/// index names (otherwise the version needs review). Policies name the app in `mdm.app_id`, so
/// rollouts replace `mdm.versionCode`, `sha256`, `size` and `signingCertSha256`; the fields an
/// admin sets (install type, permissions, managed configuration) stay.
pub fn build_android_setting(
    r: &Resolved,
    plan: &mdm_feeds::InstallerPlan,
    apk: Result<mdm_apk::ApkInfo, String>,
    app_id: Uuid,
    sha256: &str,
    size: i64,
) -> (Value, Vec<String>) {
    let mut notes = Vec::new();
    let want = plan.android.clone();
    let info = match apk {
        Ok(i) => Some(i),
        Err(e) => {
            notes.push(format!("downloaded file is not a readable APK: {e}"));
            None
        }
    };
    let mut signer = None;
    if let Some(i) = &info {
        if i.package_name != r.id {
            notes.push(format!("package is {}, not {}", i.package_name, r.id));
        }
        if let Some(w) = &want {
            if i.version_code != w.version_code {
                notes.push(format!(
                    "APK has version code {}, the index says {}",
                    i.version_code, w.version_code
                ));
            }
            match i.signing_cert_sha256.first() {
                Some(c) if w.signers.contains(c) => signer = Some(c.clone()),
                Some(c) => notes.push(format!(
                    "APK is signed by {c}, not by the signer the index names"
                )),
                None => notes.push("APK carries no signature".into()),
            }
        }
    }
    let version_code = info
        .as_ref()
        .map(|i| i.version_code)
        .or(want.as_ref().map(|w| w.version_code))
        .unwrap_or(0);
    let mut mdm = json!({"versionCode": version_code, "sha256": sha256, "size": size,
                         "app_id": app_id});
    if let Some(s) = signer {
        mdm["signingCertSha256"] = json!(s);
    }
    // The name devices show while installing and in the app store: the index's, else the APK's.
    let name = r
        .name
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map(str::to_string)
        .or_else(|| info.as_ref().and_then(|i| i.label.clone()));
    if let Some(n) = name {
        mdm["name"] = json!(n.chars().take(200).collect::<String>());
    }
    (
        json!({"packageName": r.id, "installType": "FORCE_INSTALLED", "mdm": mdm}),
        notes,
    )
}

/// The `desktop.applications@1` value for a converted version, and review notes.
///
/// The plan of an image archive staging made itself ([`mdm_feeds::oci_archive`]).
fn image_plan(platform: &str) -> mdm_feeds::InstallerPlan {
    mdm_feeds::InstallerPlan {
        format: Format::Image,
        url: None,
        embedded: None,
        checksum: None,
        architecture: Some(platform.into()),
        scope: None,
        installer_type: "image".into(),
        install_args: vec![],
        msi_properties: vec![],
        product_code: None,
        display_name: None,
        display_version: None,
        display_name_prefix: false,
        android: None,
        alpine: None,
        abi: None,
        nested: None,
        archive: None,
    }
}

/// Version for detection: MSI uses the file's ProductVersion (what Windows lists); EXE uses the
/// source's Apps-and-features version, else the file's version resource, else the upstream
/// version, and says which, because a version that differs from what Windows lists would make
/// the agent reinstall on every check. The tracked app's `prefs` can fix both for EXEs:
/// `display_name` (the name Windows lists) and `version_source` (`display`, `file` or
/// `upstream`), set once an admin has checked a device.
pub fn build_setting(
    r: &Resolved,
    plan: &mdm_feeds::InstallerPlan,
    info: Option<&mdm_pkginfo::PkgInfo>,
    overrides: &Value,
    app_id: Uuid,
    sha256: &str,
    size: i64,
) -> (Value, Vec<String>) {
    let mut notes = Vec::new();
    let name = r
        .name
        .clone()
        .unwrap_or_else(|| r.id.clone())
        .chars()
        .take(100)
        .collect::<String>();
    if plan.format == Format::Image {
        // `linux.container_update@1` without the container it is for: rollouts put these fields
        // into the settings an admin made with Manage.
        let img = r.image.clone().unwrap_or_default();
        let mut m = json!({"sha256": sha256, "size": size, "app_id": app_id, "version": r.version,
            "tag": img.tag, "image_id": img.image_id, "platform": img.platform,
            "digest": img.manifest});
        if let Some(o) = m.as_object_mut() {
            o.retain(|_, x| !x.is_null());
        }
        let v = json!({"mdm": m});
        let mut probe = v.clone();
        probe["engine"] = json!("docker");
        probe["name"] = json!("x");
        probe["image"] = json!("x");
        if let Err(e) = mdm_core::container_update::Update::of(&probe) {
            notes.push(format!(
                "the image can't be used for container updates: {e}"
            ));
        }
        return (v, notes);
    }
    if plan.format == Format::Chart {
        // `linux.helm_release@1` without the Helm app it is for: rollouts put these fields into
        // the settings an admin made with Manage.
        if Release::of(&json!({"name": "x", "namespace": "x", "chart": r.id, "version": r.version}))
            .is_err()
        {
            notes.push(format!("{} is not a chart version MyDM can use", r.version));
        }
        let v = json!({"chart": r.id, "version": r.version,
            "mdm": {"sha256": sha256, "size": size, "app_id": app_id}});
        return (v, notes);
    }
    let mut v = json!({
        "name": name,
        "action": "install",
        "mdm": {"sha256": sha256, "size": size, "app_id": app_id},
    });
    // What the installer is built for, from the file where it says (MSI, .deb, .rpm), else from
    // the feed (winget's Architecture, Chocolatey's 32/64-bit choice). mdm-api reads the file
    // again when it publishes.
    let archs = mdm_core::arch::list_for(
        info.and_then(|i| i.architecture.as_deref())
            .or(plan.architecture.as_deref()),
    );
    if !archs.is_empty() {
        v["mdm"]["architectures"] = json!(archs);
    }
    let valid_version = |s: &str| {
        !s.is_empty()
            && s.len() <= 64
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || ".+~:_-".contains(c))
    };
    match plan.format {
        Format::Msi => {
            v["format"] = json!("msi");
            let code = info
                .and_then(|i| i.product_code.clone())
                .or_else(|| plan.product_code.clone());
            match code {
                Some(c) => v["product_code"] = json!(c),
                None => notes.push("MSI product code unknown".into()),
            }
            if let Some(ver) = info
                .and_then(|i| i.version.clone())
                .filter(|x| valid_version(x))
            {
                v["version"] = json!(ver);
            }
            if !plan.msi_properties.is_empty() {
                v["msi_properties"] = json!(plan.msi_properties);
            }
            mdm_core::msi::for_all_users(&mut v);
        }
        Format::Exe => {
            v["format"] = json!("exe");
            v["install_args"] = json!(plan.install_args);
            let fixed_name = overrides["display_name"]
                .as_str()
                .filter(|s| !s.trim().is_empty());
            let display = fixed_name
                .map(str::to_string)
                .or_else(|| plan.display_name.clone())
                .unwrap_or_else(|| name.clone());
            v["display_name"] = json!(display.chars().take(200).collect::<String>());
            // The package's title, where the source doesn't say what Windows lists: installers add
            // the version or architecture to it ("WinMerge x64"), and an app that isn't found would
            // be installed again at every check.
            if fixed_name.is_none()
                && (plan.display_name_prefix || display == r.name.as_deref().unwrap_or(&r.id))
            {
                v["display_name_match"] = json!("prefix");
            }
            // The feed names the registry key of the app's entry: found by it whatever Windows
            // lists as its name.
            let key = plan.product_code.as_deref().map(str::trim);
            if let Some(k) = key.filter(|k| valid_uninstall_key(k)) {
                v["mdm"]["uninstall_key"] = json!(k);
            }
            let from_display = plan.display_version.clone().filter(|x| valid_version(x));
            let from_file = info
                .and_then(|i| i.version.clone())
                .filter(|x| valid_version(x));
            let from_upstream = Some(r.version.clone()).filter(|x| valid_version(x));
            let ver = match overrides["version_source"].as_str() {
                Some("display") => from_display,
                Some("file") => from_file,
                Some("upstream") => from_upstream,
                _ => from_display.or(from_file).or(from_upstream),
            };
            match ver {
                Some(x) => v["version"] = json!(x),
                None => notes.push("no version usable for detection".into()),
            }
            if fixed_name.is_none() && plan.display_name.is_none() {
                notes.push("installed name for EXE detection is a guess (the package title): set it on the tracked app once checked on a device".into());
            }
        }
        Format::Deb => {
            // dpkg-query detects it by package name and version (the agent's .deb path).
            v["format"] = json!("deb");
            let pkg = info
                .and_then(|i| i.package_name.clone())
                .unwrap_or_else(|| r.id.clone());
            if !pkg.eq_ignore_ascii_case(&r.id) {
                notes.push(format!("the .deb is package {pkg}, not {}", r.id));
            }
            v["package_name"] = json!(pkg);
            let ver = info
                .and_then(|i| i.version.clone())
                .filter(|x| valid_version(x))
                .or_else(|| Some(r.version.clone()).filter(|x| valid_version(x)));
            match ver {
                Some(x) => v["version"] = json!(x),
                None => notes.push("no version usable for detection".into()),
            }
        }
        Format::Rpm => {
            // rpm -q detects it by package name and version (the agent's .rpm path).
            v["format"] = json!("rpm");
            let pkg = info
                .and_then(|i| i.package_name.clone())
                .unwrap_or_else(|| r.id.clone());
            if !pkg.eq_ignore_ascii_case(&r.id) {
                notes.push(format!("the .rpm is package {pkg}, not {}", r.id));
            }
            v["package_name"] = json!(pkg);
            let ver = info
                .and_then(|i| i.version.clone())
                .filter(|x| valid_version(x))
                .or_else(|| Some(r.version.clone()).filter(|x| valid_version(x)));
            match ver {
                Some(x) => v["version"] = json!(x),
                None => notes.push("no version usable for detection".into()),
            }
        }
        Format::Alpine => {
            // `linux.apk_package@1`: apk detects it by package name and version. No `format`
            // field: the setting type says it.
            v["package_name"] = json!(r.id);
            match Some(r.version.clone()).filter(|x| valid_version(x)) {
                Some(x) => v["version"] = json!(x),
                None => notes.push("no version usable for detection".into()),
            }
        }
        Format::Freebsd => {
            // `freebsd.pkg_package@1`: pkg detects it by name and version, whose port epoch is
            // written with a comma (`3.4.1_1,2`). The ABI tells devices of another release.
            v["package_name"] = json!(r.id);
            let port = |x: &String| valid_version(&x.replace(',', "_"));
            match Some(r.version.clone()).filter(port) {
                Some(x) => v["version"] = json!(x),
                None => notes.push("no version usable for detection".into()),
            }
            if let Some(abi) = &plan.abi {
                v["mdm"]["abi"] = json!(abi);
            }
        }
        // Answered above.
        Format::Chart | Format::Image => {}
        Format::Archive => match plan.archive.as_ref() {
            // `windows.archive_app@1`: the plan is what read_archive found in the file.
            Some(a) => {
                let root = a.root.clone().unwrap_or_default();
                v["kind"] = json!(a.kind);
                v["root"] = json!(root);
                v["folder"] = json!(archive_app::folder_name(&r.id));
                v["version"] = json!(r.version);
                v["commands"] = json!(a.commands);
                v["shortcuts"] = json!(a.shortcuts);
                if let Some(p) = &r.publisher {
                    v["publisher"] = json!(p.chars().take(100).collect::<String>());
                }
                if let Err(e) = archive_app::Spec::parse(&v) {
                    notes.push(format!("archive: {e}"));
                }
            }
            None => notes.push("the archive's programs are unknown".into()),
        },
        Format::Msix => match info.and_then(|i| i.msix.as_ref()) {
            // `windows.msix_app@1`, from the package's own manifest.
            Some(m) => {
                let mut spec = m.spec(&name);
                if let Some(p) = &r.publisher {
                    spec.publisher = Some(p.chars().take(100).collect());
                }
                match serde_json::to_value(spec) {
                    Ok(Value::Object(o)) => {
                        for (k, x) in o {
                            v[k.as_str()] = x;
                        }
                    }
                    _ => notes.push("the package's details can't be kept".into()),
                }
                put_architectures(&mut v, &m.architectures);
            }
            // Never a value that a policy would take for an installer's.
            None => v["package_family_name"] = json!(""),
        },
        // APKs go through build_android_setting; never here.
        Format::Apk => notes.push("an APK is not a desktop package".into()),
        Format::Unknown => notes.push("installer format unknown to this server".into()),
    }
    (v, notes)
}

/// The signer of a downloaded EXE or MSI. The file is untrusted: whatever goes wrong while
/// reading it is an answer (not verified), never a failed conversion.
async fn publisher_of(path: &std::path::Path) -> Publisher {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || Publisher::of_file(&path))
        .await
        .unwrap_or_else(|_| Publisher::unverified("the signature can't be read"))
}

/// `mdm.architectures` of a package that says itself where it runs.
fn put_architectures(v: &mut Value, list: &[String]) {
    if let Some(m) = v["mdm"].as_object_mut() {
        m.remove("architectures");
        if !list.is_empty() {
            m.insert("architectures".into(), json!(list));
        }
    }
}

/// Review notes when a version differs from the last approved one in ways a malicious release
/// would: the install script changed beyond versions and checksums, the installer comes from
/// another host or is signed by another company or by nobody, or the installer type changed.
pub fn changed_since(prev: &(String, Resolved), now: &Resolved) -> Vec<String> {
    let (pv, p) = prev;
    let mut notes = Vec::new();
    if let (Some(a), Some(b)) = (&p.script, &now.script) {
        if choco::script_shape(a) != choco::script_shape(b) {
            notes.push(format!("install script changed since approved version {pv} (beyond version numbers and checksums)"));
        }
    }
    if let (Some(a), Some(b)) = (&p.signer, &now.signer) {
        notes.extend(b.changed_since(a, pv));
    }
    if let (Some(a), Some(b)) = (&p.installer, &now.installer) {
        let (ha, hb) = (
            a.url.as_deref().and_then(host_of),
            b.url.as_deref().and_then(host_of),
        );
        if let (Some(ha), Some(hb)) = (&ha, &hb) {
            if ha != hb {
                notes.push(format!(
                    "installer now downloads from {hb} instead of {ha} (approved version {pv})"
                ));
            }
        }
        let signers = |p: &mdm_feeds::InstallerPlan| p.android.as_ref().map(|x| x.signers.clone());
        if let (Some(sa), Some(sb)) = (signers(a), signers(b)) {
            if !sa.is_empty() && !sb.iter().any(|x| sa.contains(x)) {
                notes.push(format!(
                    "APK signer changed since approved version {pv}: {} instead of {}",
                    sb.join(", "),
                    sa.join(", ")
                ));
            }
        }
        if let (Some(x), Some(y)) = (&a.archive, &b.archive) {
            for c in
                archive_app::changes_in((&x.commands, &x.shortcuts), (&y.commands, &y.shortcuts))
            {
                notes.push(format!("{c} (approved version {pv})"));
            }
            // Folder names often carry the version, so programs are matched by their name.
            let who = |p: &archive::ArchivePlan| -> BTreeMap<String, Option<String>> {
                p.programs
                    .iter()
                    .map(|p| (archive::stem(&p.path).to_lowercase(), p.signer.clone()))
                    .collect()
            };
            let now = who(y);
            for (name, before) in who(x) {
                match (before, now.get(&name)) {
                    (Some(s), Some(n)) if n.as_ref() != Some(&s) => notes.push(format!(
                        "{name} was signed by {s} in approved version {pv}, now {}",
                        n.as_ref()
                            .map(|n| format!("by {n}"))
                            .unwrap_or_else(|| "it isn't signed".into())
                    )),
                    _ => {}
                }
            }
        }
        if (a.format, b.format) == (Format::Msix, Format::Msix) {
            for (what, x, y) in [
                ("package", &a.product_code, &b.product_code),
                ("signer", &a.display_name, &b.display_name),
            ] {
                if let (Some(x), Some(y)) = (x, y) {
                    if x != y {
                        notes.push(format!(
                            "{what} changed since approved version {pv}: {y} instead of {x}"
                        ));
                    }
                }
            }
        }
        if a.installer_type != b.installer_type {
            notes.push(format!(
                "installer type changed from {} to {} since approved version {pv}",
                a.installer_type, b.installer_type
            ));
        }
        if a.embedded.is_some() != b.embedded.is_some() {
            notes.push(format!(
                "installer moved {} the package since approved version {pv}",
                if b.embedded.is_some() {
                    "into"
                } else {
                    "out of"
                }
            ));
        }
    }
    notes
}

/// Compares an archive with what the feed says about it: the plan with paths below its root and
/// the signers of the programs people start, and what was left out. `tmp` takes one program at a
/// time for its signature.
fn read_archive(
    file: &std::path::Path,
    tmp: &std::path::Path,
    plan: &archive::ArchivePlan,
) -> Result<(archive::ArchivePlan, Vec<String>), String> {
    let signer = |p: &std::path::Path| {
        mdm_codesign::check(p)
            .ok()
            .map(|f| f.signer)
            .filter(|s| !s.is_empty())
    };
    let mut out = plan.clone();
    if plan.kind == archive_app::Kind::Program {
        let mut head = [0u8; 2];
        use std::io::Read;
        std::fs::File::open(file)
            .and_then(|mut f| f.read_exact(&mut head))
            .map_err(|e| e.to_string())?;
        if &head != b"MZ" {
            return Err("the downloaded file isn't a Windows program".into());
        }
        out.programs = plan
            .commands
            .iter()
            .take(1)
            .map(|c| archive::Program {
                path: c.path.clone(),
                signer: signer(file),
            })
            .collect();
        return Ok((out, vec![]));
    }
    let files = archive::files(file)?;
    let s = archive::settle(plan, &files)?;
    let programs: BTreeSet<&String> = s
        .commands
        .iter()
        .map(|c| &c.path)
        .chain(s.shortcuts.iter().map(|s| &s.path))
        .collect();
    out.programs = vec![];
    for p in programs {
        let whole = if s.root.is_empty() {
            p.clone()
        } else {
            format!("{}/{p}", s.root)
        };
        let one = archive::take_file(file, &whole, PROGRAM_MAX, tmp.to_path_buf());
        out.programs.push(archive::Program {
            path: p.clone(),
            signer: one.ok().and_then(|f| signer(f.path())),
        });
    }
    out.root = Some(s.root);
    out.commands = s.commands;
    out.shortcuts = s.shortcuts;
    out.every_program = false;
    out.hidden = vec![];
    Ok((out, s.dropped))
}

/// Largest program whose signature is read.
const PROGRAM_MAX: u64 = 1 << 30;

/// Fetch the installer even when the version needs review (so an admin can approve it), but
/// never over plain HTTP and never when the package itself doesn't match. (The client refuses
/// plain HTTP anyway, except to a lab feed's own loopback host.)
fn downloadable(r: &Resolved) -> bool {
    !r.review
        .iter()
        .any(|n| n.starts_with(choco::INSECURE_URL) || n.starts_with("package is "))
}

fn host_of(url: &str) -> Option<String> {
    mdm_feeds::net::parse(url).and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
}

/// A lab feed on the loopback address (tests, lab scripts) serves installers over plain HTTP
/// from the same host: accept exactly those, judged on the parsed URLs.
fn relax_lab_http(r: &mut Resolved, feed_url: &str) {
    if !mdm_feeds::net::is_lab_url(feed_url) {
        return;
    }
    let feed_host = host_of(feed_url);
    r.review
        .retain(|n| match n.strip_prefix(choco::INSECURE_URL) {
            Some(u) => !(mdm_feeds::net::is_lab_url(u) && host_of(u) == feed_host),
            None => true,
        });
}

/// Results per page of the package browser (the Chocolatey community feed answers at most 40).
const PAGE: usize = 40;

/// A package found on a feed, as a search result.
fn package_json(feed: &db::Feed, p: mdm_feeds::FeedPackage, score: Option<u32>) -> Value {
    let mut v = json!({
        "feed_id": feed.id, "feed_name": feed.name, "feed_kind": feed.kind,
        "id": p.id, "name": p.name, "latest_version": p.latest_version,
        "publisher": p.publisher,
        "description": p.description.map(|d| d.chars().take(300).collect::<String>()),
    });
    if let Some(s) = score {
        v["score"] = json!(s);
    }
    v
}

/// Whether an error means "try again later" rather than a broken version.
pub fn is_transient(e: &FeedError) -> bool {
    matches!(e, FeedError::Http(_) | FeedError::Status { .. })
}

/// Writes a running feed refresh's progress to `feed_indexes` about once a second, for the
/// console (docs/design/app-lifecycle-and-internal-app-store.md, "Feed refresh"). Downloads are
/// counted by [`mdm_feeds::progress`] inside [`RefreshProgress::scope`]; packages stored through
/// [`RefreshProgress::stored`]. Stops when dropped.
struct RefreshProgress {
    download: Arc<mdm_feeds::progress::Progress>,
    stored: Arc<std::sync::atomic::AtomicU64>,
    total: Arc<std::sync::atomic::AtomicU64>,
    task: tokio::task::JoinHandle<()>,
}

impl RefreshProgress {
    async fn start(pool: &PgPool, tenant_id: Uuid, feed_id: Uuid) -> RefreshProgress {
        if let Err(e) = mdm_db::feed_packages::start(pool, tenant_id, feed_id).await {
            tracing::warn!(error = %e, "refresh progress not recorded");
        }
        let download = Arc::new(mdm_feeds::progress::Progress::default());
        let stored = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let total = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let (d, s, t, pool) = (
            download.clone(),
            stored.clone(),
            total.clone(),
            pool.clone(),
        );
        let task = tokio::spawn(async move {
            let mut last = Value::Null;
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                let v = progress_json(&d, &s, &t);
                if v != last {
                    let _ =
                        mdm_db::feed_packages::set_progress(&pool, tenant_id, feed_id, &v).await;
                    last = v;
                }
            }
        });
        RefreshProgress {
            download,
            stored,
            total,
            task,
        }
    }

    async fn scope<F: std::future::Future>(&self, f: F) -> F::Output {
        mdm_feeds::progress::scope(self.download.clone(), f).await
    }

    /// The download is done: `n` packages will be stored.
    fn storing(&self, n: usize) {
        self.total
            .store(n as u64, std::sync::atomic::Ordering::Relaxed);
    }
}

impl Drop for RefreshProgress {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The progress as the console reads it: `phase` is `download` until the packages are counted,
/// then `store`.
fn progress_json(
    d: &mdm_feeds::progress::Progress,
    stored: &std::sync::atomic::AtomicU64,
    total: &std::sync::atomic::AtomicU64,
) -> Value {
    let (bytes, expected, files) = d.snapshot();
    let total = total.load(std::sync::atomic::Ordering::Relaxed);
    let stored = stored.load(std::sync::atomic::Ordering::Relaxed);
    json!({
        "phase": if total > 0 { "store" } else { "download" },
        "bytes": bytes, "expected": expected, "files": files,
        "stored": stored, "total": total,
    })
}

#[cfg(test)]
mod progress_tests {
    use super::*;

    #[test]
    fn progress_moves_from_download_to_store() {
        let d = mdm_feeds::progress::Progress::default();
        let (s, t) = (
            std::sync::atomic::AtomicU64::new(0),
            std::sync::atomic::AtomicU64::new(0),
        );
        assert_eq!(progress_json(&d, &s, &t)["phase"], "download");
        t.store(12000, std::sync::atomic::Ordering::Relaxed);
        s.store(5000, std::sync::atomic::Ordering::Relaxed);
        let v = progress_json(&d, &s, &t);
        assert_eq!(
            (
                v["phase"].as_str(),
                v["stored"].as_u64(),
                v["total"].as_u64()
            ),
            (Some("store"), Some(5000), Some(12000))
        );
    }
}

/// A registry key's own name, as the setting schema allows it.
fn valid_uninstall_key(k: &str) -> bool {
    (1..=200).contains(&k.chars().count())
        && !k.chars().any(|c| c.is_control() || "\\/\"*?".contains(c))
}

#[cfg(test)]
mod setting_tests {
    use super::*;

    /// winget's DeckCraft: an MSI built per user, with nothing said about it in its manifest.
    #[test]
    fn a_feeds_msi_is_installed_for_all_users() {
        let manifest: Value = json!([{
            "Architecture": "x64", "InstallerType": "wix", "Scope": "machine",
            "ProductCode": "{0FAC5F97-83A4-46A5-9448-A9E376BAB205}",
            "InstallerUrl": "https://example.org/deckcraft.msi", "InstallerSha256": "AA"
        }]);
        let plan = mdm_feeds::winget::plan(
            manifest.as_array().unwrap(),
            &Default::default(),
            &mut vec![],
        )
        .unwrap();
        assert!(plan.msi_properties.is_empty());
        let resolved = Resolved {
            id: "ArtCraft.DeckCraft".into(),
            version: "0.20.0".into(),
            ..Default::default()
        };
        let sha = "a".repeat(64);
        let (v, _) = build_setting(&resolved, &plan, None, &json!({}), Uuid::nil(), &sha, 1);
        assert_eq!(v["msi_properties"], json!(["ALLUSERS=1"]), "{v}");
    }

    /// The value comes from the package's own manifest, and another signer or package needs a
    /// person (docs/design/msix-apps.md).
    #[test]
    fn an_msix_package_describes_itself() {
        let signer = mdm_codesign::testing::self_signed(&[("2.5.4.3", "Contoso")], true);
        let app = mdm_pkginfo::build::App {
            name: "Contoso.Notes",
            publisher: "CN=Contoso",
            version: "1.2.0.0",
            arch: "x64",
            display_name: "Notes",
            needs: &[],
            framework: false,
        };
        let info = mdm_pkginfo::inspect(&mdm_pkginfo::build::msix(&app, &signer)).unwrap();
        let manifest: Value = json!([{
            "Architecture": "x64", "InstallerType": "msix",
            "InstallerUrl": "https://example.org/notes.msix", "InstallerSha256": "AA"
        }]);
        let mut plan = mdm_feeds::winget::plan(
            manifest.as_array().unwrap(),
            &Default::default(),
            &mut vec![],
        )
        .unwrap();
        plan.product_code = Some("Contoso.Notes_a".into());
        plan.display_name = Some("Contoso".into());
        let mut r = Resolved {
            id: "Contoso.Notes".into(),
            version: "1.2".into(),
            name: Some("Contoso Notes".into()),
            installer: Some(plan.clone()),
            ..Default::default()
        };
        let sha = "a".repeat(64);
        let (v, notes) = build_setting(&r, &plan, Some(&info), &json!({}), Uuid::nil(), &sha, 1);
        assert!(notes.is_empty(), "{notes:?}");
        let spec = mdm_core::msix_app::Spec::parse(&v).unwrap();
        assert_eq!(
            (spec.name.as_str(), spec.version.as_str()),
            ("Contoso Notes", "1.2.0.0")
        );
        assert_eq!(v["mdm"]["architectures"], json!(["x86_64"]));
        // A file that couldn't be read never becomes an installer's setting.
        let (v, _) = build_setting(&r, &plan, None, &json!({}), Uuid::nil(), &sha, 1);
        assert!(mdm_core::msix_app::is_msix(&v));
        assert!(mdm_core::msix_app::Spec::parse(&v).is_err());

        let before = ("1.1".to_string(), r.clone());
        assert!(changed_since(&before, &r).is_empty());
        r.installer.as_mut().unwrap().display_name = Some("Somebody".into());
        let notes = changed_since(&before, &r);
        assert!(
            notes[0].contains("Somebody instead of Contoso"),
            "{notes:?}"
        );
    }

    /// winget's Firefox: no installed name in the manifest, and an installer whose version can't be
    /// read, so the package's title and version are looked for.
    #[test]
    fn firefox_is_looked_for_by_its_title_and_package_version() {
        let installer = json!({
            "InstallerType": "nullsoft", "Scope": "machine", "ProductCode": "Mozilla Firefox",
            "InstallerSwitches": {"Silent": "/S /PreventRebootRequired=true"},
            "Installers": [{"Architecture": "x64",
                "InstallerUrl": "https://example.org/firefox.exe", "InstallerSha256": "AA"}]
        });
        let r = mdm_feeds::winget::resolve_manifests(
            "Mozilla.Firefox",
            "162.0.2",
            &installer,
            &json!({"PackageName": "Mozilla Firefox (en-US)"}),
            &Default::default(),
        );
        let plan = r.installer.clone().unwrap();
        let sha = "a".repeat(64);
        let (v, _) = build_setting(&r, &plan, None, &json!({}), Uuid::nil(), &sha, 1);
        assert_eq!(v["version"], "162.0.2", "{v}");
        assert_eq!(v["mdm"]["uninstall_key"], "Mozilla Firefox", "{v}");
        assert!(valid_uninstall_key(
            "{8D1A3E92-6A55-4E1B-9B8C-2E6E1A5C3F01}_is1"
        ));
        assert!(!valid_uninstall_key(r"..\Run") && !valid_uninstall_key("a\nb"));
        assert!(mdm_core::installed_name::is(
            v["display_name"].as_str().unwrap(),
            v["display_name_match"] == "prefix",
            "Mozilla Firefox (x64 en-US)"
        ));
    }
}
