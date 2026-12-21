// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Driver updates on staging (PLAN.md, "Driver updates from Windows Update"): the only place that
//! talks to the Microsoft Update Catalog.
//!
//! Each round:
//!
//! 1. **Discovery** (`drivers.discovery`): the hardware IDs Windows devices report
//!    (`pnp_devices`; only IDs leave the server, never device names or users) become lookups;
//!    each lookup due (`drivers.recheck_days`) is searched with this year added, then last year
//!    (the catalog only answers page 1, see `mdm_feeds::msucatalog`), and the detail page of each
//!    new driver found is read once and stored as a candidate. Metadata only: nothing is
//!    downloaded here.
//! 2. **Fetch**: drivers approved for installing whose file isn't kept yet are downloaded from
//!    the link the catalog's download dialog gives (Microsoft's download hosts only), checked
//!    against the SHA-256 and SHA-1 it publishes and the size limits (`drivers.cache_max_gb`,
//!    `drivers.cache_max_file_mb`), and stored in the content store. The server then puts them in
//!    the groups' Drivers policies. Signatures are checked on the device before installing
//!    (the cabinet and every `.cat` must be signed by Microsoft) and by Windows itself.
//!
//! Requests are spaced (`REQUEST_GAP`) and a lookup that fails is retried at the next recheck.

use crate::{Staging, ACTOR};
use chrono::{DateTime, Datelike, Utc};
use mdm_db::drivers as db;
use mdm_feeds::authenticode::Roots;
use mdm_feeds::{fetch, msucatalog, FeedClient, FeedConfig, FeedKind};
use serde_json::json;

/// Recorded on lookups the catalog answered with nothing while it answers nothing at all.
const NO_ANSWERS: &str = "the Microsoft Update Catalog gives no results at the moment, not even for a known driver: looked up again in the next round";
/// Pause between catalog requests (none for a lab catalog on loopback).
const REQUEST_GAP: std::time::Duration = std::time::Duration::from_secs(2);
/// Lookups per round, and detail pages read per lookup.
const LOOKUPS_PER_ROUND: i64 = 50;
const DETAILS_PER_LOOKUP: usize = 10;
/// Empty answers kept back until a search known to return results shows the catalog works (the
/// first of a round is checked at once).
const EMPTY_PER_CHECK: usize = 10;
/// Pages read for a search without a year (25 rows each).
const MORE_PAGES: u32 = 4;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DriverSummary {
    pub lookups: usize,
    pub found: usize,
    pub fetched: usize,
    pub errors: usize,
}

/// The catalog's address: `MDM_DRIVER_CATALOG_URL` (lab and tests) or Microsoft's.
fn catalog_url() -> String {
    std::env::var("MDM_DRIVER_CATALOG_URL")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| msucatalog::DEFAULT_BASE.into())
}

fn candidate(d: &msucatalog::Details) -> db::Candidate {
    db::Candidate {
        update_id: d.update_id.clone(),
        title: d.title.clone(),
        driver_class: d.driver_class.clone(),
        provider: d.provider.clone(),
        company: d.company.clone(),
        manufacturer: d.manufacturer.clone(),
        version: d.version.clone(),
        version_date: d.version_date,
        last_modified: d.last_modified,
        architectures: d.architectures.clone(),
        products: d.products.clone(),
        hardware_ids: d.hardware_ids.clone(),
        restart_behavior: d.restart_behavior.clone(),
        user_input: d.may_request_user_input,
        size: None,
    }
}

/// What a failed catalog request means for the rest of the round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// A page didn't look as the reader expects: the catalog's layout changed. Lookups stop and
    /// the console warns until a reader update; drivers already kept keep reaching devices, and
    /// drivers can be added by hand.
    PageChanged,
    /// Network, proxy, TLS or an error status: the catalog is unreachable for now.
    Unreachable,
    /// Only this item (a detail page or file the catalog no longer has, a hash or size problem).
    ThisItem,
}

impl Failure {
    pub fn of(e: &anyhow::Error) -> Failure {
        match e.downcast_ref::<mdm_feeds::FeedError>() {
            Some(mdm_feeds::FeedError::Parse(_)) => Failure::PageChanged,
            Some(mdm_feeds::FeedError::Status {
                status: 404 | 410, ..
            }) => Failure::ThisItem,
            Some(mdm_feeds::FeedError::Http(_) | mdm_feeds::FeedError::Status { .. }) => {
                Failure::Unreachable
            }
            _ => Failure::ThisItem,
        }
    }
}

impl Staging {
    pub(crate) async fn catalog(&self) -> anyhow::Result<FeedClient> {
        Ok(FeedClient::new(
            FeedKind::Unknown,
            FeedConfig {
                url: catalog_url(),
                egress: self.current_egress().await?,
                ..Default::default()
            },
        ))
    }

    /// Whether a search known to return results still reads as expected.
    async fn canary_ok(&self, c: &FeedClient) -> bool {
        self.pause(c).await;
        matches!(msucatalog::search(c, msucatalog::CANARY_QUERY).await, Ok(p) if !p.rows.is_empty())
    }

    async fn pause(&self, c: &FeedClient) {
        if c.lab_host().is_none() {
            tokio::time::sleep(REQUEST_GAP).await;
        }
    }

    /// One driver round: discovery (when on), fetching approved files (kept only when signed by
    /// Microsoft) and checking the signature of files kept before that check existed.
    pub async fn driver_round(&self, now: DateTime<Utc>) -> anyhow::Result<DriverSummary> {
        self.driver_round_with(now, &Roots::microsoft()).await
    }

    /// [`Staging::driver_round`] trusting `roots` for driver signatures (tests use their own).
    pub async fn driver_round_with(
        &self,
        now: DateTime<Utc>,
        roots: &Roots,
    ) -> anyhow::Result<DriverSummary> {
        let mut sum = DriverSummary::default();
        let values = mdm_db::settings::load(&self.pool, self.tenant_id).await?;
        // Drivers come from the organization's own WSUS server, which holds their approvals.
        if mdm_db::settings::own_wsus(&values) {
            return Ok(sum);
        }
        if values.int("drivers.cache_max_gb") == 0 && !values.bool("drivers.discovery") {
            return Ok(sum);
        }
        let c = self.catalog().await?;
        if values.bool("drivers.discovery") {
            self.discover(&c, now, values.int("drivers.recheck_days"), &mut sum)
                .await?;
        }
        if values.int("drivers.cache_max_gb") > 0 {
            self.fetch_approved(
                &c,
                values.int("drivers.cache_max_gb") << 30,
                values.int("drivers.cache_max_file_mb") << 20,
                roots,
                &mut sum,
            )
            .await?;
        }
        self.check_kept(roots, &mut sum).await?;
        Ok(sum)
    }

    async fn discover(
        &self,
        c: &FeedClient,
        now: DateTime<Utc>,
        recheck_days: i64,
        sum: &mut DriverSummary,
    ) -> anyhow::Result<()> {
        let fleet = db::fleet_hardware(&self.pool, self.tenant_id, None).await?;
        let mut ids: Vec<String> = db::lookup_ids(&fleet).into_keys().collect();
        if ids.is_empty() {
            // A remote staging machine holds no fleet: it searches the hardware IDs the server
            // sent in its work bundle (docs/design/network-edge-and-staging-sites.md, phase 2).
            ids = db::lookups(&self.pool, self.tenant_id)
                .await?
                .into_iter()
                .map(|l| l.hardware_id)
                .collect();
        } else {
            let mut conn = self.pool.acquire().await?;
            db::add_lookups(&mut conn, self.tenant_id, &ids).await?;
        }
        if ids.is_empty() {
            return Ok(());
        }
        let before = now - chrono::Duration::days(recheck_days.max(1));
        // The catalog sometimes answers "no results" to every search for a while (19 Dec 2026),
        // so an empty answer counts only once a search known to return results has worked.
        let (mut empty, mut checked_empty) = (Vec::new(), false);
        for l in
            db::due_lookups(&self.pool, self.tenant_id, before, &ids, LOOKUPS_PER_ROUND).await?
        {
            sum.lookups += 1;
            let result = self.lookup(c, &l.hardware_id, now.year()).await;
            if matches!(result, Ok(0)) {
                empty.push(l.hardware_id);
                if !checked_empty || empty.len() >= EMPTY_PER_CHECK {
                    checked_empty = true;
                    if !self.settle_empty(c, &mut empty, sum).await? {
                        break;
                    }
                }
                continue;
            }
            let mut conn = self.pool.acquire().await?;
            match result {
                Ok(n) => {
                    sum.found += n;
                    db::checked(&mut conn, self.tenant_id, &l.hardware_id, n as i32, None).await?;
                    db::catalog_ok(&mut conn, self.tenant_id).await?;
                }
                Err(e) => {
                    sum.errors += 1;
                    let msg = format!("{e:#}");
                    match Failure::of(&e) {
                        // This hardware ID only (e.g. a detail page gone): try it again at the
                        // next recheck.
                        Failure::ThisItem => {
                            tracing::warn!(hardware_id = %l.hardware_id, error = %msg, "driver lookup failed");
                            db::checked(&mut conn, self.tenant_id, &l.hardware_id, 0, Some(&msg))
                                .await?;
                        }
                        // The catalog's pages changed or it can't be reached: stop the round
                        // (no point asking for the rest), keep the lookup due. A page that
                        // looks changed is checked with a search known to work first, so one
                        // query the catalog answers oddly doesn't stop every lookup.
                        f if f == Failure::PageChanged && self.canary_ok(c).await => {
                            tracing::warn!(hardware_id = %l.hardware_id, error = %msg, "the catalog answered this lookup oddly; its pages still read fine");
                            db::checked(&mut conn, self.tenant_id, &l.hardware_id, 0, Some(&msg))
                                .await?;
                            db::catalog_ok(&mut conn, self.tenant_id).await?;
                        }
                        f => {
                            db::lookup_failed(&mut conn, self.tenant_id, &l.hardware_id, &msg)
                                .await?;
                            if f == Failure::PageChanged {
                                tracing::error!(error = %msg, "the Microsoft Update Catalog's pages changed: driver lookups stopped");
                                db::catalog_changed(&mut conn, self.tenant_id, &msg).await?;
                            } else {
                                tracing::warn!(error = %msg, "the Microsoft Update Catalog can't be reached: driver lookups wait for the next round");
                            }
                            break;
                        }
                    }
                }
            }
        }
        if !empty.is_empty() {
            self.settle_empty(c, &mut empty, sum).await?;
        }
        Ok(())
    }

    /// Record lookups the catalog answered with nothing: as checked while a search known to
    /// return results works, else they stay due and this returns `false` (no point in asking on).
    async fn settle_empty(
        &self,
        c: &FeedClient,
        empty: &mut Vec<String>,
        sum: &mut DriverSummary,
    ) -> anyhow::Result<bool> {
        let works = self.canary_ok(c).await;
        let mut conn = self.pool.acquire().await?;
        for id in empty.drain(..) {
            if works {
                db::checked(&mut conn, self.tenant_id, &id, 0, None).await?;
            } else {
                sum.errors += 1;
                db::lookup_failed(&mut conn, self.tenant_id, &id, NO_ANSWERS).await?;
            }
        }
        if works {
            db::catalog_ok(&mut conn, self.tenant_id).await?;
        } else {
            tracing::warn!("{NO_ANSWERS}");
        }
        Ok(works)
    }

    /// Search one hardware ID (this year, else last year, else without a year: hardware whose
    /// newest driver is older still gets its newest page-1 entries) and store new drivers'
    /// details. Returns how many drivers the search listed.
    async fn lookup(&self, c: &FeedClient, hardware_id: &str, year: i32) -> anyhow::Result<usize> {
        let mut page =
            msucatalog::search(c, &msucatalog::query_for(hardware_id, Some(year))).await?;
        for y in [Some(year - 1), None] {
            if !page.rows.is_empty() {
                break;
            }
            self.pause(c).await;
            page = msucatalog::search(c, &msucatalog::query_for(hardware_id, y)).await?;
            // Without a year the newest entries can be on any page: read a few more.
            if y.is_none() {
                let mut n = 1;
                while page.truncated() && n < MORE_PAGES {
                    self.pause(c).await;
                    let more =
                        msucatalog::search_page(c, &msucatalog::query_for(hardware_id, None), n)
                            .await?;
                    if more.rows.is_empty() {
                        break;
                    }
                    page.rows.extend(more.rows);
                    n += 1;
                }
            }
        }
        let mut rows: Vec<&msucatalog::SearchRow> = page
            .rows
            .iter()
            .filter(|r| r.classification.starts_with("Driver"))
            .filter(|r| !msucatalog::is_placeholder(&r.title))
            .collect();
        // Newest first by date, then version (the catalog also holds test submissions with
        // made-up high versions, so the date leads); their detail pages are read once.
        rows.sort_by(|a, b| {
            b.last_updated.cmp(&a.last_updated).then_with(|| {
                msucatalog::compare_driver_versions(
                    b.version.as_deref().unwrap_or("0"),
                    a.version.as_deref().unwrap_or("0"),
                )
            })
        });
        let mut read = 0;
        for r in &rows {
            if db::known(&self.pool, self.tenant_id, &r.update_id).await? {
                continue;
            }
            if read >= DETAILS_PER_LOOKUP {
                break;
            }
            read += 1;
            self.pause(c).await;
            let d = msucatalog::details(c, &r.update_id).await?;
            let mut cand = candidate(&d);
            cand.size = r.size.map(|s| s as i64);
            let mut conn = self.pool.acquire().await?;
            db::upsert(&mut conn, self.tenant_id, &cand, hardware_id).await?;
        }
        self.pause(c).await;
        Ok(rows.len())
    }

    /// Download approved drivers' files into the content store, within the limits.
    async fn fetch_approved(
        &self,
        c: &FeedClient,
        max_total: i64,
        max_file: i64,
        roots: &Roots,
        sum: &mut DriverSummary,
    ) -> anyhow::Result<()> {
        for d in db::to_fetch(&self.pool, self.tenant_id).await? {
            let r = self.fetch_one(c, &d, max_total, max_file, roots).await;
            let mut conn = self.pool.acquire().await?;
            match r {
                Ok(()) => sum.fetched += 1,
                Err(e) => {
                    sum.errors += 1;
                    let msg = format!("{e:#}");
                    tracing::warn!(update_id = %d.update_id, error = %msg, "driver download failed");
                    db::set_fetch_error(&mut conn, self.tenant_id, &d.update_id, &msg).await?;
                    match Failure::of(&e) {
                        Failure::ThisItem => {}
                        Failure::PageChanged => {
                            db::catalog_changed(&mut conn, self.tenant_id, &msg).await?;
                            break;
                        }
                        Failure::Unreachable => break,
                    }
                }
            }
        }
        Ok(())
    }

    async fn fetch_one(
        &self,
        c: &FeedClient,
        d: &db::DriverUpdate,
        max_total: i64,
        max_file: i64,
        roots: &Roots,
    ) -> anyhow::Result<()> {
        let files = msucatalog::download_files(c, &d.update_id).await?;
        let [f] = files.as_slice() else {
            anyhow::bail!(
                "the catalog lists {} files for this driver, expected one",
                files.len()
            );
        };
        if !f.file_name.to_ascii_lowercase().ends_with(".cab") {
            anyhow::bail!("the catalog's file is not a .cab: {}", f.file_name);
        }
        let used = db::cache_bytes(&self.pool, self.tenant_id).await?;
        let limit = (max_total - used).min(max_file).max(0) as u64;
        let limit = limit.min(self.max_bytes);
        let spooled = fetch::download_to(c, &f.url, limit, self.store.tmp_path()?)
            .await
            .map_err(|e| match e {
                mdm_feeds::FeedError::TooLarge(_) => anyhow::anyhow!(
                    "larger than the space left for driver files ({} MB; Settings: Driver updates)",
                    limit >> 20
                ),
                e => e.into(),
            })?;
        if let Some(sha256) = &f.sha256 {
            if spooled.digest("sha256") != Some(sha256.as_str()) {
                anyhow::bail!("SHA-256 doesn't match the catalog's");
            }
        }
        if let Some(sha1) = &f.sha1 {
            if spooled.digest("sha1") != Some(sha1.as_str()) {
                anyhow::bail!("SHA-1 doesn't match the catalog's");
            }
        }
        if f.sha256.is_none() && f.sha1.is_none() {
            anyhow::bail!("the catalog gives no hash for the file");
        }
        // Kept only when signed by Microsoft (spec approved 2 Dec 2026); the file is read in pieces.
        let verified = check_file(spooled.path().to_path_buf(), roots.clone())
            .await
            .map_err(|e| anyhow::anyhow!("driver file refused: {e}"))?;
        let size = spooled.size as i64;
        let known = match spooled.digest("sha256") {
            Some(sha) => {
                self.store.exists(sha).await
                    || mdm_db::apps::blob(&self.pool, self.tenant_id, sha)
                        .await?
                        .is_some()
            }
            None => true,
        };
        let pass_through = !known && self.pass_through_active(None).await?;
        let stored = self
            .store
            .adopt(&spooled.keep(), self.max_bytes)
            .await
            .map_err(|e| anyhow::anyhow!("content store: {e}"))?;
        let mut tx = self.pool.begin().await?;
        let name = f.file_name.chars().take(200).collect::<String>();
        if pass_through {
            mdm_db::pass_through::register_upstream(
                &mut tx,
                self.tenant_id,
                &stored.sha256,
                size,
                "application/vnd.ms-cab-compressed",
                Some(&name),
                "driver",
                &f.url,
                None,
                ACTOR,
            )
            .await?;
        } else {
            mdm_db::apps::register_blob(
                &mut tx,
                self.tenant_id,
                &stored.sha256,
                size,
                "application/vnd.ms-cab-compressed",
                Some(&name),
                ACTOR,
            )
            .await?;
        }
        db::set_file(
            &mut tx,
            self.tenant_id,
            &d.update_id,
            &f.url,
            f.sha1.as_deref(),
            &stored.sha256,
            size,
        )
        .await?;
        db::set_signature(
            &mut tx,
            self.tenant_id,
            &d.update_id,
            Ok((&verified.signer, verified.signed_at)),
        )
        .await?;
        mdm_db::audit::append(
            &mut tx,
            self.tenant_id,
            ACTOR,
            "content.upload",
            &format!("content:{}", stored.sha256),
            json!({"size": size, "driver": d.update_id, "title": d.title, "version": d.version,
                   "signer": verified.signer, "signed_at": verified.signed_at, "pass_through": pass_through}),
        )
        .await?;
        tx.commit().await?;
        if pass_through {
            self.store.remove(&stored.sha256).await?;
        }
        Ok(())
    }

    /// Check the signature of kept files the server hasn't checked (drivers kept before the check
    /// existed): failures are marked, not removed, so an admin can roll the driver back (owner,
    /// 2 Dec 2026).
    async fn check_kept(&self, roots: &Roots, sum: &mut DriverSummary) -> anyhow::Result<()> {
        for d in db::unchecked_files(&self.pool, self.tenant_id).await? {
            let Some(sha) = d.file_sha256.as_deref() else {
                continue;
            };
            let Some(path) = self.store.path(sha) else {
                continue;
            };
            let r = check_file(path, roots.clone()).await;
            let mut conn = self.pool.acquire().await?;
            match &r {
                Ok(v) => {
                    db::set_signature(
                        &mut conn,
                        self.tenant_id,
                        &d.update_id,
                        Ok((&v.signer, v.signed_at)),
                    )
                    .await?
                }
                Err(e) => {
                    sum.errors += 1;
                    let msg = e.to_string();
                    tracing::warn!(update_id = %d.update_id, error = %msg, "a kept driver file fails the signature check");
                    db::set_signature(&mut conn, self.tenant_id, &d.update_id, Err(&msg)).await?;
                    mdm_db::audit::append(
                        &mut conn,
                        self.tenant_id,
                        ACTOR,
                        "driver.signature_failed",
                        &format!("driver:{}", d.update_id),
                        json!({"title": d.title, "sha256": sha, "reason": msg}),
                    )
                    .await?;
                }
            }
        }
        Ok(())
    }
}

/// The signature check on a blocking thread (it reads the whole file).
async fn check_file(
    path: std::path::PathBuf,
    roots: Roots,
) -> Result<mdm_feeds::authenticode::Verified, mdm_feeds::authenticode::SigError> {
    tokio::task::spawn_blocking(move || {
        mdm_feeds::authenticode::verify_cab_file(&path, &roots, Utc::now())
    })
    .await
    .unwrap_or_else(|e| {
        Err(mdm_feeds::authenticode::SigError::Unreadable(format!(
            "check stopped: {e}"
        )))
    })
}
