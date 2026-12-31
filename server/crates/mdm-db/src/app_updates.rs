// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Upstream app updates: feeds, tracked apps, versions in quarantine, per-group rules and the
//! rollout history (PLAN.md, "Upstream updates: quarantine, then automatic or manual
//! approval"). Staging writes feeds' versions; `mdm-api` approves and rolls out.

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

// ---------- feeds ----------

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Feed {
    pub id: Uuid,
    pub name: String,
    pub kind: String,
    pub url: String,
    pub options: Value,
    #[serde(skip)]
    pub credential_enc: Option<String>,
    #[serde(skip)]
    pub credential_prev_enc: Option<String>,
    pub has_credential: bool,
    pub poll_minutes: i32,
    pub trust_dates: bool,
    pub enabled: bool,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    /// `public` or `private` as set by an admin; `None` = worked out from the feed (malware scan:
    /// what may be sent to VirusTotal).
    pub visibility: Option<String>,
    /// Place in the admin's order of feeds of one platform, from 1; `None` = not placed.
    #[serde(skip)]
    pub position: Option<i32>,
}

const FEED_COLS: &str = "id, name, kind, url, options, credential_enc, credential_prev_enc,
    credential_enc IS NOT NULL AS has_credential, poll_minutes, trust_dates, enabled, created_by, created_at,
    visibility, \"position\"";

pub struct NewFeed<'a> {
    pub name: &'a str,
    pub kind: &'a str,
    pub url: &'a str,
    pub options: &'a Value,
    pub credential_enc: Option<&'a str>,
    pub poll_minutes: i32,
    pub trust_dates: bool,
}

pub async fn create_feed(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    f: &NewFeed<'_>,
    actor: &str,
) -> sqlx::Result<Feed> {
    sqlx::query_as(&format!(
        "INSERT INTO app_feeds (id, tenant_id, name, kind, url, options, credential_enc, poll_minutes, trust_dates, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING {FEED_COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(f.name)
    .bind(f.kind)
    .bind(f.url)
    .bind(f.options)
    .bind(f.credential_enc)
    .bind(f.poll_minutes)
    .bind(f.trust_dates)
    .bind(actor)
    .fetch_one(conn)
    .await
}

/// Change a feed. `credential_enc`: `Some(Some(x))` sets a new credential and keeps the old one
/// as previous; `Some(None)` removes both.
#[allow(clippy::too_many_arguments)]
pub async fn update_feed(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    url: Option<&str>,
    options: Option<&Value>,
    credential_enc: Option<Option<&str>>,
    poll_minutes: Option<i32>,
    trust_dates: Option<bool>,
    enabled: Option<bool>,
) -> sqlx::Result<Option<Feed>> {
    let (set_cred, cred) = match credential_enc {
        None => (false, None),
        Some(c) => (true, c),
    };
    sqlx::query_as(&format!(
        "UPDATE app_feeds SET
            url = COALESCE($3, url),
            options = COALESCE($4, options),
            credential_prev_enc = CASE WHEN $5 THEN (CASE WHEN $6::text IS NULL THEN NULL ELSE credential_enc END) ELSE credential_prev_enc END,
            credential_enc = CASE WHEN $5 THEN $6 ELSE credential_enc END,
            poll_minutes = COALESCE($7, poll_minutes),
            trust_dates = COALESCE($8, trust_dates),
            enabled = COALESCE($9, enabled)
          WHERE tenant_id = $1 AND id = $2 RETURNING {FEED_COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(url)
    .bind(options)
    .bind(set_cred)
    .bind(cred)
    .bind(poll_minutes)
    .bind(trust_dates)
    .bind(enabled)
    .fetch_optional(conn)
    .await
}

pub async fn feeds(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Feed>> {
    sqlx::query_as(&format!(
        "SELECT {FEED_COLS} FROM app_feeds WHERE tenant_id = $1 ORDER BY name"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Set the order of feeds: of the feeds in `all` (one platform's), those in `first` get the places
/// 1, 2, …; the others lose theirs.
pub async fn set_feed_order(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    all: &[Uuid],
    first: &[Uuid],
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE app_feeds SET \"position\" = array_position($3::uuid[], id)
          WHERE tenant_id = $1 AND id = ANY($2)",
    )
    .bind(tenant_id)
    .bind(all)
    .bind(first)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn feed(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<Option<Feed>> {
    sqlx::query_as(&format!(
        "SELECT {FEED_COLS} FROM app_feeds WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(pool)
    .await
}

// ---------- tracked apps ----------

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Source {
    pub id: Uuid,
    pub feed_id: Uuid,
    pub feed_name: String,
    pub feed_kind: String,
    pub feed_url: String,
    pub package_id: String,
    /// Which line of the package this is ("x86", "14.44-x64"); empty: the package as a whole.
    pub variant: String,
    pub app_id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub icon_sha256: Option<String>,
    pub icon_url: Option<String>,
    /// When the icon was last fetched from `icon_url`.
    pub icon_checked_at: Option<DateTime<Utc>>,
    pub details_synced_at: Option<DateTime<Utc>>,
    pub sync_details: bool,
    /// The rule in force: the app's own, or the setting `updates.approval`.
    pub approval: String,
    /// It follows the setting: a change there reaches it ([`follow_approval`]).
    pub approval_follows: bool,
    pub history_min_approvals: i32,
    pub quarantine_days: i32,
    pub min_watch_hours: i32,
    pub include_prerelease: bool,
    pub prefs: Value,
    pub keep_versions: i32,
    /// Approved versions kept besides the current one; `None` = the server setting.
    pub keep_previous_approved: Option<i32>,
    pub baseline_done: bool,
    pub halted_reason: Option<String>,
    pub halted_at: Option<DateTime<Utc>>,
    pub last_poll_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub trust_dates: bool,
    pub created_at: DateTime<Utc>,
    /// Newest approved version.
    pub approved_version: Option<String>,
    /// Malware scan mode for this app (`off`, `warn`, `block`); `None` = the setting `scan.mode`.
    pub scan_mode: Option<String>,
    /// Versions waiting: quarantined, ready or needing review.
    pub pending: i64,
    /// When an admin stopped tracking the app ([`untrack`]); such rows come only from
    /// [`all_sources`] and [`any_source`].
    pub untracked_at: Option<DateTime<Utc>>,
    pub untracked_by: Option<String>,
    /// Track what the app needs without asking (docs/design/app-dependencies.md).
    pub track_dependencies: bool,
    /// Package IDs an admin marked "Not needed" for this app.
    pub ignored_dependencies: Vec<String>,
    /// The app that brought this one in as a dependency.
    pub dependency_of: Option<Uuid>,
    /// The version in use (the newest approved one, else the newest) is a zip file or a single
    /// program, without an installer.
    pub portable: bool,
    /// The version in use is an MSIX or APPX package. Like `portable`, it can only be added to
    /// install (`app_discovery::check_mode`).
    pub msix: bool,
    /// Why the newest version still waiting has no package: its download keeps failing (the feed's
    /// link answers 404, the file changed), so nothing can be approved until it downloads.
    /// Staging tries again every hour; `None` once a version has its package.
    pub download_error: Option<String>,
}

const SRC_SELECT: &str = concat!(
    "SELECT s.id, s.feed_id, f.name AS feed_name, f.kind AS feed_kind, f.url AS feed_url, s.package_id, s.variant, s.app_id,
    a.name, a.description, ",
    crate::package_icons::app_icon_sql!(),
    " AS icon_sha256, a.icon_url, a.icon_checked_at, a.details_synced_at, s.sync_details, s.approval, s.approval_follows, s.history_min_approvals, s.quarantine_days, s.min_watch_hours, s.include_prerelease, s.prefs, s.keep_versions, s.keep_previous_approved,
    s.baseline_done, s.halted_reason, s.halted_at, s.last_poll_at, s.last_error, f.trust_dates, s.created_at,
    (SELECT v.version FROM app_upstream_versions v WHERE v.tenant_id = s.tenant_id AND v.source_id = s.id
       AND v.status = 'approved' ORDER BY v.approved_at DESC LIMIT 1) AS approved_version,
    s.scan_mode, s.untracked_at, s.untracked_by, s.track_dependencies, s.ignored_dependencies, s.dependency_of,
    (SELECT COUNT(*) FROM app_upstream_versions v WHERE v.tenant_id = s.tenant_id AND v.source_id = s.id
       AND v.status IN ('quarantined', 'ready', 'needs_review')) AS pending,
    COALESCE((SELECT v.setting ? 'folder' AND v.setting ? 'kind' FROM app_upstream_versions v
       WHERE v.tenant_id = s.tenant_id AND v.source_id = s.id AND jsonb_typeof(v.setting) = 'object'
         AND v.status IN ('quarantined', 'ready', 'needs_review', 'approved')
       ORDER BY v.status = 'approved' DESC, v.approved_at DESC NULLS LAST, v.first_seen_at DESC LIMIT 1), false) AS portable,
    COALESCE((SELECT v.setting ? 'package_family_name' FROM app_upstream_versions v
       WHERE v.tenant_id = s.tenant_id AND v.source_id = s.id AND jsonb_typeof(v.setting) = 'object'
         AND v.status IN ('quarantined', 'ready', 'needs_review', 'approved')
       ORDER BY v.status = 'approved' DESC, v.approved_at DESC NULLS LAST, v.first_seen_at DESC LIMIT 1), false) AS msix,
    (SELECT v.convert_error FROM app_upstream_versions v
       WHERE v.tenant_id = s.tenant_id AND v.source_id = s.id
         AND v.status IN ('quarantined', 'ready', 'needs_review') AND v.setting IS NULL
       ORDER BY v.first_seen_at DESC LIMIT 1) AS download_error
    FROM app_sources s JOIN app_feeds f ON f.tenant_id = s.tenant_id AND f.id = s.feed_id
    JOIN apps a ON a.tenant_id = s.tenant_id AND a.id = s.app_id"
);

pub struct NewSource<'a> {
    pub feed_id: Uuid,
    pub package_id: &'a str,
    pub variant: &'a str,
    pub app_id: Uuid,
    pub approval: &'a str,
    pub approval_follows: bool,
    pub quarantine_days: i32,
    pub min_watch_hours: i32,
    pub include_prerelease: bool,
    pub prefs: &'a Value,
}

pub async fn create_source(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    s: &NewSource<'_>,
    actor: &str,
) -> sqlx::Result<Uuid> {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO app_sources (id, tenant_id, feed_id, package_id, app_id, approval, quarantine_days,
            min_watch_hours, include_prerelease, prefs, created_by, variant, approval_follows)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(s.feed_id)
    .bind(s.package_id)
    .bind(s.app_id)
    .bind(s.approval)
    .bind(s.quarantine_days)
    .bind(s.min_watch_hours)
    .bind(s.include_prerelease)
    .bind(s.prefs)
    .bind(actor)
    .bind(s.variant)
    .bind(s.approval_follows)
    .execute(conn)
    .await?;
    Ok(id)
}

/// Why the nightly cleanup retired a version of an app nobody tracks any more; tracking the app
/// again forgets such versions, so the feed can offer them as new.
pub const UNTRACKED: &str = "the app is no longer tracked";

/// What [`untrack`] did besides stopping the polls.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Untracked {
    /// Versions still in quarantine, ready or in review, forgotten.
    pub dropped_versions: u64,
    /// Policies the app was waiting to go into.
    pub cancelled_policy_adds: u64,
    /// Application template entries that were waiting for a first approval.
    pub cancelled_template_items: u64,
    /// Installed apps that were linked to it.
    pub removed_links: u64,
}

/// Stop tracking an app (docs/design/app-lifecycle-and-internal-app-store.md, "Untracking"). The
/// row, the decided versions, the group rules and the rollout history stay. `None` when it isn't
/// tracked.
pub async fn untrack(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    actor: &str,
) -> sqlx::Result<Option<Untracked>> {
    // The engine holds this lock while it approves and rolls out, so neither happens half way.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('mdm.app_updates'))")
        .execute(&mut *conn)
        .await?;
    let r = sqlx::query(
        "UPDATE app_sources SET untracked_at = now(), untracked_by = $3
          WHERE tenant_id = $1 AND id = $2 AND untracked_at IS NULL",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(actor)
    .execute(&mut *conn)
    .await?;
    if r.rows_affected() == 0 {
        return Ok(None);
    }
    let mut done = [0u64; 4];
    for (n, q) in done.iter_mut().zip([
        "DELETE FROM app_upstream_versions WHERE tenant_id = $1 AND source_id = $2
            AND status IN ('quarantined', 'ready', 'needs_review')",
        "DELETE FROM app_policy_adds WHERE tenant_id = $1 AND source_id = $2 AND status = 'waiting'",
        "DELETE FROM app_template_items WHERE tenant_id = $1 AND source_id = $2 AND status = 'waiting'",
        "DELETE FROM app_inventory_links WHERE tenant_id = $1 AND source_id = $2",
    ]) {
        *n = sqlx::query(q)
            .bind(tenant_id)
            .bind(id)
            .execute(&mut *conn)
            .await?
            .rows_affected();
    }
    Ok(Some(Untracked {
        dropped_versions: done[0],
        cancelled_policy_adds: done[1],
        cancelled_template_items: done[2],
        removed_links: done[3],
    }))
}

/// Track an untracked app again with new choices, if `app_id` has one. The next poll records the
/// newest version as a baseline, so it waits out the quarantine like any other; a halt, rejected
/// versions and group rules from before still count.
pub async fn track_again(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    s: &NewSource<'_>,
) -> sqlx::Result<Option<Uuid>> {
    let id: Option<Uuid> = sqlx::query_scalar(
        "UPDATE app_sources SET untracked_at = NULL, untracked_by = NULL, package_id = $4, approval = $5,
            quarantine_days = $6, min_watch_hours = $7, include_prerelease = $8, prefs = $9, approval_follows = $10,
            baseline_done = false, last_poll_at = NULL, last_error = NULL, next_poll_at = NULL
          WHERE tenant_id = $1 AND app_id = $2 AND feed_id = $3 AND untracked_at IS NOT NULL
          RETURNING id",
    )
    .bind(tenant_id)
    .bind(s.app_id)
    .bind(s.feed_id)
    .bind(s.package_id)
    .bind(s.approval)
    .bind(s.quarantine_days)
    .bind(s.min_watch_hours)
    .bind(s.include_prerelease)
    .bind(s.prefs)
    .bind(s.approval_follows)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(id) = id {
        // Versions a poll under way stored after the app was untracked, and those the cleanup
        // retired only because nobody tracked it.
        sqlx::query(
            "DELETE FROM app_upstream_versions WHERE tenant_id = $1 AND source_id = $2
                AND (status IN ('quarantined', 'ready', 'needs_review')
                     OR (status = 'retired' AND status_reason = $3))",
        )
        .bind(tenant_id)
        .bind(id)
        .bind(UNTRACKED)
        .execute(conn)
        .await?;
    }
    Ok(id)
}

/// Before [`update_source`] stores a new `prefs.installer`: when it differs from the one kept,
/// drop the package of every winget version still in quarantine or ready, so that none can be
/// approved with the old installer, and make the app due so staging converts them again.
/// Approved versions keep the file they were approved with.
pub async fn installer_changed(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    installer: Option<&str>,
) -> sqlx::Result<bool> {
    let changed = sqlx::query(
        "UPDATE app_sources s SET last_poll_at = NULL, next_poll_at = NULL
           FROM app_feeds f
          WHERE s.tenant_id = $1 AND s.id = $2 AND f.tenant_id = s.tenant_id AND f.id = s.feed_id
            AND f.kind LIKE 'winget%' AND COALESCE(s.prefs->>'installer', 'msi') <> COALESCE($3, 'msi')",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(installer)
    .execute(&mut *conn)
    .await?
    .rows_affected()
        == 1;
    if changed {
        sqlx::query(
            "UPDATE app_upstream_versions
                SET converted_at = NULL, convert_error = NULL, setting = NULL, sha256 = NULL, size = NULL
              WHERE tenant_id = $1 AND source_id = $2 AND status IN ('quarantined', 'ready')",
        )
        .bind(tenant_id)
        .bind(id)
        .execute(conn)
        .await?;
    }
    Ok(changed)
}

/// Before a container image's `prefs.platform` changes (docs/design/helm-and-container-updates.md,
/// "Containers"): versions still in quarantine or ready lose the archive of the old platform, or
/// get one for the first time, when staging converts them again. Approved versions keep theirs.
pub async fn platform_changed(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    platform: Option<&str>,
) -> sqlx::Result<bool> {
    let changed = sqlx::query(
        "UPDATE app_sources s SET last_poll_at = NULL, next_poll_at = NULL
           FROM app_feeds f
          WHERE s.tenant_id = $1 AND s.id = $2 AND f.tenant_id = s.tenant_id AND f.id = s.feed_id
            AND f.kind = 'oci' AND (s.prefs->>'platform') IS DISTINCT FROM $3",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(platform)
    .execute(&mut *conn)
    .await?
    .rows_affected()
        == 1;
    if changed {
        sqlx::query(
            "UPDATE app_upstream_versions
                SET converted_at = NULL, convert_error = NULL, setting = NULL, sha256 = NULL, size = NULL
              WHERE tenant_id = $1 AND source_id = $2 AND status IN ('quarantined', 'ready')",
        )
        .bind(tenant_id)
        .bind(id)
        .execute(conn)
        .await?;
    }
    Ok(changed)
}

/// Keep a tracked app portable although its package now has an installer as well: stored as the
/// admin's choice `prefs.installer`, which wins. `false` when a choice was made already.
pub async fn keep_portable(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<bool> {
    let r = sqlx::query(
        "UPDATE app_sources SET prefs = prefs || '{\"installer\": \"portable\"}'
          WHERE tenant_id = $1 AND id = $2 AND NOT prefs ? 'installer'",
    )
    .bind(tenant_id)
    .bind(id)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

#[allow(clippy::too_many_arguments)]
pub async fn update_source(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    approval: Option<&str>,
    quarantine_days: Option<i32>,
    min_watch_hours: Option<i32>,
    include_prerelease: Option<bool>,
    prefs: Option<&Value>,
    clear_halt: bool,
) -> sqlx::Result<bool> {
    let r = sqlx::query(
        "UPDATE app_sources SET approval = COALESCE($3, approval), quarantine_days = COALESCE($4, quarantine_days),
            min_watch_hours = COALESCE($5, min_watch_hours), include_prerelease = COALESCE($6, include_prerelease),
            prefs = COALESCE($7, prefs),
            halted_reason = CASE WHEN $8 THEN NULL ELSE halted_reason END,
            halted_at = CASE WHEN $8 THEN NULL ELSE halted_at END
          WHERE tenant_id = $1 AND id = $2 AND untracked_at IS NULL",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(approval)
    .bind(quarantine_days)
    .bind(min_watch_hours)
    .bind(include_prerelease)
    .bind(prefs)
    .bind(clear_halt)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Whether an app follows the setting `updates.approval`.
pub async fn set_approval_follows(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    follows: bool,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE app_sources SET approval_follows = $3 WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_id)
        .bind(id)
        .bind(follows)
        .execute(conn)
        .await?;
    Ok(())
}

/// Give every app that follows the setting its present value. Returns how many changed.
pub async fn follow_approval(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    approval: &str,
) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "UPDATE app_sources SET approval = $2
          WHERE tenant_id = $1 AND approval_follows AND approval <> $2",
    )
    .bind(tenant_id)
    .bind(approval)
    .execute(conn)
    .await?
    .rows_affected())
}

/// Let these tracked apps follow the setting from now on. Returns the ones that didn't yet.
/// Packages tracked only as drivers keep their own rule: they are approved as drivers. So do Helm
/// charts and container images, which follow it only when an admin chooses that for one of them.
pub async fn start_following(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    ids: &[Uuid],
    approval: &str,
) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar(
        "UPDATE app_sources SET approval = $3, approval_follows = true
          WHERE tenant_id = $1 AND id = ANY($2) AND NOT approval_follows
            AND untracked_at IS NULL AND prefs->'driver' IS DISTINCT FROM 'true'::jsonb
            AND NOT EXISTS (SELECT 1 FROM app_feeds f
                             WHERE f.id = app_sources.feed_id AND f.kind IN ('helm', 'oci'))
          RETURNING id",
    )
    .bind(tenant_id)
    .bind(ids)
    .bind(approval)
    .fetch_all(conn)
    .await
}

/// How many approved versions this app keeps besides the current one (`None` = the server
/// setting `updates.keep_previous_approved`).
pub async fn set_keep_previous_approved(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    keep: Option<i32>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE app_sources SET keep_previous_approved = $3 WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(keep)
    .execute(conn)
    .await?;
    Ok(())
}

/// A tracked app's own malware scan mode (`None` = the setting `scan.mode`).
pub async fn set_scan_mode(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    mode: Option<&str>,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE app_sources SET scan_mode = $3 WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_id)
        .bind(id)
        .bind(mode)
        .execute(conn)
        .await?;
    Ok(())
}

/// A feed's visibility for the malware scan (`None` = worked out from the feed).
pub async fn set_feed_visibility(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    visibility: Option<&str>,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE app_feeds SET visibility = $3 WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_id)
        .bind(id)
        .bind(visibility)
        .execute(conn)
        .await?;
    Ok(())
}

pub async fn sources(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Source>> {
    sqlx::query_as(&format!(
        "{SRC_SELECT} WHERE s.tenant_id = $1 AND s.untracked_at IS NULL ORDER BY a.name"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Every source, untracked ones included: for what an app is (block list entries, the catalog),
/// never for what the server does with it.
pub async fn all_sources(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Source>> {
    sqlx::query_as(&format!(
        "{SRC_SELECT} WHERE s.tenant_id = $1 ORDER BY a.name"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn source(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<Option<Source>> {
    Ok(any_source(pool, tenant_id, id)
        .await?
        .filter(|s| s.untracked_at.is_none()))
}

/// One source, untracked or not.
pub async fn any_source(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<Option<Source>> {
    sqlx::query_as(&format!(
        "{SRC_SELECT} WHERE s.tenant_id = $1 AND s.id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(pool)
    .await
}

pub async fn source_by_app(
    pool: &PgPool,
    tenant_id: Uuid,
    app_id: Uuid,
) -> sqlx::Result<Option<Source>> {
    sqlx::query_as(&format!(
        "{SRC_SELECT} WHERE s.tenant_id = $1 AND s.app_id = $2 AND s.untracked_at IS NULL"
    ))
    .bind(tenant_id)
    .bind(app_id)
    .fetch_optional(pool)
    .await
}

/// Tracked apps whose feed is enabled and due for a poll: never polled, past the wait a feed
/// asked for (`next_poll_at`, see [`mark_polled`]), or, without such a wait, past the feed's
/// `poll_minutes`.
pub async fn due_sources(
    pool: &PgPool,
    tenant_id: Uuid,
    now: DateTime<Utc>,
) -> sqlx::Result<Vec<Source>> {
    sqlx::query_as(&format!(
        "{SRC_SELECT} WHERE s.tenant_id = $1 AND s.untracked_at IS NULL AND f.enabled
           AND (s.last_poll_at IS NULL
                OR (s.next_poll_at IS NOT NULL AND s.next_poll_at <= $2)
                OR (s.next_poll_at IS NULL AND s.last_poll_at + make_interval(mins => f.poll_minutes) <= $2))
         ORDER BY s.last_poll_at NULLS FIRST"
    ))
    .bind(tenant_id)
    .bind(now)
    .fetch_all(pool)
    .await
}

/// Shortest wait a feed can ask for before the next check, so a feed answering
/// `Retry-After: 0` can't make staging poll it on every tick. Below GitHub's usual wait without
/// a token (52 s), so that wait is kept as asked.
pub const RETRY_MIN_SECS: i64 = 30;

/// Record a poll. `retry_after` is the wait in seconds a rate-limited feed asked for: the app is
/// then checked again after that wait, bounded to at least [`RETRY_MIN_SECS`] and at most the
/// feed's `poll_minutes` (a feed can't pause an app for longer than its normal schedule).
/// `None` clears it, so the app goes back to its schedule.
pub async fn mark_polled(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    now: DateTime<Utc>,
    error: Option<&str>,
    baseline_done: bool,
    retry_after: Option<u64>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE app_sources s SET last_poll_at = $3, last_error = $4, baseline_done = s.baseline_done OR $5,
            next_poll_at = CASE WHEN $6::bigint IS NULL THEN NULL
                ELSE $3 + make_interval(secs => LEAST(GREATEST($6::bigint, $7::bigint),
                                                      f.poll_minutes::bigint * 60)::double precision) END
          FROM app_feeds f
          WHERE s.tenant_id = $1 AND s.id = $2 AND f.tenant_id = s.tenant_id AND f.id = s.feed_id",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(now)
    .bind(error)
    .bind(baseline_done)
    .bind(retry_after.map(|s| s.min(i64::MAX as u64) as i64))
    .bind(RETRY_MIN_SECS)
    .execute(conn)
    .await?;
    Ok(())
}

/// Approval history of a tracked app: versions approved by a person (not by a rule), and
/// versions rejected or withdrawn (pulled upstream) or approved and later pulled.
pub async fn history(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    source_id: Uuid,
) -> sqlx::Result<(i64, i64)> {
    sqlx::query_as(
        "SELECT
            COUNT(*) FILTER (WHERE status = 'approved' AND approved_by NOT LIKE 'system:%'),
            COUNT(*) FILTER (WHERE status IN ('rejected', 'withdrawn') OR (status = 'approved' AND NOT listed))
           FROM app_upstream_versions WHERE tenant_id = $1 AND source_id = $2",
    )
    .bind(tenant_id)
    .bind(source_id)
    .fetch_one(conn)
    .await
}

pub async fn set_history_min(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    n: i32,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE app_sources SET history_min_approvals = $3 WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(n)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn halt(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    reason: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE app_sources SET halted_reason = $3, halted_at = now() WHERE tenant_id = $1 AND id = $2 AND halted_reason IS NULL",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(reason)
    .execute(conn)
    .await?;
    Ok(())
}

// ---------- upstream versions ----------

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Upstream {
    pub source_id: Uuid,
    pub version: String,
    pub published_at: Option<DateTime<Utc>>,
    pub first_seen_at: DateTime<Utc>,
    pub baseline: bool,
    pub listed: bool,
    pub moderated_ok: Option<bool>,
    pub prerelease: bool,
    pub last_checked_at: DateTime<Utc>,
    pub status: String,
    pub status_reason: Option<String>,
    pub ready_at: Option<DateTime<Utc>>,
    pub converted_at: Option<DateTime<Utc>>,
    pub convert_error: Option<String>,
    pub review: Value,
    pub resolved: Option<Value>,
    pub setting: Option<Value>,
    pub sha256: Option<String>,
    pub size: Option<i64>,
    pub approved_by: Option<String>,
    pub approved_at: Option<DateTime<Utc>>,
    pub approval_rule: Option<String>,
}

const UP_COLS: &str = "source_id, version, published_at, first_seen_at, baseline, listed, moderated_ok, prerelease,
    last_checked_at, status, status_reason, ready_at, converted_at, convert_error, review, resolved, setting,
    sha256, size, approved_by, approved_at, approval_rule";

pub async fn upstream_versions(
    pool: &PgPool,
    tenant_id: Uuid,
    source_id: Uuid,
) -> sqlx::Result<Vec<Upstream>> {
    sqlx::query_as(&format!(
        "SELECT {UP_COLS} FROM app_upstream_versions WHERE tenant_id = $1 AND source_id = $2 ORDER BY first_seen_at DESC, version DESC"
    ))
    .bind(tenant_id)
    .bind(source_id)
    .fetch_all(pool)
    .await
}

pub async fn upstream(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    source_id: Uuid,
    version: &str,
) -> sqlx::Result<Option<Upstream>> {
    sqlx::query_as(&format!(
        "SELECT {UP_COLS} FROM app_upstream_versions WHERE tenant_id = $1 AND source_id = $2 AND version = $3 FOR UPDATE"
    ))
    .bind(tenant_id)
    .bind(source_id)
    .bind(version)
    .fetch_optional(conn)
    .await
}

/// Record a version seen on the feed (first sight only; later polls call [`seen_again`]).
#[allow(clippy::too_many_arguments)]
pub async fn insert_seen(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    source_id: Uuid,
    version: &str,
    published_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    baseline: bool,
    listed: bool,
    moderated_ok: Option<bool>,
    prerelease: bool,
) -> sqlx::Result<bool> {
    let r = sqlx::query(
        "INSERT INTO app_upstream_versions (tenant_id, source_id, version, published_at, first_seen_at, baseline,
            listed, moderated_ok, prerelease, last_checked_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $5) ON CONFLICT DO NOTHING",
    )
    .bind(tenant_id)
    .bind(source_id)
    .bind(version)
    .bind(published_at)
    .bind(now)
    .bind(baseline)
    .bind(listed)
    .bind(moderated_ok)
    .bind(prerelease)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Refresh what the feed says about a known version. Returns the row as it was before.
pub async fn seen_again(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    source_id: Uuid,
    version: &str,
    listed: bool,
    moderated_ok: Option<bool>,
    now: DateTime<Utc>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE app_upstream_versions SET listed = $4, moderated_ok = $5, last_checked_at = $6
          WHERE tenant_id = $1 AND source_id = $2 AND version = $3",
    )
    .bind(tenant_id)
    .bind(source_id)
    .bind(version)
    .bind(listed)
    .bind(moderated_ok)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn set_published(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    source_id: Uuid,
    version: &str,
    published_at: Option<DateTime<Utc>>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE app_upstream_versions SET published_at = COALESCE($4, published_at) WHERE tenant_id = $1 AND source_id = $2 AND version = $3",
    )
    .bind(tenant_id)
    .bind(source_id)
    .bind(version)
    .bind(published_at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Store the conversion result. `sha256` must already be a registered blob.
#[allow(clippy::too_many_arguments)]
pub async fn set_converted(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    source_id: Uuid,
    version: &str,
    resolved: &Value,
    review: &Value,
    setting: Option<&Value>,
    sha256: Option<&str>,
    size: Option<i64>,
    error: Option<&str>,
) -> sqlx::Result<bool> {
    // An approved version keeps the file it was approved with: a later conversion may refresh
    // its notes but never swap the installer under an approval.
    let r = sqlx::query(
        "UPDATE app_upstream_versions SET resolved = $4, review = $5, setting = $6, sha256 = $7, size = $8,
            convert_error = $9, converted_at = now()
          WHERE tenant_id = $1 AND source_id = $2 AND version = $3
            AND (status <> 'approved' OR sha256 IS NOT DISTINCT FROM $7)",
    )
    .bind(tenant_id)
    .bind(source_id)
    .bind(version)
    .bind(resolved)
    .bind(review)
    .bind(setting)
    .bind(sha256)
    .bind(size)
    .bind(error)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// What staging can read of a package. A version left in review without a setting by a staging
/// that read less is read once more. 2: zip files and single programs; 3: MSIX
/// packages; 4: winget packages only for Arm PCs (the Visual C++ runtime for Arm64);
/// 5: zip files with more programs than a device takes as commands (Sysinternals Suite).
pub const READER: i64 = 5;

/// Says that a version in review can be installed after all. It stays in review: only a person
/// approves it.
pub async fn readable_now(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    source_id: Uuid,
    version: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE app_upstream_versions
            SET status_reason = 'MyDM can install this package now: check it and approve it'
          WHERE tenant_id = $1 AND source_id = $2 AND version = $3 AND status = 'needs_review'
            AND setting IS NOT NULL AND review = '[]'::jsonb",
    )
    .bind(tenant_id)
    .bind(source_id)
    .bind(version)
    .execute(conn)
    .await?;
    Ok(())
}

/// Versions still waiting on conversion (new, a failed download to retry, or one in review that
/// an older staging couldn't read). Also zip files an older staging gave more commands than any
/// device takes, approved ones too: they could never be installed, and `set_converted` keeps an
/// approved version's file.
pub async fn unconverted(
    pool: &PgPool,
    tenant_id: Uuid,
    source_id: Uuid,
) -> sqlx::Result<Vec<Upstream>> {
    sqlx::query_as(&format!(
        "SELECT {UP_COLS} FROM app_upstream_versions
          WHERE tenant_id = $1 AND source_id = $2
            AND ((status IN ('quarantined', 'ready')
                  AND (converted_at IS NULL
                       OR (convert_error IS NOT NULL AND converted_at < now() - interval '1 hour')))
              OR (status = 'needs_review' AND setting IS NULL
                  AND ((jsonb_typeof(resolved) = 'object'
                        AND coalesce((resolved->>'reader')::bigint, 1) < $3)
                       OR (convert_error IS NOT NULL AND converted_at < now() - interval '1 hour')))
              OR (status IN ('quarantined', 'ready', 'needs_review', 'approved')
                  AND jsonb_typeof(setting->'commands') = 'array'
                  AND jsonb_array_length(setting->'commands') > $4
                  AND coalesce((resolved->>'reader')::bigint, 1) < $3))
          ORDER BY first_seen_at"
    ))
    .bind(tenant_id)
    .bind(source_id)
    .bind(READER)
    .bind(mdm_core::archive_app::MAX_COMMANDS as i32)
    .fetch_all(pool)
    .await
}

/// Marks a version as read by this staging without a new result: its feed has another file by now.
pub async fn read_in_vain(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    source_id: Uuid,
    version: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE app_upstream_versions SET resolved = jsonb_set(resolved, '{reader}', to_jsonb($4::bigint))
          WHERE tenant_id = $1 AND source_id = $2 AND version = $3 AND status = 'approved'
            AND jsonb_typeof(resolved) = 'object'",
    )
    .bind(tenant_id)
    .bind(source_id)
    .bind(version)
    .bind(READER)
    .execute(conn)
    .await?;
    Ok(())
}

/// Versions the engine looks at: open ones and approved ones.
pub async fn open_and_approved(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Upstream>> {
    sqlx::query_as(&format!(
        "SELECT {UP_COLS} FROM app_upstream_versions WHERE tenant_id = $1
            AND status IN ('quarantined', 'ready', 'approved', 'needs_review')"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn set_status(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    source_id: Uuid,
    version: &str,
    status: &str,
    reason: Option<&str>,
    ready_at: Option<DateTime<Utc>>,
    approved_by: Option<&str>,
    approval_rule: Option<&str>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE app_upstream_versions SET status = $4, status_reason = $5, ready_at = COALESCE($6, ready_at),
            approved_by = CASE WHEN $4 = 'approved' THEN $7 ELSE approved_by END,
            approved_at = CASE WHEN $4 = 'approved' THEN now() ELSE approved_at END,
            approval_rule = CASE WHEN $4 = 'approved' THEN $8 ELSE approval_rule END
          WHERE tenant_id = $1 AND source_id = $2 AND version = $3",
    )
    .bind(tenant_id)
    .bind(source_id)
    .bind(version)
    .bind(status)
    .bind(reason)
    .bind(ready_at)
    .bind(approved_by)
    .bind(approval_rule)
    .execute(conn)
    .await?;
    Ok(())
}

/// Drop the oldest versions beyond `keep`, never an approved one.
pub async fn prune(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    source_id: Uuid,
    keep: i32,
) -> sqlx::Result<Vec<String>> {
    // Decided versions stay as tombstones (approved, rejected, retired, withdrawn): deleting a
    // rejected one would let the feed offer it again as new, back through quarantine.
    sqlx::query_scalar(
        "DELETE FROM app_upstream_versions WHERE tenant_id = $1 AND source_id = $2
           AND status NOT IN ('approved', 'rejected', 'retired', 'withdrawn')
           AND version NOT IN (SELECT version FROM app_upstream_versions WHERE tenant_id = $1 AND source_id = $2
                                ORDER BY first_seen_at DESC LIMIT $3)
         RETURNING version",
    )
    .bind(tenant_id)
    .bind(source_id)
    .bind(keep as i64)
    .fetch_all(conn)
    .await
}

// ---------- group rules and rollouts ----------

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Rule {
    pub source_id: Uuid,
    pub group_id: Uuid,
    pub rollout: String,
    pub extra_days: i32,
    pub pinned_version: Option<String>,
    pub updated_by: String,
    pub updated_at: DateTime<Utc>,
}

pub async fn rules(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Rule>> {
    sqlx::query_as(
        "SELECT source_id, group_id, rollout, extra_days, pinned_version, updated_by, updated_at
           FROM app_update_rules WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn put_rule(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    source_id: Uuid,
    group_id: Uuid,
    rollout: &str,
    extra_days: i32,
    pinned_version: Option<&str>,
    actor: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO app_update_rules (tenant_id, source_id, group_id, rollout, extra_days, pinned_version, updated_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (tenant_id, source_id, group_id) DO UPDATE SET rollout = EXCLUDED.rollout,
            extra_days = EXCLUDED.extra_days, pinned_version = EXCLUDED.pinned_version,
            updated_by = EXCLUDED.updated_by, updated_at = now()",
    )
    .bind(tenant_id)
    .bind(source_id)
    .bind(group_id)
    .bind(rollout)
    .bind(extra_days)
    .bind(pinned_version)
    .bind(actor)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn delete_rule(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    source_id: Uuid,
    group_id: Uuid,
) -> sqlx::Result<bool> {
    let r = sqlx::query(
        "DELETE FROM app_update_rules WHERE tenant_id = $1 AND source_id = $2 AND group_id = $3",
    )
    .bind(tenant_id)
    .bind(source_id)
    .bind(group_id)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Rollout {
    pub source_id: Uuid,
    pub group_id: Uuid,
    pub version: String,
    pub policy_id: Uuid,
    pub policy_version: i64,
    pub rolled_by: String,
    pub rolled_at: DateTime<Utc>,
}

#[allow(clippy::too_many_arguments)]
pub async fn record_rollout(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    source_id: Uuid,
    group_id: Uuid,
    version: &str,
    policy_id: Uuid,
    policy_version: i64,
    actor: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO app_rollouts (tenant_id, source_id, group_id, version, policy_id, policy_version, rolled_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(tenant_id)
    .bind(source_id)
    .bind(group_id)
    .bind(version)
    .bind(policy_id)
    .bind(policy_version)
    .bind(actor)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn rollouts(
    pool: &PgPool,
    tenant_id: Uuid,
    source_id: Uuid,
    limit: i64,
) -> sqlx::Result<Vec<Rollout>> {
    sqlx::query_as(
        "SELECT source_id, group_id, version, policy_id, policy_version, rolled_by, rolled_at
           FROM app_rollouts WHERE tenant_id = $1 AND source_id = $2 ORDER BY id DESC LIMIT $3",
    )
    .bind(tenant_id)
    .bind(source_id)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// Every group assignment with its policy version's envelope, for rollout.
#[derive(Debug, Clone, FromRow)]
pub struct AssignedPolicy {
    pub group_id: Uuid,
    pub policy_id: Uuid,
    pub version: i64,
    pub priority: i32,
    pub envelope: Value,
}

pub async fn assigned_policies(
    conn: &mut PgConnection,
    tenant_id: Uuid,
) -> sqlx::Result<Vec<AssignedPolicy>> {
    sqlx::query_as(
        "SELECT a.group_id, a.policy_id, a.version, a.priority, v.envelope
           FROM group_policy_assignments a
           JOIN policy_versions v ON v.tenant_id = a.tenant_id AND v.policy_id = a.policy_id AND v.version = a.version
          WHERE a.tenant_id = $1 ORDER BY a.group_id, a.priority",
    )
    .bind(tenant_id)
    .fetch_all(conn)
    .await
}

/// Associated data for a feed credential sealed under the KEK (binds it to tenant and feed).
pub fn credential_aad(tenant_id: Uuid, feed_id: Uuid) -> String {
    format!("app_feed:{tenant_id}:{feed_id}")
}

// ---------- feed credential sealing ----------
//
// Feed credentials are sealed to an X25519 key that only staging holds (`MDM_FEED_KEYS`, private
// halves, newest first); `mdm-api` holds only the newest public half (`MDM_FEED_SEAL_KEY`), so it
// can store a credential but never read one, and staging never needs the full `MDM_KEK`. The
// construction is `vault_seal@1` (docs/contracts/v1.md §13) with the feed's associated data.
// Rotation: add a new key in front of `MDM_FEED_KEYS`, point `MDM_FEED_SEAL_KEY` at its public
// half; staging re-seals credentials still under an older key on its next poll, after which the
// old key can be dropped (PLAN.md, Key inventory and rotation).

/// Parse `kid:<base64url 32 bytes>[,kid:…]`.
pub fn parse_feed_keys(spec: &str) -> Result<Vec<(String, [u8; 32])>, String> {
    let mut out = Vec::new();
    for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (kid, b) = part
            .split_once(':')
            .ok_or_else(|| format!("feed key `{part}` is not kid:<base64url>"))?;
        let raw: [u8; 32] = mdm_core::envelope::unb64(b)
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| format!("feed key {kid} is not 32 bytes of base64url"))?;
        if kid.is_empty() || kid.len() > 64 {
            return Err("feed key ids are 1-64 characters".into());
        }
        out.push((kid.to_string(), raw));
    }
    if out.is_empty() {
        return Err("no feed key given".into());
    }
    Ok(out)
}

/// Seal a credential to the feed key (`mdm-api`).
pub fn seal_credential(
    kid: &str,
    public: &[u8; 32],
    tenant_id: Uuid,
    feed_id: Uuid,
    cred: &str,
) -> String {
    let sealed = mdm_core::vault::seal(
        kid,
        public,
        &credential_aad(tenant_id, feed_id),
        cred.as_bytes(),
    );
    serde_json::to_string(&sealed).expect("sealed item serialises")
}

/// Open a sealed credential (staging). Returns the plaintext and the key id it was sealed to.
pub fn open_credential(
    keys: &[(String, [u8; 32])],
    tenant_id: Uuid,
    feed_id: Uuid,
    stored: &str,
) -> Result<(String, String), String> {
    let sealed: mdm_core::vault::Sealed = serde_json::from_str(stored)
        .map_err(|_| "feed credential is not a sealed item (set it again)".to_string())?;
    let (_, secret) = keys.iter().find(|(k, _)| *k == sealed.kid).ok_or_else(|| {
        format!(
            "feed credential is sealed to key {}, which MDM_FEED_KEYS doesn't hold",
            sealed.kid
        )
    })?;
    let plain = mdm_core::vault::open(secret, &sealed, &credential_aad(tenant_id, feed_id))
        .map_err(|e| e.to_string())?;
    Ok((
        String::from_utf8(plain).map_err(|_| "feed credential is not text")?,
        sealed.kid,
    ))
}

/// Forget a feed's previous credential once the current one has worked, only if the current one
/// is still the one that was used.
pub async fn retire_previous_credential(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    feed_id: Uuid,
    current: &str,
) -> sqlx::Result<bool> {
    let r = sqlx::query(
        "UPDATE app_feeds SET credential_prev_enc = NULL
          WHERE tenant_id = $1 AND id = $2 AND credential_enc = $3 AND credential_prev_enc IS NOT NULL",
    )
    .bind(tenant_id)
    .bind(feed_id)
    .bind(current)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Replace a feed's sealed credentials after a re-seal, only if they are still what was read.
pub async fn reseal_credentials(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    feed_id: Uuid,
    old: (Option<&str>, Option<&str>),
    new: (Option<&str>, Option<&str>),
) -> sqlx::Result<bool> {
    let r = sqlx::query(
        "UPDATE app_feeds SET credential_enc = $5, credential_prev_enc = $6
          WHERE tenant_id = $1 AND id = $2
            AND credential_enc IS NOT DISTINCT FROM $3 AND credential_prev_enc IS NOT DISTINCT FROM $4",
    )
    .bind(tenant_id)
    .bind(feed_id)
    .bind(old.0)
    .bind(old.1)
    .bind(new.0)
    .bind(new.1)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// After a feed's address changes: halt automatic approval and rollout of its apps, withdraw
/// versions still waiting (they came from the old address) and record the newest version as a
/// fresh baseline on the next poll. Returns the number of tracked apps affected.
pub async fn reset_feed_sources(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    feed_id: Uuid,
    reason: &str,
) -> sqlx::Result<u64> {
    sqlx::query(
        "UPDATE app_upstream_versions v SET status = 'withdrawn', status_reason = $3
           FROM app_sources s
          WHERE v.tenant_id = $1 AND s.tenant_id = $1 AND s.feed_id = $2 AND v.source_id = s.id
            AND v.status IN ('quarantined', 'ready', 'needs_review')",
    )
    .bind(tenant_id)
    .bind(feed_id)
    .bind(reason)
    .execute(&mut *conn)
    .await?;
    let r = sqlx::query(
        "UPDATE app_sources SET halted_reason = $3, halted_at = now(), baseline_done = false
          WHERE tenant_id = $1 AND feed_id = $2",
    )
    .bind(tenant_id)
    .bind(feed_id)
    .bind(reason)
    .execute(conn)
    .await?;
    Ok(r.rows_affected())
}

// ---------- catalog list ----------

/// Filters for the console's version list.
#[derive(Debug, Clone, Default)]
pub struct CatalogFilter {
    pub statuses: Option<Vec<String>>,
    /// Installer architecture (`x64`, `x86`, `arm64`, `neutral`).
    pub arch: Option<String>,
    /// Only versions some group is pinned to (`true`), or none is (`false`).
    pub pinned: Option<bool>,
    pub feed_id: Option<Uuid>,
    pub source_id: Option<Uuid>,
    /// Matches app name, package id or version.
    pub text: Option<String>,
    /// `released`, `seen`, `name` or `status`.
    pub sort: String,
    pub limit: i64,
    pub offset: i64,
    /// Only the versions of these tracked apps (for a page of apps, [`catalog_order`]).
    pub sources: Option<Vec<Uuid>>,
    /// Leave out what comes from these feeds.
    pub without_feeds: Vec<Uuid>,
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct CatalogRow {
    pub source_id: Uuid,
    pub app_id: Uuid,
    pub name: String,
    pub package_id: String,
    pub feed_id: Uuid,
    pub feed_name: String,
    pub feed_kind: String,
    pub version: String,
    pub status: String,
    pub status_reason: Option<String>,
    pub published_at: Option<DateTime<Utc>>,
    pub first_seen_at: DateTime<Utc>,
    pub ready_at: Option<DateTime<Utc>>,
    pub architecture: Option<String>,
    pub installer_type: Option<String>,
    pub format: Option<String>,
    pub review: Value,
    pub approved_by: Option<String>,
    pub approved_at: Option<DateTime<Utc>>,
    pub approval_rule: Option<String>,
    /// Names of the groups pinned to this version.
    pub pinned_by: Vec<String>,
    /// How many group rollouts moved a group to this version.
    pub rolled_out_to: i64,
}

pub async fn catalog(
    pool: &PgPool,
    tenant_id: Uuid,
    f: &CatalogFilter,
) -> sqlx::Result<(Vec<CatalogRow>, i64)> {
    let mut qb = sqlx::QueryBuilder::<sqlx::Postgres>::new(
        "SELECT v.source_id, s.app_id, a.name, s.package_id, f.id AS feed_id, f.name AS feed_name,
            f.kind AS feed_kind, v.version, v.status, v.status_reason, v.published_at, v.first_seen_at,
            v.ready_at, v.resolved->'installer'->>'architecture' AS architecture,
            v.resolved->'installer'->>'installer_type' AS installer_type,
            v.setting->>'format' AS format, v.review, v.approved_by, v.approved_at, v.approval_rule,
            ARRAY(SELECT g.name FROM app_update_rules r JOIN device_groups g ON g.id = r.group_id
                   WHERE r.tenant_id = v.tenant_id AND r.source_id = v.source_id
                     AND r.pinned_version = v.version ORDER BY g.name) AS pinned_by,
            (SELECT COUNT(*) FROM app_rollouts o WHERE o.tenant_id = v.tenant_id
                AND o.source_id = v.source_id AND o.version = v.version) AS rolled_out_to,
            COUNT(*) OVER () AS total
           FROM app_upstream_versions v
           JOIN app_sources s ON s.tenant_id = v.tenant_id AND s.id = v.source_id
           JOIN app_feeds f ON f.tenant_id = s.tenant_id AND f.id = s.feed_id
           JOIN apps a ON a.tenant_id = s.tenant_id AND a.id = s.app_id
          WHERE s.untracked_at IS NULL AND v.tenant_id = ",
    );
    push_catalog_filter(&mut qb, tenant_id, f);
    qb.push(" LIMIT ")
        .push_bind(f.limit)
        .push(" OFFSET ")
        .push_bind(f.offset);
    let rows = qb.build().fetch_all(pool).await?;
    let mut total = 0;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        use sqlx::Row;
        total = r.try_get::<i64, _>("total")?;
        out.push(CatalogRow::from_row(&r)?);
    }
    Ok((out, total))
}

/// The tracked app and catalog app of every version the filters match, in the list's order: what a
/// list of apps is paged by.
pub async fn catalog_order(
    pool: &PgPool,
    tenant_id: Uuid,
    f: &CatalogFilter,
) -> sqlx::Result<Vec<(Uuid, Uuid)>> {
    let mut qb = sqlx::QueryBuilder::<sqlx::Postgres>::new(
        "SELECT v.source_id, s.app_id
           FROM app_upstream_versions v
           JOIN app_sources s ON s.tenant_id = v.tenant_id AND s.id = v.source_id
           JOIN app_feeds f ON f.tenant_id = s.tenant_id AND f.id = s.feed_id
           JOIN apps a ON a.tenant_id = s.tenant_id AND a.id = s.app_id
          WHERE s.untracked_at IS NULL AND v.tenant_id = ",
    );
    push_catalog_filter(&mut qb, tenant_id, f);
    qb.build_query_as().fetch_all(pool).await
}

/// The versions of these tracked apps a device could get: approved ones and ones ready for approval.
pub async fn deliverable_versions(
    pool: &PgPool,
    tenant_id: Uuid,
    sources: &[Uuid],
) -> sqlx::Result<Vec<(Uuid, String)>> {
    sqlx::query_as(
        "SELECT source_id, version FROM app_upstream_versions
          WHERE tenant_id = $1 AND source_id = ANY($2) AND status IN ('approved', 'ready')
            AND setting IS NOT NULL",
    )
    .bind(tenant_id)
    .bind(sources)
    .fetch_all(pool)
    .await
}

/// The conditions and the order of the version list, after `WHERE … v.tenant_id = `.
fn push_catalog_filter(
    qb: &mut sqlx::QueryBuilder<sqlx::Postgres>,
    tenant_id: Uuid,
    f: &CatalogFilter,
) {
    qb.push_bind(tenant_id);
    if let Some(st) = &f.statuses {
        qb.push(" AND v.status = ANY(")
            .push_bind(st.clone())
            .push(")");
    }
    if let Some(a) = &f.arch {
        qb.push(
            " AND lower(coalesce(v.resolved->'installer'->>'architecture', 'neutral')) = lower(",
        )
        .push_bind(a.clone())
        .push(")");
    }
    if let Some(p) = f.pinned {
        qb.push(if p { " AND EXISTS" } else { " AND NOT EXISTS" })
            .push(
                " (SELECT 1 FROM app_update_rules r WHERE r.tenant_id = v.tenant_id
                 AND r.source_id = v.source_id AND r.pinned_version = v.version)",
            );
    }
    if let Some(id) = f.feed_id {
        qb.push(" AND f.id = ").push_bind(id);
    }
    if let Some(id) = f.source_id {
        qb.push(" AND v.source_id = ").push_bind(id);
    }
    if let Some(t) = &f.text {
        let like = format!(
            "%{}%",
            t.replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_")
        );
        qb.push(" AND (a.name ILIKE ")
            .push_bind(like.clone())
            .push(" OR s.package_id ILIKE ")
            .push_bind(like.clone())
            .push(" OR v.version ILIKE ")
            .push_bind(like)
            .push(")");
    }
    if !f.without_feeds.is_empty() {
        qb.push(" AND s.feed_id <> ALL(")
            .push_bind(f.without_feeds.clone())
            .push(")");
    }
    if let Some(ids) = &f.sources {
        qb.push(" AND v.source_id = ANY(")
            .push_bind(ids.clone())
            .push(")");
    }
    qb.push(match f.sort.as_str() {
        "name" => " ORDER BY a.name, v.first_seen_at DESC",
        "status" => " ORDER BY v.status, v.first_seen_at DESC",
        "seen" => " ORDER BY v.first_seen_at DESC, a.name",
        _ => " ORDER BY coalesce(v.published_at, v.first_seen_at) DESC, a.name",
    });
}

// ---------- staging's copy of secret settings ----------

/// Settings whose secret staging needs: stored a second time, sealed to the feed-credential key.
pub const STAGING_SECRET_SETTINGS: &[&str] = &[
    "network.proxy_password",
    "scan.virustotal_api_key",
    "scan.virustotal_api_key_next",
];

fn staging_secret_aad(tenant_id: Uuid, key: &str) -> String {
    format!("staging_secret:{tenant_id}:{key}")
}

/// Store (or with `None`, drop) staging's sealed copy of a secret setting.
pub async fn put_staging_secret(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    key: &str,
    sealed_to: Option<(&str, &[u8; 32], &str)>,
) -> sqlx::Result<()> {
    match sealed_to {
        Some((kid, public, plain)) => {
            let sealed = serde_json::to_string(&mdm_core::vault::seal(
                kid,
                public,
                &staging_secret_aad(tenant_id, key),
                plain.as_bytes(),
            ))
            .expect("sealed item serialises");
            sqlx::query(
                "INSERT INTO staging_secrets (tenant_id, key, sealed) VALUES ($1, $2, $3)
                 ON CONFLICT (tenant_id, key) DO UPDATE SET sealed = EXCLUDED.sealed, updated_at = now()",
            )
            .bind(tenant_id)
            .bind(key)
            .bind(sealed)
            .execute(conn)
            .await?;
        }
        None => {
            sqlx::query("DELETE FROM staging_secrets WHERE tenant_id = $1 AND key = $2")
                .bind(tenant_id)
                .bind(key)
                .execute(conn)
                .await?;
        }
    }
    Ok(())
}

/// Open staging's copy of a secret setting with the feed-credential keys.
pub async fn staging_secret(
    pool: &PgPool,
    tenant_id: Uuid,
    key: &str,
    keys: &[(String, [u8; 32])],
) -> Result<Option<String>, String> {
    let row: Option<String> =
        sqlx::query_scalar("SELECT sealed FROM staging_secrets WHERE tenant_id = $1 AND key = $2")
            .bind(tenant_id)
            .bind(key)
            .fetch_optional(pool)
            .await
            .map_err(|e| e.to_string())?;
    let Some(stored) = row else { return Ok(None) };
    let sealed: mdm_core::vault::Sealed =
        serde_json::from_str(&stored).map_err(|_| format!("{key}: not a sealed item"))?;
    let (_, secret) = keys.iter().find(|(k, _)| *k == sealed.kid).ok_or_else(|| {
        format!(
            "{key} is sealed to key {}, which MDM_FEED_KEYS doesn't hold",
            sealed.kid
        )
    })?;
    let plain = mdm_core::vault::open(secret, &sealed, &staging_secret_aad(tenant_id, key))
        .map_err(|e| e.to_string())?;
    String::from_utf8(plain)
        .map(Some)
        .map_err(|_| format!("{key} is not text"))
}

// ---------- icon and description from the feed ----------

/// How an app's dependencies are handled; `None` leaves a value as it is.
pub async fn set_dependencies(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    track: Option<bool>,
    ignored: Option<&[String]>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE app_sources SET track_dependencies = COALESCE($3, track_dependencies),
            ignored_dependencies = COALESCE($4, ignored_dependencies)
          WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(track)
    .bind(ignored)
    .execute(conn)
    .await?;
    Ok(())
}

/// The distribution releases this tenant's Linux devices run, the most common first. Agents that
/// don't report `releases` yet count by their distribution's name and version.
pub async fn device_releases(
    pool: &PgPool,
    tenant_id: Uuid,
) -> sqlx::Result<Vec<(mdm_core::linux_pkg::Style, String)>> {
    let rows: Vec<(Value, Option<String>, Option<String>, i64)> = sqlx::query_as(
        "SELECT COALESCE(i.data->'releases', 'null'::jsonb), i.data->>'distribution', i.data->>'os_version', count(*)
           FROM devices d JOIN device_inventory i ON i.device_id = d.id AND i.section = 'os'
          WHERE d.tenant_id = $1 AND d.platform = 'linux' AND d.status = 'active'
          GROUP BY 1, 2, 3 ORDER BY 4 DESC, 2, 3",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;
    let mut out = vec![];
    for (told, distribution, version, _) in rows {
        // A derivative's last one is the release it is built on.
        let told = told
            .as_array()
            .and_then(|a| a.last()?.as_str().map(str::to_string));
        let release = told.or_else(|| {
            mdm_core::linux_pkg::release_of(distribution.as_deref()?, version.as_deref()?)
        });
        let Some(r) = release else { continue };
        let r = (mdm_core::linux_pkg::style_of_release(&r), r);
        if !out.contains(&r) {
            out.push(r);
        }
    }
    Ok(out)
}

/// Versions whose package sets staging is to work out again.
pub async fn packages_requested(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Upstream>> {
    sqlx::query_as(&format!(
        "SELECT {UP_COLS} FROM app_upstream_versions
          WHERE tenant_id = $1 AND packages_requested_at IS NOT NULL AND setting IS NOT NULL
          ORDER BY packages_requested_at"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Ask for them; false when there is no such converted version.
pub async fn request_packages(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    source_id: Uuid,
    version: &str,
) -> sqlx::Result<bool> {
    let r = sqlx::query(
        "UPDATE app_upstream_versions SET packages_requested_at = now()
          WHERE tenant_id = $1 AND source_id = $2 AND version = $3 AND setting IS NOT NULL",
    )
    .bind(tenant_id)
    .bind(source_id)
    .bind(version)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// The versions of a source that wait for it.
pub async fn packages_waiting(
    pool: &PgPool,
    tenant_id: Uuid,
    source_id: Uuid,
) -> sqlx::Result<Vec<String>> {
    sqlx::query_scalar(
        "SELECT version FROM app_upstream_versions
          WHERE tenant_id = $1 AND source_id = $2 AND packages_requested_at IS NOT NULL",
    )
    .bind(tenant_id)
    .bind(source_id)
    .fetch_all(pool)
    .await
}

/// Store a version's package sets and what there is to say about them.
pub async fn set_package_sets(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    source_id: Uuid,
    version: &str,
    sets: &Value,
    notes: &Value,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE app_upstream_versions
            SET setting = jsonb_set(setting, '{mdm,package_sets}', $4),
                resolved = jsonb_set(COALESCE(resolved, '{}'::jsonb), '{package_sets}', $5),
                packages_requested_at = NULL
          WHERE tenant_id = $1 AND source_id = $2 AND version = $3 AND setting->'mdm' IS NOT NULL",
    )
    .bind(tenant_id)
    .bind(source_id)
    .bind(version)
    .bind(sets)
    .bind(notes)
    .execute(conn)
    .await?;
    Ok(())
}

/// Record which app brought this one in.
pub async fn set_dependency_of(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    of: Uuid,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE app_sources SET dependency_of = $3 WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_id)
        .bind(id)
        .bind(of)
        .execute(conn)
        .await?;
    Ok(())
}

pub async fn set_sync_details(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    on: bool,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE app_sources SET sync_details = $3 WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_id)
        .bind(id)
        .bind(on)
        .execute(conn)
        .await?;
    Ok(())
}

/// Record that an app's icon was fetched from its feed again: the icon, when it is another one now,
/// and when it was. Returns whether it is another one.
pub async fn set_app_icon(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    app_id: Uuid,
    icon: Option<(&str, &str)>,
    checked_at: DateTime<Utc>,
) -> sqlx::Result<bool> {
    let before: Option<Option<String>> = sqlx::query_scalar(
        "SELECT icon_sha256 FROM apps WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(app_id)
    .fetch_optional(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE apps SET icon_sha256 = COALESCE($3, icon_sha256),
                icon_type = COALESCE($4, icon_type), icon_checked_at = $5
          WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(app_id)
    .bind(icon.map(|i| i.0))
    .bind(icon.map(|i| i.1))
    .bind(checked_at)
    .execute(conn)
    .await?;
    let before = before.as_ref().map(|b| b.as_deref());
    Ok(icon.is_some_and(|i| before.is_some_and(|b| b != Some(i.0))))
}

/// Copy the feed's description (and, when given, a stored icon) into the catalog app, and fill a
/// missing category and publisher from the feed's index. A description an admin edited
/// (`details_edited_at`) is kept; the icon is still taken.
pub async fn set_app_details(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    app_id: Uuid,
    description: Option<&str>,
    icon: Option<(&str, &str, &str)>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE apps SET description = CASE WHEN details_edited_at IS NULL
                THEN COALESCE($3, description) ELSE description END,
            icon_sha256 = COALESCE($4, icon_sha256), icon_type = COALESCE($5, icon_type),
            icon_url = COALESCE($6, icon_url), details_synced_at = now(),
            icon_checked_at = CASE WHEN $4::text IS NULL THEN icon_checked_at ELSE now() END,
            category = CASE WHEN details_edited_at IS NULL THEN COALESCE(apps.category, f.category) ELSE apps.category END,
            publisher = CASE WHEN details_edited_at IS NULL THEN COALESCE(apps.publisher, f.publisher) ELSE apps.publisher END
          FROM (SELECT NULLIF(CASE p.category WHEN '' THEN NULL WHEN 'apps' THEN NULL
                         WHEN 'ai' THEN 'AI' ELSE initcap(p.category) END, '') AS category,
                       NULLIF(left(btrim(p.publisher), 100), '') AS publisher
                  FROM app_sources s
                  JOIN feed_packages p ON p.tenant_id = s.tenant_id AND p.feed_id = s.feed_id
                                      AND p.package_id = s.package_id
                 WHERE s.tenant_id = $1 AND s.app_id = $2
                 UNION ALL SELECT NULL, NULL
                 ORDER BY 1 NULLS LAST LIMIT 1) f
          WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(app_id)
    .bind(description)
    .bind(icon.map(|i| i.0))
    .bind(icon.map(|i| i.1))
    .bind(icon.map(|i| i.2))
    .execute(conn)
    .await?;
    Ok(())
}

/// The icon a catalog app shows: (sha256, media type).
pub async fn app_icon(
    pool: &PgPool,
    tenant_id: Uuid,
    app_id: Uuid,
) -> sqlx::Result<Option<(String, String)>> {
    sqlx::query_as(concat!(
        "SELECT icon, kind FROM (SELECT ",
        crate::package_icons::app_icon_sql!(),
        " AS icon, CASE WHEN a.better_icon_sha256 IS NOT NULL THEN coalesce(a.better_icon_type, 'image/png')
                   WHEN a.icon_sha256 IS NULL THEN 'image/png'
                   ELSE coalesce(a.icon_type, 'application/octet-stream') END AS kind
               FROM apps a WHERE a.tenant_id = $1 AND a.id = $2) x WHERE icon IS NOT NULL"
    ))
    .bind(tenant_id)
    .bind(app_id)
    .fetch_optional(pool)
    .await
}

// ---------- add to policy once approved ----------

/// An app waiting to go into a policy until its first version is approved (`app_policy_adds`).
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct PolicyAdd {
    pub source_id: Uuid,
    pub policy_id: Uuid,
    pub policy_name: String,
    pub mode: String,
    /// Copies that MyDM didn't install stay as they are.
    pub leave_manual_copies: bool,
    /// What happens with an older, a newer and an uninstalled copy, as chosen (defaults left out).
    #[sqlx(json)]
    pub choices: mdm_core::app_choices::AppChoices,
    pub status: String,
    pub error: Option<String>,
    pub requested_by: String,
    pub requested_at: DateTime<Utc>,
    /// The newest version nobody decided on yet, its state, and when its quarantine ends.
    pub version: Option<String>,
    pub version_status: Option<String>,
    /// Stored once the quarantine is over; while it lasts, mdm-api works it out from the three
    /// fields below and the app's own quarantine.
    pub ready_at: Option<DateTime<Utc>>,
    #[serde(skip)]
    pub published_at: Option<DateTime<Utc>>,
    #[serde(skip)]
    pub first_seen_at: Option<DateTime<Utc>>,
    #[serde(skip)]
    pub baseline: Option<bool>,
    /// Why the version can't be fetched, or the feed not be read, at the moment: tried again by
    /// itself, and nothing goes on until it works.
    pub problem: Option<String>,
}

/// Queue (or queue again) an add; a waiting or failed one for the same policy is replaced.
#[allow(clippy::too_many_arguments)]
pub async fn queue_policy_add(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    source_id: Uuid,
    policy_id: Uuid,
    mode: &str,
    leave_manual_copies: bool,
    choices: &mdm_core::app_choices::AppChoices,
    actor: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO app_policy_adds (tenant_id, source_id, policy_id, mode, requested_by, leave_manual_copies, choices)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (tenant_id, source_id, policy_id) DO UPDATE
            SET mode = EXCLUDED.mode, status = 'waiting', error = NULL, done_at = NULL,
                requested_by = EXCLUDED.requested_by, requested_at = now(),
                leave_manual_copies = EXCLUDED.leave_manual_copies, choices = EXCLUDED.choices",
    )
    .bind(tenant_id)
    .bind(source_id)
    .bind(policy_id)
    .bind(mode)
    .bind(actor)
    .bind(leave_manual_copies)
    .bind(sqlx::types::Json(choices))
    .execute(conn)
    .await?;
    Ok(())
}

/// Adds not done yet (`waiting`, or `failed` with the reason in `error`), or every one of a tracked
/// app when `source` is given.
pub async fn policy_adds(
    pool: &PgPool,
    tenant_id: Uuid,
    source: Option<Uuid>,
) -> sqlx::Result<Vec<PolicyAdd>> {
    sqlx::query_as(
        "SELECT a.source_id, a.policy_id, p.name AS policy_name, a.mode, a.leave_manual_copies, a.choices, a.status,
                a.error, a.requested_by, a.requested_at, v.version, v.status AS version_status, v.ready_at,
                v.published_at, v.first_seen_at, v.baseline, COALESCE(v.convert_error, s.last_error) AS problem
           FROM app_policy_adds a JOIN policies p ON p.tenant_id = a.tenant_id AND p.id = a.policy_id
           JOIN app_sources s ON s.tenant_id = a.tenant_id AND s.id = a.source_id
           LEFT JOIN LATERAL (
                SELECT u.version, u.status, u.ready_at, u.published_at, u.first_seen_at, u.baseline, u.convert_error
                  FROM app_upstream_versions u
                 WHERE u.tenant_id = a.tenant_id AND u.source_id = a.source_id
                   AND u.status IN ('quarantined', 'ready', 'needs_review')
                 ORDER BY u.first_seen_at DESC, u.published_at DESC NULLS LAST LIMIT 1) v ON true
          WHERE a.tenant_id = $1 AND p.deleted_at IS NULL
            AND (($2::uuid IS NULL AND a.status IN ('waiting', 'failed')) OR a.source_id = $2)
          ORDER BY a.requested_at",
    )
    .bind(tenant_id)
    .bind(source)
    .fetch_all(pool)
    .await
}

/// Take back an add that isn't done yet. False when there was none.
pub async fn cancel_policy_add(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    app_id: Uuid,
    policy_id: Uuid,
) -> sqlx::Result<bool> {
    let r = sqlx::query(
        "DELETE FROM app_policy_adds a USING app_sources s
          WHERE a.tenant_id = $1 AND a.policy_id = $3 AND a.status IN ('waiting', 'failed')
            AND s.tenant_id = a.tenant_id AND s.id = a.source_id AND s.app_id = $2",
    )
    .bind(tenant_id)
    .bind(app_id)
    .bind(policy_id)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() > 0)
}

pub async fn mark_policy_add(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    source_id: Uuid,
    policy_id: Uuid,
    status: &str,
    error: Option<&str>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE app_policy_adds SET status = $4, error = $5, done_at = now()
          WHERE tenant_id = $1 AND source_id = $2 AND policy_id = $3",
    )
    .bind(tenant_id)
    .bind(source_id)
    .bind(policy_id)
    .bind(status)
    .bind(error)
    .execute(conn)
    .await?;
    Ok(())
}
