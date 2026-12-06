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
}

const FEED_COLS: &str = "id, name, kind, url, options, credential_enc, credential_prev_enc,
    credential_enc IS NOT NULL AS has_credential, poll_minutes, trust_dates, enabled, created_by, created_at,
    visibility";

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
    pub package_id: String,
    pub app_id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub icon_sha256: Option<String>,
    pub icon_url: Option<String>,
    pub details_synced_at: Option<DateTime<Utc>>,
    pub sync_details: bool,
    pub approval: String,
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
}

const SRC_SELECT: &str = "SELECT s.id, s.feed_id, f.name AS feed_name, f.kind AS feed_kind, s.package_id, s.app_id,
    a.name, a.description, a.icon_sha256, a.icon_url, a.details_synced_at, s.sync_details, s.approval, s.history_min_approvals, s.quarantine_days, s.min_watch_hours, s.include_prerelease, s.prefs, s.keep_versions, s.keep_previous_approved,
    s.baseline_done, s.halted_reason, s.halted_at, s.last_poll_at, s.last_error, f.trust_dates, s.created_at,
    (SELECT v.version FROM app_upstream_versions v WHERE v.tenant_id = s.tenant_id AND v.source_id = s.id
       AND v.status = 'approved' ORDER BY v.approved_at DESC LIMIT 1) AS approved_version,
    s.scan_mode,
    (SELECT COUNT(*) FROM app_upstream_versions v WHERE v.tenant_id = s.tenant_id AND v.source_id = s.id
       AND v.status IN ('quarantined', 'ready', 'needs_review')) AS pending
    FROM app_sources s JOIN app_feeds f ON f.tenant_id = s.tenant_id AND f.id = s.feed_id
    JOIN apps a ON a.tenant_id = s.tenant_id AND a.id = s.app_id";

pub struct NewSource<'a> {
    pub feed_id: Uuid,
    pub package_id: &'a str,
    pub app_id: Uuid,
    pub approval: &'a str,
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
            min_watch_hours, include_prerelease, prefs, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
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
    .execute(conn)
    .await?;
    Ok(id)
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
          WHERE tenant_id = $1 AND id = $2",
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
        "{SRC_SELECT} WHERE s.tenant_id = $1 ORDER BY a.name"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn source(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<Option<Source>> {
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
        "{SRC_SELECT} WHERE s.tenant_id = $1 AND s.app_id = $2"
    ))
    .bind(tenant_id)
    .bind(app_id)
    .fetch_optional(pool)
    .await
}

/// Tracked apps whose feed is enabled and due for a poll.
pub async fn due_sources(
    pool: &PgPool,
    tenant_id: Uuid,
    now: DateTime<Utc>,
) -> sqlx::Result<Vec<Source>> {
    sqlx::query_as(&format!(
        "{SRC_SELECT} WHERE s.tenant_id = $1 AND f.enabled
           AND (s.last_poll_at IS NULL OR s.last_poll_at + make_interval(mins => f.poll_minutes) <= $2)
         ORDER BY s.last_poll_at NULLS FIRST"
    ))
    .bind(tenant_id)
    .bind(now)
    .fetch_all(pool)
    .await
}

pub async fn mark_polled(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    now: DateTime<Utc>,
    error: Option<&str>,
    baseline_done: bool,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE app_sources SET last_poll_at = $3, last_error = $4, baseline_done = baseline_done OR $5
          WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(now)
    .bind(error)
    .bind(baseline_done)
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

/// Versions still waiting on conversion (new, or a failed download to retry).
pub async fn unconverted(
    pool: &PgPool,
    tenant_id: Uuid,
    source_id: Uuid,
) -> sqlx::Result<Vec<Upstream>> {
    sqlx::query_as(&format!(
        "SELECT {UP_COLS} FROM app_upstream_versions
          WHERE tenant_id = $1 AND source_id = $2 AND status IN ('quarantined', 'ready')
            AND (converted_at IS NULL OR (convert_error IS NOT NULL AND converted_at < now() - interval '1 hour'))
          ORDER BY first_seen_at"
    ))
    .bind(tenant_id)
    .bind(source_id)
    .fetch_all(pool)
    .await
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
          WHERE v.tenant_id = ",
    );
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
    qb.push(match f.sort.as_str() {
        "name" => " ORDER BY a.name, v.first_seen_at DESC",
        "status" => " ORDER BY v.status, v.first_seen_at DESC",
        "seen" => " ORDER BY v.first_seen_at DESC, a.name",
        _ => " ORDER BY coalesce(v.published_at, v.first_seen_at) DESC, a.name",
    });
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

/// Copy the feed's description (and, when given, a stored icon) into the catalog app.
pub async fn set_app_details(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    app_id: Uuid,
    description: Option<&str>,
    icon: Option<(&str, &str, &str)>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE apps SET description = COALESCE($3, description),
            icon_sha256 = COALESCE($4, icon_sha256), icon_type = COALESCE($5, icon_type),
            icon_url = COALESCE($6, icon_url), details_synced_at = now()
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

/// The stored icon of a catalog app: (sha256, media type).
pub async fn app_icon(
    pool: &PgPool,
    tenant_id: Uuid,
    app_id: Uuid,
) -> sqlx::Result<Option<(String, String)>> {
    sqlx::query_as(
        "SELECT icon_sha256, coalesce(icon_type, 'application/octet-stream') FROM apps
          WHERE tenant_id = $1 AND id = $2 AND icon_sha256 IS NOT NULL",
    )
    .bind(tenant_id)
    .bind(app_id)
    .fetch_optional(pool)
    .await
}
