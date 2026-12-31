// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Agent and server updates from the console (PLAN.md, "Agent and server updates from the
//! console"): the publisher's agent index and its packages (downloaded only when first needed),
//! per-group rollout rules, Update now targets, halted releases and server update requests.

use chrono::{DateTime, Utc};
use mdm_core::release::is_newer;
use mdm_core::updates::{AgentIndex, IndexError, IndexKeys, Rollout, RolloutMode};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// NOTIFY channel that wakes whoever downloads wanted packages (staging for internet sources,
/// mdm-api for the image's bundled packages).
pub const FETCH_CHANNEL: &str = "mdm_agent_fetch";
/// `url` prefix of packages that come from the image's bundle directory.
pub const BUNDLE_PREFIX: &str = "bundle:";

/// The agent index address: the setting `agent_source.url`, or the publisher's default the image
/// was built with (`MDM_AGENT_INDEX_URL`).
pub fn source_url(v: &crate::settings::Values) -> String {
    let s = v.str("agent_source.url");
    if !s.trim().is_empty() {
        return s;
    }
    std::env::var("MDM_AGENT_INDEX_URL").unwrap_or_default()
}

/// The pinned publisher keys: the setting `agent_source.keys`, or the publisher's keys the image
/// was built with (`MDM_AGENT_INDEX_KEYS`, `kid:key,…`). Setting it replaces the image's keys.
pub fn source_keys(v: &crate::settings::Values) -> String {
    let s = v.str("agent_source.keys");
    if !s.trim().is_empty() {
        return s;
    }
    std::env::var("MDM_AGENT_INDEX_KEYS").unwrap_or_default()
}

/// The pinned ML-DSA-65 publisher keys: the setting `agent_source.pq_keys`, or the image's
/// (`MDM_AGENT_INDEX_PQ_KEYS`) while the server trusts the image's publisher
/// ([`mdm_core::updates::effective_pq_keys`]).
pub fn source_pq_keys(v: &crate::settings::Values) -> String {
    let env = |k: &str| std::env::var(k).unwrap_or_default();
    mdm_core::updates::effective_pq_keys(
        &v.str("agent_source.pq_keys"),
        &v.str("agent_source.keys"),
        &env("MDM_AGENT_INDEX_PQ_KEYS"),
        &env("MDM_AGENT_INDEX_KEYS"),
    )
    .to_string()
}

/// Every publisher key an index is checked with. Anything that opens an index takes them here,
/// so no path forgets the second signature. The error names the setting.
pub fn index_keys(v: &crate::settings::Values) -> Result<IndexKeys, String> {
    IndexKeys::parse(&source_keys(v), &source_pq_keys(v))
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct SourceState {
    pub url: String,
    pub serial: Option<i64>,
    pub kid: Option<String>,
    pub index_json: Option<Value>,
    pub checked_at: Option<DateTime<Utc>>,
    pub fetched_at: Option<DateTime<Utc>>,
    pub error: Option<String>,
    pub refresh_requested_at: Option<DateTime<Utc>>,
}

pub async fn source_state(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Option<SourceState>> {
    sqlx::query_as(
        "SELECT url, serial, kid, index_json, checked_at, fetched_at, error, refresh_requested_at
           FROM agent_source_state WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
}

/// An index exactly as published, with its signatures.
#[derive(Debug, Clone, FromRow)]
pub struct IndexText {
    pub text: String,
    pub sig: Value,
    /// The text of `agent-index.json.pq.sig`, when the server read it.
    pub pq_sig: Option<String>,
}

impl IndexText {
    /// Whether the index has the ML-DSA signature the keys pinned **now** require.
    pub fn check(&self, keys: &IndexKeys) -> Result<(), IndexError> {
        mdm_core::updates::check_second_signature(
            self.text.as_bytes(),
            self.pq_sig.as_ref().map(|s| s.as_bytes()),
            keys,
        )
    }
}

/// The held index. `None` until a server that keeps its text read one.
pub async fn source_text(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Option<IndexText>> {
    sqlx::query_as(
        "SELECT index_text AS text, index_sig AS sig, index_pq_sig AS pq_sig FROM agent_source_state
          WHERE tenant_id = $1 AND index_text IS NOT NULL AND index_sig IS NOT NULL",
    )
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
}

/// An index as read and verified: parsed, its signature, and the exact bytes signed.
pub struct VerifiedIndex<'a> {
    pub index: &'a AgentIndex,
    pub sig: &'a mdm_core::updates::IndexSignature,
    /// The content of `agent-index.json.pq.sig`, when there was one.
    pub pq_sig: Option<&'a [u8]>,
    pub bytes: &'a [u8],
}

/// Record a check of the index: the verified index (when it changed), or the error.
pub async fn record_check(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    url: &str,
    verified: Option<VerifiedIndex<'_>>,
    error: Option<&str>,
) -> sqlx::Result<()> {
    match verified {
        Some(VerifiedIndex {
            index: idx,
            sig,
            pq_sig,
            bytes,
        }) => {
            let json = serde_json::to_value(idx).unwrap_or(Value::Null);
            // It parsed as JSON, so it is UTF-8.
            let text = std::str::from_utf8(bytes).ok();
            let pq_text = pq_sig.and_then(|b| std::str::from_utf8(b).ok());
            let sig_json = serde_json::to_value(sig).unwrap_or(Value::Null);
            sqlx::query(
                "INSERT INTO agent_source_state (tenant_id, url, serial, kid, index_json, index_text, index_sig, index_pq_sig, checked_at, fetched_at, error)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now(), now(), NULL)
                 ON CONFLICT (tenant_id) DO UPDATE SET url = $2, serial = $3, kid = $4, index_json = $5,
                     index_text = $6, index_sig = $7, index_pq_sig = $8,
                     checked_at = now(), fetched_at = now(), error = NULL, refresh_requested_at = NULL",
            )
            .bind(tenant_id)
            .bind(url)
            .bind(idx.serial as i64)
            .bind(&sig.kid)
            .bind(json)
            .bind(text)
            .bind(sig_json)
            .bind(pq_text)
            .execute(&mut *conn)
            .await?;
            upsert_packages(conn, tenant_id, idx, false).await?;
        }
        None => {
            sqlx::query(
                "INSERT INTO agent_source_state (tenant_id, url, checked_at, error)
                 VALUES ($1, $2, now(), $3)
                 ON CONFLICT (tenant_id) DO UPDATE SET url = $2, checked_at = now(), error = $3,
                     refresh_requested_at = NULL",
            )
            .bind(tenant_id)
            .bind(url)
            .bind(error)
            .execute(&mut *conn)
            .await?;
        }
    }
    Ok(())
}

/// Ask for an index check now (the console's **Check now**); staging picks it up.
pub async fn request_refresh(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    url: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO agent_source_state (tenant_id, url, refresh_requested_at) VALUES ($1, $2, now())
         ON CONFLICT (tenant_id) DO UPDATE SET refresh_requested_at = now()",
    )
    .bind(tenant_id)
    .bind(url)
    .execute(&mut *conn)
    .await?;
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(FETCH_CHANNEL)
        .bind(tenant_id.to_string())
        .execute(conn)
        .await?;
    Ok(())
}

/// Add the index's packages not known yet (state `available`).
/// `bundle`: the packages are files in the image's bundle directory, so their URL is `bundle:<file>` (a bundled copy wins
/// over an internet one with the same hash).
pub async fn upsert_packages(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    idx: &AgentIndex,
    bundle: bool,
) -> sqlx::Result<usize> {
    let mut n = 0;
    for r in &idx.agents {
        for p in &r.packages {
            let url = if bundle {
                format!(
                    "{BUNDLE_PREFIX}{}",
                    // Absolute URLs in the index name the release asset; the bundle holds the file.
                    p.url.rsplit('/').next().unwrap_or(&p.url)
                )
            } else {
                p.url.clone()
            };
            let os = serde_json::to_value(&p.os).unwrap_or(Value::Array(vec![]));
            n += sqlx::query(
                "INSERT INTO agent_source_packages (tenant_id, sha256, version, flavour, size, url, os)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT (tenant_id, sha256) DO UPDATE SET url = EXCLUDED.url
                   WHERE EXCLUDED.url LIKE 'bundle:%' AND agent_source_packages.state <> 'cached'",
            )
            .bind(tenant_id)
            .bind(&p.sha256)
            .bind(&r.version)
            .bind(&p.flavour)
            .bind(p.size as i64)
            .bind(url)
            .bind(os)
            .execute(&mut *conn)
            .await?
            .rows_affected() as usize;
        }
    }
    Ok(n)
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct SourcePackage {
    pub sha256: String,
    pub version: String,
    pub flavour: String,
    pub size: i64,
    pub url: String,
    pub os: Value,
    pub state: String,
    pub wanted_by: Option<String>,
    pub wanted_at: Option<DateTime<Utc>>,
    pub cached_at: Option<DateTime<Utc>>,
    pub error: Option<String>,
    pub attempts: i32,
    pub first_seen_at: DateTime<Utc>,
}

const PKG_COLS: &str = "sha256, version, flavour, size, url, os, state, wanted_by, wanted_at, cached_at, error, attempts, first_seen_at";

pub async fn packages(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<SourcePackage>> {
    sqlx::query_as(&format!(
        "SELECT {PKG_COLS} FROM agent_source_packages WHERE tenant_id = $1
          ORDER BY first_seen_at DESC, flavour LIMIT 500"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn package(
    pool: &PgPool,
    tenant_id: Uuid,
    sha256: &str,
) -> sqlx::Result<Option<SourcePackage>> {
    sqlx::query_as(&format!(
        "SELECT {PKG_COLS} FROM agent_source_packages WHERE tenant_id = $1 AND sha256 = $2"
    ))
    .bind(tenant_id)
    .bind(sha256)
    .fetch_optional(pool)
    .await
}

/// The tenant whose index lists this package hash (public downloads carry no tenant).
pub async fn package_any_tenant(
    pool: &PgPool,
    sha256: &str,
) -> sqlx::Result<Option<(Uuid, String)>> {
    sqlx::query_as(
        "SELECT tenant_id, state FROM agent_source_packages WHERE sha256 = $1 ORDER BY first_seen_at LIMIT 1",
    )
    .bind(sha256)
    .fetch_optional(pool)
    .await
}

/// Mark a listed package as needed (download it). A failed one is tried again. Returns its state
/// afterwards, or `None` when the index doesn't list it. Wakes the downloaders.
pub async fn want(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    sha256: &str,
    by: &str,
) -> sqlx::Result<Option<String>> {
    let state: Option<String> = sqlx::query_scalar(
        "UPDATE agent_source_packages
            SET state = CASE WHEN state = 'cached' THEN state ELSE 'wanted' END,
                wanted_by = CASE WHEN state = 'cached' THEN wanted_by ELSE $3 END,
                wanted_at = CASE WHEN state = 'cached' THEN wanted_at ELSE now() END,
                attempts = CASE WHEN state = 'failed' THEN 0 ELSE attempts END
          WHERE tenant_id = $1 AND sha256 = $2 RETURNING state",
    )
    .bind(tenant_id)
    .bind(sha256)
    .bind(by)
    .fetch_optional(&mut *conn)
    .await?;
    if state.as_deref() == Some("wanted") {
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(FETCH_CHANNEL)
            .bind(tenant_id.to_string())
            .execute(conn)
            .await?;
    }
    Ok(state)
}

/// Wanted packages for one downloader: internet sources (`bundle = false`, staging) or the
/// image's bundle (`bundle = true`, mdm-api). At most three attempts each.
pub async fn wanted(
    pool: &PgPool,
    tenant_id: Uuid,
    bundle: bool,
) -> sqlx::Result<Vec<SourcePackage>> {
    sqlx::query_as(&format!(
        "SELECT {PKG_COLS} FROM agent_source_packages
          WHERE tenant_id = $1 AND state = 'wanted' AND attempts < 3 AND (url LIKE 'bundle:%') = $2
          ORDER BY wanted_at LIMIT 20"
    ))
    .bind(tenant_id)
    .bind(bundle)
    .fetch_all(pool)
    .await
}

/// Record a failed download (three failures: `failed`, until wanted again).
pub async fn mark_failed(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    sha256: &str,
    error: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE agent_source_packages SET attempts = attempts + 1, error = $3,
                state = CASE WHEN attempts + 1 >= 3 THEN 'failed' ELSE state END
          WHERE tenant_id = $1 AND sha256 = $2",
    )
    .bind(tenant_id)
    .bind(sha256)
    .bind(error.chars().take(500).collect::<String>())
    .execute(conn)
    .await?;
    Ok(())
}

/// A package is in the content store (hash and size checked by the caller): register the blob
/// and the agent release, and make it the version new enrollments install when no newer one is
/// current for its flavour. Same transaction as the caller's audit entry.
pub async fn mark_cached(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    p: &SourcePackage,
    actor: &str,
) -> sqlx::Result<()> {
    let platform = mdm_core::updates::flavour_platform(&p.flavour);
    let filename = p
        .url
        .rsplit('/')
        .next()
        .map(|s| s.trim_start_matches(BUNDLE_PREFIX).to_string());
    crate::apps::register_blob(
        conn,
        tenant_id,
        &p.sha256,
        p.size,
        "application/octet-stream",
        filename.as_deref(),
        actor,
    )
    .await?;
    let current: Option<String> = sqlx::query_scalar(
        "SELECT version FROM agent_releases WHERE tenant_id = $1 AND platform = $2 AND flavour = $3 AND is_current",
    )
    .bind(tenant_id)
    .bind(platform)
    .bind(&p.flavour)
    .fetch_optional(&mut *conn)
    .await?;
    if current.as_deref().is_none_or(|c| is_newer(&p.version, c)) {
        crate::apps::add_release(
            conn, tenant_id, platform, &p.flavour, &p.version, &p.sha256, None, actor,
        )
        .await?;
    } else {
        sqlx::query(
            "INSERT INTO agent_releases (tenant_id, platform, flavour, version, sha256, is_current, created_by)
             VALUES ($1, $2, $3, $4, $5, false, $6) ON CONFLICT DO NOTHING",
        )
        .bind(tenant_id)
        .bind(platform)
        .bind(&p.flavour)
        .bind(&p.version)
        .bind(&p.sha256)
        .bind(actor)
        .execute(&mut *conn)
        .await?;
    }
    sqlx::query(
        "UPDATE agent_source_packages SET state = 'cached', cached_at = now(), error = NULL
          WHERE tenant_id = $1 AND sha256 = $2",
    )
    .bind(tenant_id)
    .bind(&p.sha256)
    .execute(conn)
    .await?;
    Ok(())
}

/// Newest listed (not yet stored) package per flavour that is newer than the flavour's current
/// agent release, or whose flavour has none, so the install scripts can name it and the first
/// device that asks gets it fetched. A package whose download failed for good never replaces a
/// stored release: an install script must not name a package nobody can get.
pub async fn uncached_newer_packages(
    pool: &PgPool,
    tenant_id: Uuid,
) -> sqlx::Result<Vec<(String, String, String)>> {
    let rows: Vec<(String, String, String, bool, Option<String>)> = sqlx::query_as(
        "SELECT p.flavour, p.version, p.sha256, p.state = 'failed', r.version
           FROM agent_source_packages p
           LEFT JOIN agent_releases r ON r.tenant_id = p.tenant_id AND r.flavour = p.flavour
                                     AND r.is_current
          WHERE p.tenant_id = $1 AND p.state <> 'cached'",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;
    let mut best: std::collections::BTreeMap<String, (String, String)> = Default::default();
    for (f, v, s, failed, current) in rows {
        if current.is_some_and(|c| failed || !is_newer(&v, &c)) {
            continue;
        }
        match best.get(&f) {
            Some((bv, _)) if !is_newer(&v, bv) => {}
            _ => {
                best.insert(f, (v, s));
            }
        }
    }
    Ok(best.into_iter().map(|(f, (v, s))| (f, v, s)).collect())
}

// ---------------------------------------------------------------------------------------------
// Rollout rules.

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct GroupRule {
    pub device_group_id: Uuid,
    pub mode: Option<String>,
    pub extra_delay_hours: i32,
    pub pin_version: Option<String>,
    pub updated_by: String,
    pub updated_at: DateTime<Utc>,
}

pub async fn group_rules(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<GroupRule>> {
    sqlx::query_as(
        "SELECT device_group_id, mode, extra_delay_hours, pin_version, updated_by, updated_at
           FROM agent_update_groups WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn set_group_rule(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    group_id: Uuid,
    mode: Option<&str>,
    extra_delay_hours: i32,
    pin_version: Option<&str>,
    actor: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO agent_update_groups (tenant_id, device_group_id, mode, extra_delay_hours, pin_version, updated_by)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (tenant_id, device_group_id) DO UPDATE SET mode = $3, extra_delay_hours = $4,
             pin_version = $5, updated_by = $6, updated_at = now()",
    )
    .bind(tenant_id)
    .bind(group_id)
    .bind(mode)
    .bind(extra_delay_hours)
    .bind(pin_version)
    .bind(actor)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn add_target(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    version: &str,
    device_id: Option<Uuid>,
    group_id: Option<Uuid>,
    actor: &str,
) -> sqlx::Result<Uuid> {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO agent_update_targets (id, tenant_id, version, device_id, device_group_id, created_by)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(version)
    .bind(device_id)
    .bind(group_id)
    .bind(actor)
    .execute(conn)
    .await?;
    Ok(id)
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Target {
    pub id: Uuid,
    pub version: String,
    pub device_id: Option<Uuid>,
    pub device_group_id: Option<Uuid>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

pub async fn recent_targets(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Target>> {
    sqlx::query_as(
        "SELECT id, version, device_id, device_group_id, created_by, created_at
           FROM agent_update_targets WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 100",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Global rollout settings (`agent_updates.*`) as read by the caller.
#[derive(Debug, Clone)]
pub struct Defaults {
    pub mode: RolloutMode,
    pub delay_hours: i64,
    pub spread_days: i64,
}

/// The rollout rule for one device: global defaults, its group's override and pin, and the
/// highest version sent to it or its group with Update now.
pub async fn rule_for_device(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
    group_id: Option<Uuid>,
    d: &Defaults,
) -> sqlx::Result<Rollout> {
    let mut rule = Rollout {
        mode: d.mode,
        delay_hours: d.delay_hours,
        spread_days: d.spread_days,
        pin: None,
        target: None,
    };
    if let Some(g) = group_id {
        let row: Option<(Option<String>, i32, Option<String>)> = sqlx::query_as(
            "SELECT mode, extra_delay_hours, pin_version FROM agent_update_groups
              WHERE tenant_id = $1 AND device_group_id = $2",
        )
        .bind(tenant_id)
        .bind(g)
        .fetch_optional(pool)
        .await?;
        if let Some((mode, extra, pin)) = row {
            if let Some(m) = mode.as_deref().map(RolloutMode::parse) {
                if m != RolloutMode::Unknown {
                    rule.mode = m;
                }
            }
            rule.delay_hours += extra as i64;
            rule.pin = pin;
        }
    }
    let versions: Vec<String> = sqlx::query_scalar(
        "SELECT version FROM agent_update_targets
          WHERE tenant_id = $1 AND (device_id = $2 OR ($3::uuid IS NOT NULL AND device_group_id = $3))",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(group_id)
    .fetch_all(pool)
    .await?;
    for v in versions {
        if rule.target.as_deref().is_none_or(|t| is_newer(&v, t)) {
            rule.target = Some(v);
        }
    }
    Ok(rule)
}

/// Halt (stop offering) or resume a signed release.
pub async fn set_halted(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    version: &str,
    halted_by: Option<&str>,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE signed_agent_releases SET halted_at = CASE WHEN $3::text IS NULL THEN NULL ELSE now() END,
                halted_by = $3 WHERE tenant_id = $1 AND version = $2",
    )
    .bind(tenant_id)
    .bind(version)
    .bind(halted_by)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// Versions halted for the tenant.
pub async fn halted(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<(String, DateTime<Utc>)>> {
    sqlx::query_as(
        "SELECT version, halted_at FROM signed_agent_releases WHERE tenant_id = $1 AND halted_at IS NOT NULL",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// The publisher replaced the packages of `version`: forget the ones the server had fetched, so
/// that the new ones can take their place (one package per version and flavour). Packages an admin
/// uploaded stay.
pub async fn forget_replaced(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    version: &str,
    hashes: &[String],
) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "DELETE FROM agent_releases
          WHERE tenant_id = $1 AND version = $2 AND sha256 <> ALL($3) AND created_by LIKE 'system:%'",
    )
    .bind(tenant_id)
    .bind(version)
    .bind(hashes)
    .execute(conn)
    .await?
    .rows_affected())
}

/// Active desktop devices whose agent doesn't take versions from the publisher's index yet: they
/// wait for a release signed by the tenant. `capability` is the one their agent needs as the index
/// is trusted now: `CAP_PUBLISHER_RELEASES` through the key manifest, `CAP_BUILTIN_PUBLISHER`
/// through MyDM's key built into agents.
pub async fn need_signed_release(
    pool: &PgPool,
    tenant_id: Uuid,
    capability: &str,
) -> sqlx::Result<i64> {
    sqlx::query_scalar(
        "SELECT count(*) FROM devices d
          WHERE d.tenant_id = $1 AND d.status = 'active' AND d.platform IN ('windows', 'linux', 'freebsd')
            AND NOT EXISTS (SELECT 1 FROM device_inventory i
                             WHERE i.device_id = d.id AND i.section = 'mdm'
                               AND i.data->'capabilities' ? $2)",
    )
    .bind(tenant_id)
    .bind(capability)
    .fetch_one(pool)
    .await
}

/// How many active desktop devices run each agent version.
pub async fn version_counts(
    pool: &PgPool,
    tenant_id: Uuid,
) -> sqlx::Result<Vec<(String, Option<String>, i64)>> {
    sqlx::query_as(
        "SELECT platform, agent_version, count(*) FROM devices
          WHERE tenant_id = $1 AND status = 'active' AND platform IN ('windows', 'linux', 'freebsd')
          GROUP BY platform, agent_version ORDER BY platform, agent_version",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

// ---------------------------------------------------------------------------------------------
// Server (container) updates.

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct ServerUpdate {
    pub id: Uuid,
    pub version: String,
    pub image: String,
    pub digest: String,
    pub from_version: String,
    pub status: String,
    pub message: Option<String>,
    pub automatic: bool,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

const SU_COLS: &str = "id, version, image, digest, from_version, status, message, automatic, created_by, created_at, updated_at";

pub async fn server_updates(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<ServerUpdate>> {
    sqlx::query_as(&format!(
        "SELECT {SU_COLS} FROM server_update_requests WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 20"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// The request the host updater should carry out: approved or started, newest first.
pub async fn open_server_update(
    pool: &PgPool,
    tenant_id: Uuid,
) -> sqlx::Result<Option<ServerUpdate>> {
    sqlx::query_as(&format!(
        "SELECT {SU_COLS} FROM server_update_requests WHERE tenant_id = $1 AND status IN ('approved', 'started')
          ORDER BY created_at DESC LIMIT 1"
    ))
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn add_server_update(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    version: &str,
    image: &str,
    digest: &str,
    from_version: &str,
    automatic: bool,
    actor: &str,
) -> sqlx::Result<ServerUpdate> {
    // One open request at a time: a new approval replaces one not started yet.
    sqlx::query(
        "UPDATE server_update_requests SET status = 'cancelled', updated_at = now()
          WHERE tenant_id = $1 AND status = 'approved'",
    )
    .bind(tenant_id)
    .execute(&mut *conn)
    .await?;
    sqlx::query_as(&format!(
        "INSERT INTO server_update_requests (id, tenant_id, version, image, digest, from_version, automatic, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING {SU_COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(version)
    .bind(image)
    .bind(digest)
    .bind(from_version)
    .bind(automatic)
    .bind(actor)
    .fetch_one(conn)
    .await
}

/// The host updater's report, an admin's cancel, or the server finding it already runs that version
/// or a newer one. Moves only forward: approved -> started | cancelled | superseded;
/// started -> done | failed | rolled_back | superseded.
pub async fn set_server_update_status(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    status: &str,
    message: Option<&str>,
) -> sqlx::Result<Option<ServerUpdate>> {
    let from: &[&str] = match status {
        "started" | "cancelled" => &["approved"],
        "done" | "failed" | "rolled_back" | "superseded" => &["approved", "started"],
        _ => &[],
    };
    sqlx::query_as(&format!(
        "UPDATE server_update_requests SET status = $3, message = $4, updated_at = now()
          WHERE tenant_id = $1 AND id = $2 AND status = ANY($5) RETURNING {SU_COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(status)
    .bind(message.map(|m| m.chars().take(1000).collect::<String>()))
    .bind(from.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    .fetch_optional(conn)
    .await
}

// ---------------------------------------------------------------------------------------------
// Trial, A/B and gradual deployment: one rollout row per release under automatic rollout.

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct RolloutRow {
    pub version: String,
    pub phase: String,
    pub phase_started_at: DateTime<Utc>,
    pub promoted_at: Option<DateTime<Utc>>,
    pub promoted_by: Option<String>,
    pub stats: Value,
    pub updated_at: DateTime<Utc>,
}

pub async fn rollouts(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<RolloutRow>> {
    sqlx::query_as(
        "SELECT version, phase, phase_started_at, promoted_at, promoted_by, stats, updated_at
           FROM agent_release_rollouts WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Create or move a release's rollout (`phase_started_at` changes only with the phase).
pub async fn set_rollout(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    version: &str,
    phase: &str,
    stats: &Value,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO agent_release_rollouts (tenant_id, version, phase, phase_started_at, stats)
         VALUES ($1, $2, $3, now(), $4)
         ON CONFLICT (tenant_id, version) DO UPDATE SET
             phase_started_at = CASE WHEN agent_release_rollouts.phase = $3
                                     THEN agent_release_rollouts.phase_started_at ELSE now() END,
             phase = $3, stats = $4, updated_at = now()",
    )
    .bind(tenant_id)
    .bind(version)
    .bind(phase)
    .bind(stats)
    .execute(conn)
    .await?;
    Ok(())
}

/// An admin's Promote: the release may leave its trial / A/B gate.
pub async fn promote(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    version: &str,
    by: &str,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE agent_release_rollouts SET promoted_at = now(), promoted_by = $3, updated_at = now()
          WHERE tenant_id = $1 AND version = $2 AND promoted_at IS NULL",
    )
    .bind(tenant_id)
    .bind(version)
    .bind(by)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// A device group by name or ID (the trial group setting).
pub async fn resolve_group(
    pool: &PgPool,
    tenant_id: Uuid,
    name_or_id: &str,
) -> sqlx::Result<Option<Uuid>> {
    let s = name_or_id.trim();
    if s.is_empty() {
        return Ok(None);
    }
    let id = Uuid::parse_str(s).ok();
    sqlx::query_scalar(
        "SELECT id FROM device_groups WHERE tenant_id = $1 AND deleted_at IS NULL
           AND (name = $2 OR id = $3) LIMIT 1",
    )
    .bind(tenant_id)
    .bind(s)
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// Health of one release: devices running it, devices that rolled it back, trial devices running
/// it, and the A/B comparison (compliant share of devices on it vs. the other desktop devices).
pub async fn release_health(
    pool: &PgPool,
    tenant_id: Uuid,
    version: &str,
    released_at: DateTime<Utc>,
    trial_group: Option<Uuid>,
) -> sqlx::Result<(mdm_core::updates::Health, Value)> {
    let (updated, updated_ok, others, others_ok, trial): (i64, i64, i64, i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE agent_version = $2),
                count(*) FILTER (WHERE agent_version = $2 AND compliance = 'compliant'),
                count(*) FILTER (WHERE agent_version IS DISTINCT FROM $2),
                count(*) FILTER (WHERE agent_version IS DISTINCT FROM $2 AND compliance = 'compliant'),
                count(*) FILTER (WHERE agent_version = $2 AND $3::uuid IS NOT NULL AND device_group_id = $3)
           FROM devices
          WHERE tenant_id = $1 AND status = 'active' AND platform IN ('windows', 'linux', 'freebsd')",
    )
    .bind(tenant_id)
    .bind(version)
    .bind(trial_group)
    .fetch_one(pool)
    .await?;
    // Rollbacks the agents reported (`agent_update_failed`, detail "update to <v> …").
    let failed: i64 = sqlx::query_scalar(
        "SELECT count(DISTINCT r.device_id) FROM device_reports r,
                jsonb_array_elements(CASE WHEN jsonb_typeof(r.events) = 'array' THEN r.events ELSE '[]' END) e
          WHERE r.tenant_id = $1 AND r.received_at >= $3
            AND e->>'event_type' = 'agent_update_failed'
            AND e->'data'->>'detail' LIKE 'update to ' || $2 || ' %'",
    )
    .bind(tenant_id)
    .bind(version)
    .bind(released_at)
    .fetch_one(pool)
    .await?;
    let pct = |a: i64, b: i64| if b > 0 { Some(a * 100 / b) } else { None };
    let h = mdm_core::updates::Health {
        updated: updated as u32,
        failed: failed as u32,
        trial_updated: trial as u32,
    };
    let stats = serde_json::json!({
        "updated": updated, "failed": failed, "trial_updated": trial,
        "failure_percent": h.failure_percent(),
        "b": {"devices": updated, "compliant_percent": pct(updated_ok, updated)},
        "a": {"devices": others, "compliant_percent": pct(others_ok, others)},
    });
    Ok((h, stats))
}

/// The deployment options from the settings, and the trial group's ID (when it exists).
pub async fn strategy(
    pool: &PgPool,
    tenant_id: Uuid,
    v: &crate::settings::Values,
) -> sqlx::Result<(mdm_core::updates::Strategy, Option<Uuid>)> {
    let trial = resolve_group(pool, tenant_id, &v.str("agent_updates.trial_group")).await?;
    let s = mdm_core::updates::Strategy {
        delay_hours: v.int("agent_updates.delay_hours"),
        trial: trial.is_some(),
        trial_hours: v.int("agent_updates.trial_hours"),
        trial_min_devices: v.int("agent_updates.trial_min_devices").max(0) as u32,
        ab_percent: v.int("agent_updates.ab_percent").clamp(0, 100) as u8,
        ab_hours: v.int("agent_updates.ab_hours"),
        require_promotion: v.bool("agent_updates.require_promotion"),
        max_failure_percent: v.int("agent_updates.max_failure_percent").clamp(0, 100) as u8,
        // A malformed list falls back to the linear spread (the console shows the setting).
        stages: mdm_core::updates::parse_stages(&v.str("agent_updates.stages")).unwrap_or_default(),
        spread_days: v.int("agent_updates.spread_days"),
    };
    Ok((s, trial))
}

/// Roll out now: the release skips its remaining phases (trial, A/B test, Promote, stages) and
/// goes to every device its group's rules allow. Not for a halted release.
pub async fn complete_now(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    version: &str,
    by: &str,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE agent_release_rollouts SET phase = 'complete', phase_started_at = now(),
                promoted_at = COALESCE(promoted_at, now()), promoted_by = COALESCE(promoted_by, $3),
                updated_at = now()
          WHERE tenant_id = $1 AND version = $2 AND phase NOT IN ('halted', 'complete')",
    )
    .bind(tenant_id)
    .bind(version)
    .bind(by)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}
