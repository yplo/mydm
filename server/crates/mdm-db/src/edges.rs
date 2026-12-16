// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Sites and their edges (docs/design/network-edge-and-staging-sites.md, phase 1): a site is a
//! branch location with the device groups it serves; an edge is a content cache there that joins
//! with a one-time token and then authenticates with its own credential (interim until the edge
//! certificate). Secrets are stored only as scheme-prefixed hashes (`mdm_core::secrets`).

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Site {
    pub id: Uuid,
    pub name: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Edge {
    pub id: Uuid,
    pub site_id: Uuid,
    pub name: String,
    pub url: String,
    pub status: String,
    pub join_expires_at: Option<DateTime<Utc>>,
    pub joined_at: Option<DateTime<Utc>>,
    pub last_seen_at: Option<DateTime<Utc>>,
    pub report: Value,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

const EDGE_COLS: &str = "id, site_id, name, url, status, join_expires_at, joined_at, \
     last_seen_at, report, created_by, created_at, revoked_at";

/// An edge as its own requests see it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct EdgeIdentity {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub site_id: Uuid,
    /// The credential used was the next one of a rotation (the old one is dropped then).
    pub used_next: bool,
}

pub async fn create_site(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    name: &str,
) -> sqlx::Result<Option<Site>> {
    sqlx::query_as(
        "INSERT INTO sites (id, tenant_id, name) VALUES ($1, $2, $3)
         ON CONFLICT (tenant_id, name) WHERE deleted_at IS NULL DO NOTHING
         RETURNING id, name, created_at",
    )
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(name)
    .fetch_optional(conn)
    .await
}

pub async fn list_sites(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Site>> {
    sqlx::query_as(
        "SELECT id, name, created_at FROM sites
          WHERE tenant_id = $1 AND deleted_at IS NULL ORDER BY name",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn site(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<Site>> {
    sqlx::query_as(
        "SELECT id, name, created_at FROM sites
          WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(conn)
    .await
}

/// Rename a site; false when another site has the name.
pub async fn rename_site(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    name: &str,
) -> sqlx::Result<bool> {
    let taken: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM sites WHERE tenant_id = $1 AND name = $2 AND id <> $3
                          AND deleted_at IS NULL)",
    )
    .bind(tenant_id)
    .bind(name)
    .bind(id)
    .fetch_one(&mut *conn)
    .await?;
    if taken {
        return Ok(false);
    }
    sqlx::query("UPDATE sites SET name = $3 WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_id)
        .bind(id)
        .bind(name)
        .execute(conn)
        .await?;
    Ok(true)
}

/// Delete a site: its groups are released and its edges revoked.
pub async fn delete_site(conn: &mut PgConnection, tenant_id: Uuid, id: Uuid) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE issued_certs SET revoked_at = now(), revocation_reason = 'site deleted'
          WHERE tenant_id = $1 AND revoked_at IS NULL
            AND edge_id IN (SELECT id FROM edges WHERE tenant_id = $1 AND site_id = $2)",
    )
    .bind(tenant_id)
    .bind(id)
    .execute(&mut *conn)
    .await?;
    sqlx::query("DELETE FROM site_groups WHERE tenant_id = $1 AND site_id = $2")
        .bind(tenant_id)
        .bind(id)
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "UPDATE edges SET status = 'revoked', revoked_at = now(), join_hash = NULL,
                credential_hash = NULL, next_credential_hash = NULL
          WHERE tenant_id = $1 AND site_id = $2 AND status <> 'revoked'",
    )
    .bind(tenant_id)
    .bind(id)
    .execute(&mut *conn)
    .await?;
    sqlx::query("UPDATE sites SET deleted_at = now() WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_id)
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

pub async fn site_groups(pool: &PgPool, tenant_id: Uuid, site_id: Uuid) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar(
        "SELECT group_id FROM site_groups WHERE tenant_id = $1 AND site_id = $2 ORDER BY group_id",
    )
    .bind(tenant_id)
    .bind(site_id)
    .fetch_all(pool)
    .await
}

/// Set the groups a site serves. A group already served by another site moves to this one.
pub async fn set_site_groups(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    site_id: Uuid,
    groups: &[Uuid],
) -> sqlx::Result<()> {
    sqlx::query(
        "DELETE FROM site_groups WHERE tenant_id = $1 AND (site_id = $2 OR group_id = ANY($3))",
    )
    .bind(tenant_id)
    .bind(site_id)
    .bind(groups)
    .execute(&mut *conn)
    .await?;
    for g in groups {
        sqlx::query("INSERT INTO site_groups (tenant_id, site_id, group_id) VALUES ($1, $2, $3)")
            .bind(tenant_id)
            .bind(site_id)
            .bind(g)
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

/// A new edge waiting to join with the token whose hash is `join_hash`.
#[allow(clippy::too_many_arguments)]
pub async fn create_edge(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    site_id: Uuid,
    name: &str,
    url: &str,
    join_hash: &str,
    join_expires_at: DateTime<Utc>,
    created_by: &str,
) -> sqlx::Result<Option<Edge>> {
    sqlx::query_as(&format!(
        "INSERT INTO edges (id, tenant_id, site_id, name, url, join_hash, join_expires_at, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (tenant_id, name) WHERE status <> 'revoked' DO NOTHING
         RETURNING {EDGE_COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(site_id)
    .bind(name)
    .bind(url)
    .bind(join_hash)
    .bind(join_expires_at)
    .bind(created_by)
    .fetch_optional(conn)
    .await
}

pub async fn list_edges(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Edge>> {
    sqlx::query_as(&format!(
        "SELECT {EDGE_COLS} FROM edges WHERE tenant_id = $1 ORDER BY name, created_at"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn edge(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<Edge>> {
    sqlx::query_as(&format!(
        "SELECT {EDGE_COLS} FROM edges WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(conn)
    .await
}

/// A new join token for an edge that hasn't joined (or lost its credential): `pending` again.
pub async fn renew_join(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    join_hash: &str,
    expires_at: DateTime<Utc>,
) -> sqlx::Result<bool> {
    revoke_certs(&mut *conn, tenant_id, id, "new join token").await?;
    let n = sqlx::query(
        "UPDATE edges SET join_hash = $3, join_expires_at = $4, status = 'pending',
                credential_hash = NULL, next_credential_hash = NULL
          WHERE tenant_id = $1 AND id = $2 AND status <> 'revoked'",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(join_hash)
    .bind(expires_at)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n == 1)
}

pub async fn revoke_edge(conn: &mut PgConnection, tenant_id: Uuid, id: Uuid) -> sqlx::Result<bool> {
    revoke_certs(&mut *conn, tenant_id, id, "edge revoked").await?;
    let n = sqlx::query(
        "UPDATE edges SET status = 'revoked', revoked_at = now(), join_hash = NULL,
                credential_hash = NULL, next_credential_hash = NULL
          WHERE tenant_id = $1 AND id = $2 AND status <> 'revoked'",
    )
    .bind(tenant_id)
    .bind(id)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Join: the unexpired token (any of its hashes under the known schemes) is used up and the
/// edge gets its credential. None when no pending edge has the token.
pub async fn join(
    conn: &mut PgConnection,
    join_hashes: &[String],
    credential_hash: &str,
) -> sqlx::Result<Option<EdgeIdentity>> {
    sqlx::query_as(
        "UPDATE edges SET status = 'active', join_hash = NULL, join_expires_at = NULL,
                credential_hash = $2, next_credential_hash = NULL, joined_at = now(),
                last_seen_at = now()
          WHERE join_hash = ANY($1) AND status = 'pending' AND join_expires_at > now()
          RETURNING id, tenant_id, site_id, false AS used_next",
    )
    .bind(join_hashes)
    .bind(credential_hash)
    .fetch_optional(conn)
    .await
}

/// The active edge whose current or next credential has one of these hashes.
pub async fn find_by_credential(
    pool: &PgPool,
    hashes: &[String],
) -> sqlx::Result<Option<EdgeIdentity>> {
    sqlx::query_as(
        "SELECT id, tenant_id, site_id, coalesce(next_credential_hash = ANY($1), false) AS used_next FROM edges
          WHERE status = 'active' AND (credential_hash = ANY($1) OR next_credential_hash = ANY($1))",
    )
    .bind(hashes)
    .fetch_optional(pool)
    .await
}

/// The next credential of a rotation; the current one stays valid until the next is used.
pub async fn set_next_credential(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    next_hash: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE edges SET next_credential_hash = $3 WHERE tenant_id = $1 AND id = $2 AND status = 'active'",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(next_hash)
    .execute(conn)
    .await?;
    Ok(())
}

/// The next credential was used: it becomes the only one.
pub async fn promote_next_credential(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE edges SET credential_hash = next_credential_hash, next_credential_hash = NULL
          WHERE tenant_id = $1 AND id = $2 AND next_credential_hash IS NOT NULL",
    )
    .bind(tenant_id)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn record_report(
    pool: &PgPool,
    tenant_id: Uuid,
    id: Uuid,
    report: &Value,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE edges SET last_seen_at = now(), report = $3 WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(report)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn touch(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<()> {
    sqlx::query("UPDATE edges SET last_seen_at = now() WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_id)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

/// The signed envelopes of the policy versions assigned to a site's groups (their payloads name
/// the content the site's devices need).
pub async fn site_envelopes(
    pool: &PgPool,
    tenant_id: Uuid,
    site_id: Uuid,
) -> sqlx::Result<Vec<Value>> {
    sqlx::query_scalar(
        "SELECT DISTINCT ON (v.policy_id, v.version) v.envelope
           FROM site_groups s
           JOIN group_policy_assignments a ON a.tenant_id = s.tenant_id AND a.group_id = s.group_id
           JOIN policy_versions v ON v.tenant_id = a.tenant_id AND v.policy_id = a.policy_id
                                 AND v.version = a.version
          WHERE s.tenant_id = $1 AND s.site_id = $2",
    )
    .bind(tenant_id)
    .bind(site_id)
    .fetch_all(pool)
    .await
}

/// The hashes and sizes of current agent packages (desktop and Android).
pub async fn current_agent_blobs(
    pool: &PgPool,
    tenant_id: Uuid,
) -> sqlx::Result<Vec<(String, i64)>> {
    sqlx::query_as(
        "SELECT DISTINCT r.sha256, b.size FROM agent_releases r
           JOIN content_blobs b ON b.tenant_id = r.tenant_id AND b.sha256 = r.sha256
          WHERE r.tenant_id = $1 AND r.is_current",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Of these hashes, the ones in the tenant's content store, with their sizes.
pub async fn stored_sizes(
    pool: &PgPool,
    tenant_id: Uuid,
    hashes: &[String],
) -> sqlx::Result<Vec<(String, i64)>> {
    sqlx::query_as(
        "SELECT sha256, size FROM content_blobs WHERE tenant_id = $1 AND sha256 = ANY($2)",
    )
    .bind(tenant_id)
    .bind(hashes)
    .fetch_all(pool)
    .await
}

/// A site's managed policy state (deleted sites too): name, deleted, policy, last published list.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SitePolicy {
    pub name: String,
    pub deleted: bool,
    pub policy_id: Option<Uuid>,
    pub published_sources: Option<Value>,
}

pub async fn site_policy(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    site_id: Uuid,
) -> sqlx::Result<Option<SitePolicy>> {
    sqlx::query_as(
        "SELECT name, deleted_at IS NOT NULL AS deleted, policy_id, published_sources FROM sites
          WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(site_id)
    .fetch_optional(conn)
    .await
}

pub async fn set_site_policy(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    site_id: Uuid,
    policy_id: Uuid,
    published: Option<&Value>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE sites SET policy_id = $3, published_sources = coalesce($4, published_sources)
          WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(site_id)
    .bind(policy_id)
    .bind(published)
    .execute(conn)
    .await?;
    Ok(())
}

/// The addresses of a site's edges that aren't revoked, in name order.
pub async fn site_urls(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    site_id: Uuid,
) -> sqlx::Result<Vec<String>> {
    sqlx::query_scalar(
        "SELECT url FROM edges WHERE tenant_id = $1 AND site_id = $2 AND status <> 'revoked'
          ORDER BY name, created_at",
    )
    .bind(tenant_id)
    .bind(site_id)
    .fetch_all(conn)
    .await
}

/// The site's groups, inside the caller's transaction.
pub async fn site_groups_in(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    site_id: Uuid,
) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar("SELECT group_id FROM site_groups WHERE tenant_id = $1 AND site_id = $2")
        .bind(tenant_id)
        .bind(site_id)
        .fetch_all(conn)
        .await
}

/// The groups a policy is assigned to.
pub async fn groups_with_policy(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    policy_id: Uuid,
) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar(
        "SELECT DISTINCT group_id FROM group_policy_assignments WHERE tenant_id = $1 AND policy_id = $2",
    )
    .bind(tenant_id)
    .bind(policy_id)
    .fetch_all(conn)
    .await
}

/// The latest published version of a policy.
pub async fn latest_version(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    policy_id: Uuid,
) -> sqlx::Result<Option<i64>> {
    sqlx::query_scalar(
        "SELECT max(version) FROM policy_versions WHERE tenant_id = $1 AND policy_id = $2",
    )
    .bind(tenant_id)
    .bind(policy_id)
    .fetch_one(conn)
    .await
}

/// Record an edge certificate (exact SHA-256, like device certificates).
#[allow(clippy::too_many_arguments)]
pub async fn record_cert(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    ca_id: Uuid,
    edge_id: Uuid,
    sha: &str,
    serial_hex: &str,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO issued_certs (sha256, tenant_id, ca_id, edge_id, serial_hex, subject, not_before, not_after)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(sha)
    .bind(tenant_id)
    .bind(ca_id)
    .bind(edge_id)
    .bind(serial_hex)
    .bind(format!("edge:{edge_id}"))
    .bind(not_before)
    .bind(not_after)
    .execute(conn)
    .await?;
    Ok(())
}

/// The active edge whose live (not revoked, not expired) certificate has this SHA-256.
pub async fn find_by_cert(pool: &PgPool, sha: &str) -> sqlx::Result<Option<EdgeIdentity>> {
    sqlx::query_as(
        "SELECT e.id, e.tenant_id, e.site_id, false AS used_next
           FROM issued_certs c JOIN edges e ON e.id = c.edge_id AND e.tenant_id = c.tenant_id
          WHERE c.sha256 = $1 AND c.revoked_at IS NULL AND c.not_after > now()
            AND e.status = 'active'",
    )
    .bind(sha)
    .fetch_optional(pool)
    .await
}

/// Revoke every certificate of an edge (immediate: logins check the exact SHA-256 live).
pub async fn revoke_certs(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    edge_id: Uuid,
    reason: &str,
) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "UPDATE issued_certs SET revoked_at = now(), revocation_reason = $3
          WHERE tenant_id = $1 AND edge_id = $2 AND revoked_at IS NULL",
    )
    .bind(tenant_id)
    .bind(edge_id)
    .bind(reason)
    .execute(conn)
    .await?
    .rows_affected())
}

/// The edge of a tenant that devices reach at `url` (not revoked).
pub async fn edge_by_url(pool: &PgPool, tenant_id: Uuid, url: &str) -> sqlx::Result<Option<Uuid>> {
    sqlx::query_scalar(
        "SELECT id FROM edges WHERE tenant_id = $1 AND url = $2 AND status <> 'revoked'
          ORDER BY created_at DESC LIMIT 1",
    )
    .bind(tenant_id)
    .bind(url)
    .fetch_optional(pool)
    .await
}

/// Record one device's report about an edge.
pub async fn insert_report(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    edge_id: Uuid,
    device_id: Uuid,
    kind: &str,
    sha256: Option<&str>,
    detail: Option<&str>,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO edge_reports (tenant_id, edge_id, device_id, kind, sha256, detail)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(tenant_id)
    .bind(edge_id)
    .bind(device_id)
    .bind(kind)
    .bind(sha256)
    .bind(detail)
    .execute(conn)
    .await?;
    Ok(())
}

/// How many different devices reported a hash mismatch for an edge in the last 24 hours.
pub async fn mismatch_devices(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    edge_id: Uuid,
) -> sqlx::Result<i64> {
    sqlx::query_scalar(
        "SELECT count(DISTINCT device_id) FROM edge_reports
          WHERE tenant_id = $1 AND edge_id = $2 AND kind = 'hash_mismatch'
            AND at > now() - interval '24 hours'",
    )
    .bind(tenant_id)
    .bind(edge_id)
    .fetch_one(conn)
    .await
}

/// Reports of the last 24 hours per edge: (edge, kind, reports, devices).
pub async fn report_summary(
    pool: &PgPool,
    tenant_id: Uuid,
) -> sqlx::Result<Vec<(Uuid, String, i64, i64)>> {
    sqlx::query_as(
        "SELECT edge_id, kind, count(*), count(DISTINCT device_id) FROM edge_reports
          WHERE tenant_id = $1 AND at > now() - interval '24 hours'
          GROUP BY edge_id, kind",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Every live site of a tenant (for the reconcile loop).
pub async fn site_ids(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar("SELECT id FROM sites WHERE tenant_id = $1 AND (deleted_at IS NULL OR policy_id IS NOT NULL)")
        .bind(tenant_id)
        .fetch_all(pool)
        .await
}

/// Audit action the old database-connected edge (`MDM_ROLE=edge` without `MDM_SERVER_URL`) writes
/// when it starts and daily while it runs, so admins see on the central server that one still runs
/// (docs/design/network-edge-and-staging-sites.md, "Migration"; deprecated, removed in a later
/// release).
pub const LEGACY_EDGE_ACTION: &str = "edge.legacy_running";

/// What the old edge logs, and what the upgrade check tells admins after the host names.
pub const LEGACY_EDGE_WARNING: &str = "this old edge uses the central database, which is \
     deprecated and goes in a later release; set MDM_SERVER_URL and join it again as a new edge \
     from Settings → Sites";

/// How often a running old edge notes itself again, so the upgrade check (which looks back 7
/// days) keeps showing it however long it runs without a restart.
pub const LEGACY_EDGE_NOTE_EVERY: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

/// Note that an old database-connected edge runs on `host`: one audit entry per host and
/// 12 hours, so a service that restarts often doesn't fill the log. `true` when it wrote one.
pub async fn note_legacy_edge(pool: &PgPool, tenant_id: Uuid, host: &str) -> sqlx::Result<bool> {
    let mut tx = pool.begin().await?;
    let target = format!("edge-host:{host}");
    let recent: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM audit_log WHERE tenant_id = $1 AND action = $2
                          AND target = $3 AND at > now() - interval '12 hours')",
    )
    .bind(tenant_id)
    .bind(LEGACY_EDGE_ACTION)
    .bind(&target)
    .fetch_one(&mut *tx)
    .await?;
    if recent {
        return Ok(false);
    }
    crate::audit::append(
        &mut tx,
        tenant_id,
        "system:edge",
        LEGACY_EDGE_ACTION,
        &target,
        serde_json::json!({"host": host}),
    )
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// Hosts where an old database-connected edge started within the last `days` days, with the
/// last time each did, newest first.
pub async fn legacy_edges_seen(
    pool: &PgPool,
    tenant_id: Uuid,
    days: i32,
) -> sqlx::Result<Vec<(String, DateTime<Utc>)>> {
    sqlx::query_as(
        "SELECT coalesce(detail->>'host', target), max(at) FROM audit_log
          WHERE tenant_id = $1 AND action = $2 AND at > now() - make_interval(days => $3)
          GROUP BY 1 ORDER BY 2 DESC",
    )
    .bind(tenant_id)
    .bind(LEGACY_EDGE_ACTION)
    .bind(days)
    .fetch_all(pool)
    .await
}
