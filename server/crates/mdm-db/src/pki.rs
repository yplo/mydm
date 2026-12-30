// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Certificate authorities and issued certificates (PLAN.md, "Built-in certificate authority").

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgExecutor, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Ca {
    pub id: Uuid,
    pub role: String,
    pub status: String,
    pub csr_pem: Option<String>,
    pub cert_pem: Option<String>,
    pub cert_sha256: Option<String>,
    #[serde(skip)]
    pub key_kek_kid: Option<String>,
    #[serde(skip)]
    pub key_wrapped: Option<String>,
    pub not_after: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub activated_at: Option<DateTime<Utc>>,
    /// Roots only: this root's name and key signed by the root before it
    /// (docs/design/root-ca-rotation.md).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cross_cert_pem: Option<String>,
    /// `ecdsa` or `rsa`: the chain this CA belongs to (`mdm_pki::KeyFamily`).
    pub key_family: String,
    /// Since when Windows devices refuse everything below this revoked CA
    /// (docs/design/untrusted-certificates.md).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked_by: Option<String>,
    /// When it was chosen to block it or not; without it on a revoked CA nobody has chosen yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_decided_at: Option<DateTime<Utc>>,
}

/// The family agents use and every call without one means.
pub const ECDSA: &str = "ecdsa";

const COLS: &str = "id, role, status, csr_pem, cert_pem, cert_sha256, key_kek_kid, key_wrapped, not_after, created_at, activated_at, cross_cert_pem, key_family, blocked_at, blocked_by, block_decided_at";

/// A root: `active` when it is the tenant's first, else `next` (docs/design/root-ca-rotation.md).
#[allow(clippy::too_many_arguments)]
pub async fn insert_root(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    cert_pem: &str,
    cross_cert_pem: Option<&str>,
    sha: &str,
    not_after: DateTime<Utc>,
    status: &str,
    actor: &str,
    family: &str,
) -> sqlx::Result<Ca> {
    sqlx::query_as(&format!(
        "INSERT INTO cert_authorities (id, tenant_id, role, status, cert_pem, cross_cert_pem, cert_sha256, not_after, created_by, activated_at, key_family)
         VALUES ($1, $2, 'root', $3, $4, $5, $6, $7, $8, CASE WHEN $3 = 'active' THEN now() END, $9) RETURNING {COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(status)
    .bind(cert_pem)
    .bind(cross_cert_pem)
    .bind(sha)
    .bind(not_after)
    .bind(actor)
    .bind(family)
    .fetch_one(conn)
    .await
}

/// Every root of a tenant's `family`, oldest first, locked until the transaction ends: root changes of one
/// tenant happen one after the other.
pub async fn lock_roots(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    family: &str,
) -> sqlx::Result<Vec<Ca>> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('pki_roots:' || $1::text, 0))")
        .bind(tenant_id)
        .execute(&mut *conn)
        .await?;
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM cert_authorities WHERE tenant_id = $1 AND role = 'root' AND key_family = $2
          ORDER BY created_at"
    ))
    .bind(tenant_id)
    .bind(family)
    .fetch_all(conn)
    .await
}

/// Add the cross-signed certificate a root was registered without.
pub async fn set_cross_cert(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    pem: &str,
) -> sqlx::Result<Ca> {
    sqlx::query_as(&format!(
        "UPDATE cert_authorities SET cross_cert_pem = $3
          WHERE tenant_id = $1 AND id = $2 AND role = 'root' RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(pem)
    .fetch_one(conn)
    .await
}

/// Who registered a CA.
pub async fn created_by(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar("SELECT created_by FROM cert_authorities WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_id)
        .bind(id)
        .fetch_optional(conn)
        .await
}

/// Make a root the active one; the one before in its family turns `retiring`.
pub async fn switch_root(conn: &mut PgConnection, tenant_id: Uuid, id: Uuid) -> sqlx::Result<Ca> {
    sqlx::query(
        "UPDATE cert_authorities SET status = 'retiring'
          WHERE tenant_id = $1 AND role = 'root' AND status = 'active' AND id <> $2
            AND key_family = (SELECT key_family FROM cert_authorities WHERE id = $2)",
    )
    .bind(tenant_id)
    .bind(id)
    .execute(&mut *conn)
    .await?;
    sqlx::query_as(&format!(
        "UPDATE cert_authorities SET status = 'active', activated_at = COALESCE(activated_at, now())
          WHERE tenant_id = $1 AND id = $2 AND role = 'root' RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_one(conn)
    .await
}

/// End a root: `retired` or `revoked`.
pub async fn end_root(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    status: &str,
) -> sqlx::Result<Ca> {
    sqlx::query_as(&format!(
        "UPDATE cert_authorities SET status = $3
          WHERE tenant_id = $1 AND id = $2 AND role = 'root' RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(status)
    .fetch_one(conn)
    .await
}

/// The newest signed list of trusted roots (`server_trust@1`, contract §50): version and envelope.
pub async fn latest_server_trust(
    ex: impl sqlx::PgExecutor<'_>,
    tenant_id: Uuid,
) -> sqlx::Result<Option<(i64, serde_json::Value)>> {
    sqlx::query_as(
        "SELECT version, envelope FROM server_trust_versions WHERE tenant_id = $1
          ORDER BY version DESC LIMIT 1",
    )
    .bind(tenant_id)
    .fetch_optional(ex)
    .await
}

/// Store a new list. A version that exists already is an error: another caller was first.
pub async fn insert_server_trust(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    version: i64,
    envelope: &serde_json::Value,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO server_trust_versions (tenant_id, version, envelope) VALUES ($1, $2, $3)",
    )
    .bind(tenant_id)
    .bind(version)
    .bind(envelope)
    .execute(conn)
    .await?;
    Ok(())
}

/// The list version a device says it is done with (the sync query's `st`).
pub async fn report_server_trust(
    conn: &mut PgConnection,
    device_id: Uuid,
    version: i64,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE devices SET server_trust_version = $2
          WHERE id = $1 AND server_trust_version IS DISTINCT FROM $2",
    )
    .bind(device_id)
    .bind(version)
    .execute(conn)
    .await?;
    Ok(())
}

/// Active devices by how far they are with the newest list.
#[derive(Debug, Clone, Copy, Default, Serialize, FromRow)]
pub struct TrustCounts {
    /// Done with the newest list.
    pub current: i64,
    /// Their agent knows the list but hasn't finished the newest one.
    pub behind: i64,
    /// Their agent is too old to say.
    pub not_reported: i64,
}

pub async fn trust_counts(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    version: i64,
) -> sqlx::Result<TrustCounts> {
    sqlx::query_as(
        "SELECT count(*) FILTER (WHERE server_trust_version >= $2) AS current,
                count(*) FILTER (WHERE server_trust_version < $2) AS behind,
                count(*) FILTER (WHERE server_trust_version IS NULL) AS not_reported
           FROM devices WHERE tenant_id = $1 AND status = 'active'",
    )
    .bind(tenant_id)
    .bind(version)
    .fetch_one(conn)
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn insert_pending(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    role: &str,
    csr_pem: &str,
    kek_kid: &str,
    wrapped: &str,
    actor: &str,
    family: &str,
) -> sqlx::Result<Ca> {
    sqlx::query_as(&format!(
        "INSERT INTO cert_authorities (id, tenant_id, role, status, csr_pem, key_kek_kid, key_wrapped, created_by, key_family)
         VALUES ($1, $2, $3, 'pending', $4, $5, $6, $7, $8) RETURNING {COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(role)
    .bind(csr_pem)
    .bind(kek_kid)
    .bind(wrapped)
    .bind(actor)
    .bind(family)
    .fetch_one(conn)
    .await
}

/// Make a pending intermediate active with its signed certificate; the previous active one of that
/// role and key family is retired (its issued certificates stay valid until they expire).
pub async fn activate(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    cert_pem: &str,
    sha: &str,
    not_after: DateTime<Utc>,
) -> sqlx::Result<Option<Ca>> {
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT role, key_family FROM cert_authorities WHERE tenant_id = $1 AND id = $2 AND status = 'pending' FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((role, family)) = row else {
        return Ok(None);
    };
    sqlx::query("UPDATE cert_authorities SET status = 'retired' WHERE tenant_id = $1 AND role = $2 AND key_family = $3 AND status = 'active'")
        .bind(tenant_id)
        .bind(&role)
        .bind(&family)
        .execute(&mut *conn)
        .await?;
    sqlx::query_as(&format!(
        "UPDATE cert_authorities SET status = 'active', cert_pem = $3, cert_sha256 = $4, not_after = $5, activated_at = now()
          WHERE tenant_id = $1 AND id = $2 RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(cert_pem)
    .bind(sha)
    .bind(not_after)
    .fetch_optional(conn)
    .await
}

pub async fn list(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Ca>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM cert_authorities WHERE tenant_id = $1 ORDER BY role, created_at"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn get(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<Option<Ca>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM cert_authorities WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// The active CA of a role in the ECDSA chain (the one agents use).
pub async fn active(
    ex: impl sqlx::PgExecutor<'_>,
    tenant_id: Uuid,
    role: &str,
) -> sqlx::Result<Option<Ca>> {
    active_in(ex, tenant_id, role, ECDSA).await
}

/// The active CA of a role in a key family's chain.
pub async fn active_in(
    ex: impl sqlx::PgExecutor<'_>,
    tenant_id: Uuid,
    role: &str,
    family: &str,
) -> sqlx::Result<Option<Ca>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM cert_authorities WHERE tenant_id = $1 AND role = $2 AND status = 'active'
            AND key_family = $3
          ORDER BY activated_at DESC LIMIT 1"
    ))
    .bind(tenant_id)
    .bind(role)
    .bind(family)
    .fetch_optional(ex)
    .await
}

/// Every revoked CA certificate of a tenant (roots and intermediates, both key families), oldest
/// first, as its SHA-256 and PEM: what the signed list tells devices to refuse (contract §50.6).
pub async fn revoked_certs(
    conn: &mut PgConnection,
    tenant_id: Uuid,
) -> sqlx::Result<Vec<(String, String)>> {
    sqlx::query_as(
        "SELECT lower(cert_sha256), cert_pem FROM cert_authorities
          WHERE tenant_id = $1 AND status = 'revoked' AND cert_sha256 IS NOT NULL
            AND cert_pem IS NOT NULL
          ORDER BY created_at, id",
    )
    .bind(tenant_id)
    .fetch_all(conn)
    .await
}

/// Every root of a tenant's ECDSA chain, oldest first, whatever its status.
pub async fn all_roots(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Ca>> {
    all_roots_in(pool, tenant_id, ECDSA).await
}

/// Every root of a tenant's `family`, oldest first, whatever its status.
pub async fn all_roots_in(pool: &PgPool, tenant_id: Uuid, family: &str) -> sqlx::Result<Vec<Ca>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM cert_authorities WHERE tenant_id = $1 AND role = 'root' AND key_family = $2
          ORDER BY created_at"
    ))
    .bind(tenant_id)
    .bind(family)
    .fetch_all(pool)
    .await
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct IssuedCert {
    pub sha256: String,
    pub tenant_id: Uuid,
    pub ca_id: Uuid,
    pub device_id: Option<Uuid>,
    pub serial_hex: String,
    pub subject: String,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[allow(clippy::too_many_arguments)]
pub async fn record_issued(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    ca_id: Uuid,
    device_id: Option<Uuid>,
    sha: &str,
    serial_hex: &str,
    subject: &str,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO issued_certs (sha256, tenant_id, ca_id, device_id, serial_hex, subject, not_before, not_after)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(sha)
    .bind(tenant_id)
    .bind(ca_id)
    .bind(device_id)
    .bind(serial_hex)
    .bind(subject)
    .bind(not_before)
    .bind(not_after)
    .execute(conn)
    .await?;
    Ok(())
}

/// A live device certificate by fingerprint (not revoked, not expired).
pub async fn live_device_cert(pool: &PgPool, sha: &str) -> sqlx::Result<Option<IssuedCert>> {
    sqlx::query_as(
        "SELECT sha256, tenant_id, ca_id, device_id, serial_hex, subject, not_before, not_after, revoked_at
           FROM issued_certs
          WHERE sha256 = $1 AND revoked_at IS NULL AND not_after > now() AND device_id IS NOT NULL",
    )
    .bind(sha)
    .fetch_optional(pool)
    .await
}

/// Revoke everything MyDM issued to a device: its identity and its network certificates.
pub async fn revoke_device(
    conn: &mut PgConnection,
    device_id: Uuid,
    reason: &str,
) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "UPDATE issued_certs SET revoked_at = now(), revocation_reason = $2
          WHERE (device_id = $1 OR network_device_id = $1) AND revoked_at IS NULL",
    )
    .bind(device_id)
    .bind(reason)
    .execute(conn)
    .await?
    .rows_affected())
}

pub async fn set_device_fingerprint(
    conn: &mut PgConnection,
    device_id: Uuid,
    sha: &str,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE devices SET cert_fingerprint = $2 WHERE id = $1")
        .bind(device_id)
        .bind(sha)
        .execute(conn)
        .await?;
    Ok(())
}

pub async fn issued_count(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<i64> {
    sqlx::query_scalar("SELECT count(*) FROM issued_certs WHERE tenant_id = $1 AND revoked_at IS NULL AND not_after > now()")
        .bind(tenant_id)
        .fetch_one(pool)
        .await
}

/// A device certificate for the recovery path: not revoked, expiry ignored (PLAN.md, Expired
/// certificates and reconnecting).
pub async fn recoverable_device_cert(pool: &PgPool, sha: &str) -> sqlx::Result<Option<IssuedCert>> {
    sqlx::query_as(
        "SELECT sha256, tenant_id, ca_id, device_id, serial_hex, subject, not_before, not_after, revoked_at
           FROM issued_certs
          WHERE sha256 = $1 AND revoked_at IS NULL AND device_id IS NOT NULL",
    )
    .bind(sha)
    .fetch_optional(pool)
    .await
}

/// Revoked, still unexpired certificates of one CA, for its CRL: (serial hex, revoked at).
pub async fn revoked_for_crl(
    pool: &PgPool,
    ca_id: Uuid,
) -> sqlx::Result<Vec<(String, DateTime<Utc>)>> {
    sqlx::query_as(
        "SELECT serial_hex, revoked_at FROM issued_certs
          WHERE ca_id = $1 AND revoked_at IS NOT NULL AND not_after > now() - interval '1 day'
         UNION ALL
         SELECT serial_hex, retired_at FROM signing_certs
          WHERE ca_id = $1 AND status = 'revoked' AND retired_at IS NOT NULL
            AND not_after > now() - interval '1 day'
          ORDER BY 2",
    )
    .bind(ca_id)
    .fetch_all(pool)
    .await
}

/// A CA by id in any tenant, with its tenant (for the public CRL URL).
pub async fn any_tenant(pool: &PgPool, id: Uuid) -> sqlx::Result<Option<(Uuid, Ca)>> {
    let tenant: Option<Uuid> =
        sqlx::query_scalar("SELECT tenant_id FROM cert_authorities WHERE id = $1")
            .bind(id)
            .fetch_optional(pool)
            .await?;
    match tenant {
        Some(t) => Ok(get(pool, t, id).await?.map(|c| (t, c))),
        None => Ok(None),
    }
}

/// How the certificates MyDM issued stand, per kind of holder (`device`, `edge`, `staging`, `network`):
/// each holder's newest certificate that isn't revoked, of holders still in use (devices not
/// retired, edges and staging machines not revoked). A holder renews before its certificate ends,
/// so an ending or ended one usually means a device that hasn't been online for a long time
/// (docs/design/root-ca-rotation.md, "Certificate health").
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct IssuedHealth {
    pub kind: String,
    /// Valid for more than the warning time.
    pub valid: i64,
    /// Valid, but ends within the warning time.
    pub ending_soon: i64,
    /// Ended and not renewed.
    pub ended: i64,
}

pub async fn issued_health(
    pool: &PgPool,
    tenant_id: Uuid,
    warn_days: i32,
) -> sqlx::Result<Vec<IssuedHealth>> {
    sqlx::query_as(
        "WITH held AS (
            SELECT CASE WHEN c.device_id IS NOT NULL THEN 'device'
                        WHEN c.edge_id IS NOT NULL THEN 'edge'
                        WHEN c.staging_id IS NOT NULL THEN 'staging'
                        WHEN c.network_device_id IS NOT NULL THEN 'network' END AS kind,
                   coalesce(c.device_id, c.edge_id, c.staging_id, c.network_device_id) AS holder,
                   c.not_after
              FROM issued_certs c
              LEFT JOIN devices d ON d.id = coalesce(c.device_id, c.network_device_id)
              LEFT JOIN edges e ON e.id = c.edge_id
              LEFT JOIN staging_machines s ON s.id = c.staging_id
             WHERE c.tenant_id = $1 AND c.revoked_at IS NULL
               AND (d.id IS NULL OR d.status <> 'retired')
               AND (c.edge_id IS NULL OR e.revoked_at IS NULL)
               AND (c.staging_id IS NULL OR s.revoked_at IS NULL)),
         newest AS (
            SELECT DISTINCT ON (kind, holder) kind, not_after FROM held
             WHERE kind IS NOT NULL ORDER BY kind, holder, not_after DESC)
         SELECT kind,
                count(*) FILTER (WHERE not_after > now() + make_interval(days => $2)) AS valid,
                count(*) FILTER (WHERE not_after > now()
                                   AND not_after <= now() + make_interval(days => $2)) AS ending_soon,
                count(*) FILTER (WHERE not_after <= now()) AS ended
           FROM newest GROUP BY kind ORDER BY kind",
    )
    .bind(tenant_id)
    .bind(warn_days)
    .fetch_all(pool)
    .await
}

/// An intermediate, locked for this transaction (so an upload or another withdrawal waits).
pub async fn lock_intermediate(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<Ca>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM cert_authorities
          WHERE tenant_id = $1 AND id = $2 AND role <> 'root' FOR UPDATE"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(conn)
    .await
}

/// End an intermediate that is still `from`: `retired` (no longer issues) or `revoked` (its key
/// may be in other hands). None when its status changed meanwhile. Whoever revokes it also chooses
/// whether to block it ([`block`]), so that counts as chosen.
pub async fn end_intermediate(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    from: &str,
    to: &str,
) -> sqlx::Result<Option<Ca>> {
    sqlx::query_as(&format!(
        "UPDATE cert_authorities SET status = $4,
                block_decided_at = CASE WHEN $4 = 'revoked' THEN now() END
          WHERE tenant_id = $1 AND id = $2 AND role <> 'root' AND status = $3 RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(from)
    .bind(to)
    .fetch_optional(conn)
    .await
}

/// The CAs Windows devices are told to refuse, oldest block first.
pub async fn blocked(ex: impl PgExecutor<'_>, tenant_id: Uuid) -> sqlx::Result<Vec<Ca>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM cert_authorities
          WHERE tenant_id = $1 AND blocked_at IS NOT NULL ORDER BY blocked_at, id"
    ))
    .bind(tenant_id)
    .fetch_all(ex)
    .await
}

/// Revoked intermediates nobody has chosen for: a release that couldn't block revoked them.
pub async fn block_undecided(ex: impl PgExecutor<'_>, tenant_id: Uuid) -> sqlx::Result<Vec<Ca>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM cert_authorities
          WHERE tenant_id = $1 AND role <> 'root' AND status = 'revoked'
            AND cert_pem IS NOT NULL AND block_decided_at IS NULL ORDER BY created_at, id"
    ))
    .bind(tenant_id)
    .fetch_all(ex)
    .await
}

/// Block a revoked intermediate on Windows devices, or with `by` = None allow it again. None when
/// it isn't revoked.
pub async fn set_blocked(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    by: Option<&str>,
) -> sqlx::Result<Option<Ca>> {
    sqlx::query_as(&format!(
        "UPDATE cert_authorities SET blocked_by = $3, block_decided_at = now(),
                blocked_at = CASE WHEN $3::text IS NOT NULL THEN now() END
          WHERE tenant_id = $1 AND id = $2 AND role <> 'root' AND status = 'revoked'
            AND cert_pem IS NOT NULL RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(by)
    .fetch_optional(conn)
    .await
}

/// Where a block stands on the active Windows devices, from the newest report of each.
#[derive(Debug, Clone, Default, Serialize, FromRow)]
pub struct BlockReach {
    /// They reported the setting as applied since the block last changed.
    pub blocked: i64,
    /// They reported since then that it failed.
    pub failed: i64,
    /// Their agent is too old for it.
    pub unsupported: i64,
    /// No report with it since then.
    pub not_reported: i64,
}

/// How far the block, delivered as the setting type `setting`, has come; `since` = its last change.
pub async fn block_reach(
    pool: &PgPool,
    tenant_id: Uuid,
    setting: &str,
    since: DateTime<Utc>,
) -> sqlx::Result<BlockReach> {
    sqlx::query_as(
        "SELECT count(*) FILTER (WHERE state IN ('applied', 'compliant')) AS blocked,
                count(*) FILTER (WHERE state = 'failed') AS failed,
                count(*) FILTER (WHERE state = 'unsupported') AS unsupported,
                count(*) FILTER (WHERE state IS NULL
                    OR state NOT IN ('applied', 'compliant', 'failed', 'unsupported')) AS not_reported
           FROM (SELECT (SELECT x->>'state' FROM jsonb_array_elements(r.settings) x
                          WHERE x->>'type' = $2 LIMIT 1) AS state
                   FROM devices d
                   LEFT JOIN LATERAL (SELECT r.settings FROM device_reports r
                          WHERE r.device_id = d.id AND r.tenant_id = d.tenant_id
                            AND r.received_at > $3
                          ORDER BY r.observed_at DESC, r.id DESC LIMIT 1) r ON true
                  WHERE d.tenant_id = $1 AND d.platform = 'windows' AND d.status = 'active') s",
    )
    .bind(tenant_id)
    .bind(setting)
    .bind(since)
    .fetch_one(pool)
    .await
}

/// How many devices hold a live (not revoked, not expired) certificate from this CA.
pub async fn devices_with_live_certs(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    ca_id: Uuid,
) -> sqlx::Result<i64> {
    sqlx::query_scalar(
        "SELECT count(DISTINCT coalesce(device_id, network_device_id)) FROM issued_certs
          WHERE tenant_id = $1 AND ca_id = $2 AND revoked_at IS NULL AND not_after > now()",
    )
    .bind(tenant_id)
    .bind(ca_id)
    .fetch_one(conn)
    .await
}

/// Revoke every live certificate this CA issued (they go on its CRL).
pub async fn revoke_issued_by(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    ca_id: Uuid,
    reason: &str,
) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "UPDATE issued_certs SET revoked_at = now(), revocation_reason = $3
          WHERE tenant_id = $1 AND ca_id = $2 AND revoked_at IS NULL",
    )
    .bind(tenant_id)
    .bind(ca_id)
    .bind(reason)
    .execute(conn)
    .await?
    .rows_affected())
}

/// A device's status, its row locked for this transaction.
pub async fn lock_device(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar("SELECT status FROM devices WHERE tenant_id = $1 AND id = $2 FOR UPDATE")
        .bind(tenant_id)
        .bind(device_id)
        .fetch_optional(conn)
        .await
}

/// The device's current network certificate (SHA-256): live, and not replaced by a newer one.
pub async fn network_cert(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar(
        "SELECT sha256 FROM issued_certs
          WHERE tenant_id = $1 AND network_device_id = $2 AND revoked_at IS NULL
            AND replaced_at IS NULL AND not_after > now()
          ORDER BY created_at DESC LIMIT 1",
    )
    .bind(tenant_id)
    .bind(device_id)
    .fetch_optional(pool)
    .await
}

pub async fn network_certs_today(conn: &mut PgConnection, device_id: Uuid) -> sqlx::Result<i64> {
    sqlx::query_scalar(
        "SELECT count(*) FROM issued_certs
          WHERE network_device_id = $1 AND created_at > now() - interval '1 day'",
    )
    .bind(device_id)
    .fetch_one(conn)
    .await
}

/// Record a network certificate and mark the device's earlier ones as replaced. It never goes in
/// `device_id`: a certificate there signs the device in to MyDM.
#[allow(clippy::too_many_arguments)]
pub async fn record_network_cert(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    ca_id: Uuid,
    device_id: Uuid,
    sha: &str,
    serial_hex: &str,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE issued_certs SET replaced_at = now()
          WHERE network_device_id = $1 AND revoked_at IS NULL AND replaced_at IS NULL",
    )
    .bind(device_id)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "INSERT INTO issued_certs (sha256, tenant_id, ca_id, network_device_id, serial_hex, subject, not_before, not_after)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(sha)
    .bind(tenant_id)
    .bind(ca_id)
    .bind(device_id)
    .bind(serial_hex)
    .bind(device_id.to_string())
    .bind(not_before)
    .bind(not_after)
    .execute(conn)
    .await?;
    Ok(())
}

/// Revoke network certificates a newer one replaced before `before`.
pub async fn revoke_replaced_network_certs(
    pool: &PgPool,
    tenant_id: Uuid,
    before: DateTime<Utc>,
) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "UPDATE issued_certs SET revoked_at = now(), revocation_reason = 'superseded'
          WHERE tenant_id = $1 AND network_device_id IS NOT NULL AND revoked_at IS NULL
            AND replaced_at < $2",
    )
    .bind(tenant_id)
    .bind(before)
    .execute(pool)
    .await?
    .rows_affected())
}

/// A device with a live network certificate.
#[derive(Debug, Clone, FromRow)]
pub struct NetworkCertHolder {
    pub device_id: Uuid,
    pub device_group_id: Option<Uuid>,
    pub management_mode: Option<String>,
}

pub async fn network_cert_holders(
    pool: &PgPool,
    tenant_id: Uuid,
) -> sqlx::Result<Vec<NetworkCertHolder>> {
    sqlx::query_as(
        "SELECT d.id AS device_id, d.device_group_id, d.management_mode FROM devices d
          WHERE d.tenant_id = $1 AND EXISTS (
                SELECT 1 FROM issued_certs c
                 WHERE c.network_device_id = d.id AND c.revoked_at IS NULL AND c.not_after > now())
          ORDER BY d.id",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Revoke a device's network certificates issued before `before`.
pub async fn revoke_network_certs(
    conn: &mut PgConnection,
    device_id: Uuid,
    before: DateTime<Utc>,
) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "UPDATE issued_certs SET revoked_at = now(), revocation_reason = 'cessation_of_operation'
          WHERE network_device_id = $1 AND revoked_at IS NULL AND created_at < $2",
    )
    .bind(device_id)
    .bind(before)
    .execute(conn)
    .await?
    .rows_affected())
}
