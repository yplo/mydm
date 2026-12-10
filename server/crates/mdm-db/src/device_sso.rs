// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Silent single sign-on on managed devices (contract §41): the session an OS sign-in starts,
//! device-user certificates, what the server checked at the sign-in, and the one-time tickets
//! that take a browser from the certificate address to the sign-in page. Who an account belongs
//! to and whether it may be used now are decided by the SQL functions `device_sso_person` and
//! `device_sso_allowed`, the same for every caller and checked on every use.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct DeviceSession {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub device_id: Uuid,
    pub end_user_id: Uuid,
    pub account: String,
    pub os_session: String,
    pub amr: Vec<String>,
    pub auth_time: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub ended_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Certificate {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub device_id: Uuid,
    pub end_user_id: Uuid,
    pub account: String,
    pub sha256: String,
    pub serial: String,
    pub key_protection: String,
    pub created_at: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revoked_reason: Option<String>,
}

const SESSION: &str = "id, tenant_id, device_id, end_user_id, account, os_session, amr, auth_time,
    created_at, last_seen_at, ended_at, ended_reason";
const CERT: &str = "id, tenant_id, device_id, end_user_id, account, sha256, serial, key_protection,
    created_at, not_after, last_used_at, revoked_at, revoked_reason";

/// The device user an account on a device belongs to, from the server's own records.
pub async fn person_of(
    conn: &mut PgConnection,
    device_id: Uuid,
    account: &str,
) -> sqlx::Result<Option<Uuid>> {
    sqlx::query_scalar("SELECT device_sso_person($1, $2)")
        .bind(device_id)
        .bind(account)
        .fetch_one(conn)
        .await
}

/// Whether the device and the person may use silent sign-on now.
pub async fn allowed(
    conn: &mut PgConnection,
    device_id: Uuid,
    end_user_id: Uuid,
    account: &str,
) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT device_sso_allowed($1, $2, $3)")
        .bind(device_id)
        .bind(end_user_id)
        .bind(account)
        .fetch_one(conn)
        .await
}

/// One account's session changes happen one at a time.
pub async fn lock_account(
    conn: &mut PgConnection,
    device_id: Uuid,
    account: &str,
) -> sqlx::Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("device_sso:{device_id}:{account}"))
        .execute(conn)
        .await?;
    Ok(())
}

/// The live session of an account.
pub async fn live(
    conn: &mut PgConnection,
    device_id: Uuid,
    account: &str,
) -> sqlx::Result<Option<DeviceSession>> {
    sqlx::query_as(&format!(
        "SELECT {SESSION} FROM device_sso_sessions
         WHERE device_id = $1 AND account = $2 AND ended_at IS NULL"
    ))
    .bind(device_id)
    .bind(account)
    .fetch_optional(conn)
    .await
}

/// The latest session of one OS session, live or ended.
pub async fn latest(
    conn: &mut PgConnection,
    device_id: Uuid,
    account: &str,
    os_session: &str,
) -> sqlx::Result<Option<DeviceSession>> {
    sqlx::query_as(&format!(
        "SELECT {SESSION} FROM device_sso_sessions
         WHERE device_id = $1 AND account = $2 AND os_session = $3
         ORDER BY created_at DESC LIMIT 1"
    ))
    .bind(device_id)
    .bind(account)
    .bind(os_session)
    .fetch_optional(conn)
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn start(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    end_user_id: Uuid,
    account: &str,
    os_session: &str,
    amr: &[String],
    auth_time: DateTime<Utc>,
) -> sqlx::Result<DeviceSession> {
    sqlx::query_as(&format!(
        "INSERT INTO device_sso_sessions (id, tenant_id, device_id, end_user_id, account, os_session,
            amr, auth_time)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING {SESSION}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(device_id)
    .bind(end_user_id)
    .bind(account)
    .bind(os_session)
    .bind(amr)
    .bind(auth_time)
    .fetch_one(conn)
    .await
}

/// The device still reports the session; `amr` and `auth_time` as they are now.
pub async fn keep(
    conn: &mut PgConnection,
    id: Uuid,
    amr: &[String],
    auth_time: DateTime<Utc>,
) -> sqlx::Result<DeviceSession> {
    sqlx::query_as(&format!(
        "UPDATE device_sso_sessions SET last_seen_at = now(), amr = $2, auth_time = $3
         WHERE id = $1 RETURNING {SESSION}"
    ))
    .bind(id)
    .bind(amr)
    .bind(auth_time)
    .fetch_one(conn)
    .await
}

/// A session that may be used now: live, heard of within `idle_minutes`, device and person fine.
pub async fn usable(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    idle_minutes: i64,
) -> sqlx::Result<Option<DeviceSession>> {
    sqlx::query_as(&format!(
        "SELECT {SESSION} FROM device_sso_sessions
         WHERE tenant_id = $1 AND id = $2 AND ended_at IS NULL
           AND last_seen_at > now() - make_interval(mins => $3::int)
           AND device_sso_allowed(device_id, end_user_id, account)"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(idle_minutes as i32)
    .fetch_optional(conn)
    .await
}

/// End one session and the browser sessions and tokens that came from it. The apps are told by
/// `mdm-api` (`logout_pending`), whoever calls this. Returns whether it was live.
pub async fn end(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    reason: &str,
) -> sqlx::Result<bool> {
    let was = sqlx::query(
        "UPDATE device_sso_sessions SET ended_at = now(), ended_reason = $3
         WHERE tenant_id = $1 AND id = $2 AND ended_at IS NULL",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(reason)
    .execute(&mut *conn)
    .await?
    .rows_affected()
        == 1;
    let children: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM sso_sessions
         WHERE tenant_id = $1 AND device_session_id = $2 AND ended_at IS NULL",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_all(&mut *conn)
    .await?;
    for c in children {
        crate::sso::end_sessions(&mut *conn, tenant_id, Some(c), None, reason).await?;
        sqlx::query("UPDATE sso_sessions SET logout_pending = true WHERE id = $1")
            .bind(c)
            .execute(&mut *conn)
            .await?;
    }
    Ok(was)
}

/// End every device session of a person (signed out everywhere).
pub async fn end_of_person(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    end_user_id: Uuid,
    reason: &str,
) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "UPDATE device_sso_sessions SET ended_at = now(), ended_reason = $3
         WHERE tenant_id = $1 AND end_user_id = $2 AND ended_at IS NULL",
    )
    .bind(tenant_id)
    .bind(end_user_id)
    .bind(reason)
    .execute(conn)
    .await?
    .rows_affected())
}

/// End every device session of the tenant (the feature or SSO switched off).
pub async fn end_all(conn: &mut PgConnection, tenant_id: Uuid, reason: &str) -> sqlx::Result<u64> {
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM device_sso_sessions WHERE tenant_id = $1 AND ended_at IS NULL",
    )
    .bind(tenant_id)
    .fetch_all(&mut *conn)
    .await?;
    for id in &ids {
        end(&mut *conn, tenant_id, *id, reason).await?;
    }
    Ok(ids.len() as u64)
}

/// Sessions to end: not heard of for too long, or the device, person or binding changed.
/// `(session, reason)`.
pub async fn stale(
    pool: &PgPool,
    tenant_id: Uuid,
    idle_minutes: i64,
) -> sqlx::Result<Vec<(Uuid, Uuid, Uuid, String)>> {
    sqlx::query_as(
        "SELECT id, device_id, end_user_id, CASE
                  WHEN NOT device_sso_allowed(device_id, end_user_id, account) THEN 'not_allowed'
                  ELSE 'idle' END AS reason
           FROM device_sso_sessions
          WHERE tenant_id = $1 AND ended_at IS NULL
            AND (last_seen_at <= now() - make_interval(mins => $2::int)
                 OR NOT device_sso_allowed(device_id, end_user_id, account))",
    )
    .bind(tenant_id)
    .bind(idle_minutes as i32)
    .fetch_all(pool)
    .await
}

/// Browser sessions ended outside `mdm-api`, each claimed once: `(session, person, apps)`.
pub async fn take_pending_logouts(
    pool: &PgPool,
    tenant_id: Uuid,
) -> sqlx::Result<Vec<(Uuid, Uuid, Vec<Uuid>)>> {
    let rows: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "UPDATE sso_sessions SET logout_pending = false
         WHERE tenant_id = $1 AND logout_pending RETURNING id, end_user_id",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;
    let mut out = vec![];
    for (sid, uid) in rows {
        let apps = sqlx::query_scalar("SELECT app_id FROM sso_session_apps WHERE session_id = $1")
            .bind(sid)
            .fetch_all(pool)
            .await?;
        out.push((sid, uid, apps));
    }
    Ok(out)
}

/// Live device sessions with the device's name, for the console and the account page.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Listed {
    pub id: Uuid,
    pub device_id: Uuid,
    pub hostname: Option<String>,
    pub end_user_id: Uuid,
    pub account: String,
    pub amr: Vec<String>,
    pub auth_time: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    /// `tpm` or `software` of the certificate in use.
    pub key_protection: Option<String>,
    pub certificate_not_after: Option<DateTime<Utc>>,
}

pub async fn list(
    pool: &PgPool,
    tenant_id: Uuid,
    end_user_id: Option<Uuid>,
) -> sqlx::Result<Vec<Listed>> {
    sqlx::query_as(
        "SELECT s.id, s.device_id, d.hostname, s.end_user_id, s.account, s.amr, s.auth_time,
                s.created_at, s.last_seen_at, c.key_protection, c.not_after AS certificate_not_after
           FROM device_sso_sessions s JOIN devices d ON d.id = s.device_id
           LEFT JOIN LATERAL (
                SELECT key_protection, not_after FROM device_sso_certificates
                 WHERE device_id = s.device_id AND account = s.account AND revoked_at IS NULL
                   AND not_after > now() ORDER BY created_at DESC LIMIT 1) c ON true
          WHERE s.tenant_id = $1 AND s.ended_at IS NULL AND ($2::uuid IS NULL OR s.end_user_id = $2)
          ORDER BY s.last_seen_at DESC LIMIT 500",
    )
    .bind(tenant_id)
    .bind(end_user_id)
    .fetch_all(pool)
    .await
}

// --- certificates ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub async fn insert_certificate(
    conn: &mut PgConnection,
    session: &DeviceSession,
    ca_id: Uuid,
    sha256: &str,
    serial: &str,
    key_protection: &str,
    not_after: DateTime<Utc>,
) -> sqlx::Result<Uuid> {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO device_sso_certificates (id, tenant_id, device_id, end_user_id, account, ca_id,
            sha256, serial, key_protection, not_after)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(id)
    .bind(session.tenant_id)
    .bind(session.device_id)
    .bind(session.end_user_id)
    .bind(&session.account)
    .bind(ca_id)
    .bind(sha256)
    .bind(serial)
    .bind(key_protection)
    .bind(not_after)
    .execute(conn)
    .await?;
    Ok(id)
}

/// Certificates issued to a device within the last day (the limit on how often it may ask).
pub async fn certificates_today(conn: &mut PgConnection, device_id: Uuid) -> sqlx::Result<i64> {
    sqlx::query_scalar(
        "SELECT count(*) FROM device_sso_certificates
         WHERE device_id = $1 AND created_at > now() - interval '1 day'",
    )
    .bind(device_id)
    .fetch_one(conn)
    .await
}

/// SHA-256 of an account's live certificates.
pub async fn live_certificates(
    conn: &mut PgConnection,
    device_id: Uuid,
    end_user_id: Uuid,
    account: &str,
) -> sqlx::Result<Vec<String>> {
    sqlx::query_scalar(
        "SELECT sha256 FROM device_sso_certificates
         WHERE device_id = $1 AND end_user_id = $2 AND account = $3 AND revoked_at IS NULL
           AND not_after > now() ORDER BY created_at DESC",
    )
    .bind(device_id)
    .bind(end_user_id)
    .bind(account)
    .fetch_all(conn)
    .await
}

/// Whether this is a certificate MyDM issued and revoked.
pub async fn is_revoked(pool: &PgPool, tenant_id: Uuid, sha256: &str) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM device_sso_certificates
            WHERE tenant_id = $1 AND sha256 = $2 AND revoked_at IS NOT NULL)",
    )
    .bind(tenant_id)
    .bind(sha256)
    .fetch_one(pool)
    .await
}

/// Revoke an account's certificates on a device, all or all but one.
pub async fn revoke_certificates(
    conn: &mut PgConnection,
    device_id: Uuid,
    account: &str,
    except: Option<Uuid>,
    reason: &str,
) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "UPDATE device_sso_certificates SET revoked_at = now(), revoked_reason = $4
         WHERE device_id = $1 AND account = $2 AND revoked_at IS NULL
           AND ($3::uuid IS NULL OR id <> $3)",
    )
    .bind(device_id)
    .bind(account)
    .bind(except)
    .bind(reason)
    .execute(conn)
    .await?
    .rows_affected())
}

/// Revoke an account's certificates except the person's newest one, before another is issued.
pub async fn revoke_older_certificates(
    conn: &mut PgConnection,
    device_id: Uuid,
    account: &str,
    end_user_id: Uuid,
) -> sqlx::Result<u64> {
    let newest: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM device_sso_certificates
         WHERE device_id = $1 AND account = $2 AND end_user_id = $3 AND revoked_at IS NULL
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(device_id)
    .bind(account)
    .bind(end_user_id)
    .fetch_optional(&mut *conn)
    .await?;
    revoke_certificates(conn, device_id, account, newest, "renewed").await
}

/// Codes and keys of a device the server refused within the last hour.
pub async fn refused_factors(conn: &mut PgConnection, device_id: Uuid) -> sqlx::Result<i64> {
    sqlx::query_scalar(
        "SELECT count(*) FROM user_signin_events
         WHERE device_id = $1 AND created_at > now() - interval '1 hour'
           AND result = 'sso_factor_refused'",
    )
    .bind(device_id)
    .fetch_one(conn)
    .await
}

/// Revoke certificates whose person or device changed (unassigned, disabled, retired,
/// non-compliant): `(certificate, device, person)`. Every use checks the same thing, so this only
/// writes down what already is.
pub async fn revoke_stale(
    conn: &mut PgConnection,
    tenant_id: Uuid,
) -> sqlx::Result<Vec<(Uuid, Uuid, Uuid)>> {
    sqlx::query_as(
        "UPDATE device_sso_certificates SET revoked_at = now(), revoked_reason = 'not_allowed'
         WHERE tenant_id = $1 AND revoked_at IS NULL AND not_after > now()
           AND NOT device_sso_allowed(device_id, end_user_id, account)
         RETURNING id, device_id, end_user_id",
    )
    .bind(tenant_id)
    .fetch_all(conn)
    .await
}

/// Revoke every certificate of the tenant (silent sign-on switched off).
pub async fn revoke_all(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    reason: &str,
) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "UPDATE device_sso_certificates SET revoked_at = now(), revoked_reason = $2
         WHERE tenant_id = $1 AND revoked_at IS NULL AND not_after > now()",
    )
    .bind(tenant_id)
    .bind(reason)
    .execute(conn)
    .await?
    .rows_affected())
}

/// The live session behind a client certificate: the certificate issued here, not revoked, not
/// expired; the same device, person and account signed in to the OS now; everything still
/// allowed. Marks the certificate used.
pub async fn by_certificate(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    sha256: &str,
    idle_minutes: i64,
) -> sqlx::Result<Option<DeviceSession>> {
    let Some(c) = sqlx::query_as::<_, Certificate>(&format!(
        "UPDATE device_sso_certificates SET last_used_at = now()
         WHERE tenant_id = $1 AND sha256 = $2 AND revoked_at IS NULL AND not_after > now()
         RETURNING {CERT}"
    ))
    .bind(tenant_id)
    .bind(sha256)
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(None);
    };
    let Some(s) = live(&mut *conn, c.device_id, &c.account).await? else {
        return Ok(None);
    };
    if s.end_user_id != c.end_user_id {
        return Ok(None);
    }
    usable(conn, tenant_id, s.id, idle_minutes).await
}

// --- what the server checked at the OS sign-in -----------------------------------------------

#[derive(Debug, Clone, FromRow)]
pub struct Proof {
    pub id: Uuid,
    pub end_user_id: Uuid,
    pub challenge: Option<String>,
    pub method: Option<String>,
    pub proved_at: Option<DateTime<Utc>>,
}

/// Something the server checked itself just now.
pub async fn add_proof(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    end_user_id: Uuid,
    account: &str,
    method: &str,
    minutes: i64,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO device_sso_proofs (id, tenant_id, device_id, end_user_id, account, method,
            proved_at, expires_at)
         VALUES ($1,$2,$3,$4,$5,$6, now(), now() + make_interval(mins => $7::int))",
    )
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(device_id)
    .bind(end_user_id)
    .bind(account)
    .bind(method)
    .bind(minutes as i32)
    .execute(conn)
    .await?;
    Ok(())
}

/// A challenge for a security key, good for two minutes.
pub async fn add_challenge(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    end_user_id: Uuid,
    account: &str,
    challenge: &str,
) -> sqlx::Result<Uuid> {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO device_sso_proofs (id, tenant_id, device_id, end_user_id, account, challenge,
            expires_at)
         VALUES ($1,$2,$3,$4,$5,$6, now() + interval '2 minutes')",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(device_id)
    .bind(end_user_id)
    .bind(account)
    .bind(challenge)
    .execute(conn)
    .await?;
    Ok(id)
}

/// Use up a challenge, whatever comes of it.
pub async fn take_challenge(
    conn: &mut PgConnection,
    id: Uuid,
    device_id: Uuid,
    account: &str,
) -> sqlx::Result<Option<Proof>> {
    sqlx::query_as(
        "DELETE FROM device_sso_proofs
         WHERE id = $1 AND device_id = $2 AND account = $3 AND challenge IS NOT NULL
           AND method IS NULL AND expires_at > now()
         RETURNING id, end_user_id, challenge, method, proved_at",
    )
    .bind(id)
    .bind(device_id)
    .bind(account)
    .fetch_optional(conn)
    .await
}

/// Use up what was proved for this account and person since the last time.
pub async fn take_proofs(
    conn: &mut PgConnection,
    device_id: Uuid,
    end_user_id: Uuid,
    account: &str,
) -> sqlx::Result<Vec<Proof>> {
    sqlx::query_as(
        "UPDATE device_sso_proofs SET used_at = now()
         WHERE device_id = $1 AND end_user_id = $2 AND account = $3 AND method IS NOT NULL
           AND used_at IS NULL AND expires_at > now()
         RETURNING id, end_user_id, challenge, method, proved_at",
    )
    .bind(device_id)
    .bind(end_user_id)
    .bind(account)
    .fetch_all(conn)
    .await
}

// --- tickets --------------------------------------------------------------------------------

pub async fn add_ticket(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    ticket_hash: &str,
    flow_id: Uuid,
    device_session_id: Uuid,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO device_sso_tickets (ticket_hash, tenant_id, flow_id, device_session_id, expires_at)
         VALUES ($1,$2,$3,$4, now() + interval '60 seconds')",
    )
    .bind(ticket_hash)
    .bind(tenant_id)
    .bind(flow_id)
    .bind(device_session_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// Use up a ticket made for this sign-in: the device session it stands for.
pub async fn take_ticket(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    ticket_hash: &str,
    flow_id: Uuid,
) -> sqlx::Result<Option<Uuid>> {
    sqlx::query_scalar(
        "DELETE FROM device_sso_tickets
         WHERE tenant_id = $1 AND ticket_hash = $2 AND flow_id = $3 AND expires_at > now()
         RETURNING device_session_id",
    )
    .bind(tenant_id)
    .bind(ticket_hash)
    .bind(flow_id)
    .fetch_optional(conn)
    .await
}

/// Drop what ran out; ended sessions and certificates stay for 90 days (the audit log has the
/// rest).
pub async fn purge(pool: &PgPool) -> sqlx::Result<()> {
    for q in [
        "DELETE FROM device_sso_tickets WHERE expires_at < now()",
        "DELETE FROM device_sso_proofs WHERE expires_at < now() - interval '1 hour'",
        "DELETE FROM device_sso_certificates WHERE not_after < now() - interval '90 days'",
        "DELETE FROM device_sso_sessions WHERE ended_at < now() - interval '90 days'",
    ] {
        sqlx::query(q).execute(pool).await?;
    }
    Ok(())
}
