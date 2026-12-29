// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Append-only audit log with a per-tenant hash chain (PLAN.md, Security design).

use chrono::{DateTime, DurationRound, SecondsFormat, TimeDelta, Utc};
use mdm_core::{inventory::canonicalize, secrets::sha256_hex};
use serde::Serialize;
use serde_json::{json, Value};
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// Advisory lock key that serialises appends so the chain never forks.
const AUDIT_LOCK_KEY: i64 = 0x6d64_6d5f_6175_6474; // "mdm_audt"

/// Hash scheme for new entries. To roll it, add a new arm in `entry_hash`,
/// bump this, and old entries still verify under their own version.
pub const CURRENT_HASH_VERSION: i16 = 1;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct AuditEntry {
    pub id: i64,
    pub hash_version: i16,
    pub tenant_id: Uuid,
    pub at: DateTime<Utc>,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail: Value,
    pub prev_hash: Option<String>,
    pub hash: String,
}

#[allow(clippy::too_many_arguments)]
fn entry_hash(
    version: i16,
    tenant_id: Uuid,
    at: DateTime<Utc>,
    actor: &str,
    action: &str,
    target: &str,
    detail: &Value,
    prev_hash: Option<&str>,
) -> String {
    let entry = json!({
        "v": version,
        "tenant_id": tenant_id,
        "at": at.to_rfc3339_opts(SecondsFormat::Micros, true),
        "actor": actor,
        "action": action,
        "target": target,
        "detail": canonicalize(detail),
        "prev_hash": prev_hash,
    });
    match version {
        1 => sha256_hex(&serde_json::to_vec(&canonicalize(&entry)).expect("JSON serialises")),
        _ => String::new(), // unknown version never verifies
    }
}

tokio::task_local! {
    static ACTING_AS: String;
}

/// Run `f` (one request) with `account` named as `acting_as` in the detail of every entry it
/// appends: the actor stays the person, who signed in as that account.
pub async fn acting_as<F: std::future::Future>(account: String, f: F) -> F::Output {
    ACTING_AS.scope(account, f).await
}

fn with_acting_as(detail: Value) -> Value {
    let Ok(who) = ACTING_AS.try_with(|a| a.clone()) else {
        return detail;
    };
    match detail {
        Value::Object(mut m) => {
            m.insert("acting_as".into(), who.into());
            Value::Object(m)
        }
        Value::Null => json!({"acting_as": who}),
        other => json!({"acting_as": who, "detail": other}),
    }
}

/// Hold the log still for the rest of the caller's transaction: entries written so far are
/// visible to it, later ones get a later time.
pub async fn lock(conn: &mut PgConnection) -> sqlx::Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(AUDIT_LOCK_KEY)
        .execute(conn)
        .await?;
    Ok(())
}

/// Append an entry inside the caller's transaction, so the audit row commits
/// or rolls back together with the change it records.
pub async fn append(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    actor: &str,
    action: &str,
    target: &str,
    detail: Value,
) -> sqlx::Result<()> {
    let detail = with_acting_as(detail);
    lock(conn).await?;
    let prev_hash: Option<String> = sqlx::query_scalar(
        "SELECT hash FROM audit_log WHERE tenant_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(tenant_id)
    .fetch_optional(&mut *conn)
    .await?;
    // PostgreSQL keeps microseconds; truncate so a later check recomputes the same hash.
    let at = Utc::now()
        .duration_trunc(TimeDelta::microseconds(1))
        .expect("valid timestamp");
    let hash = entry_hash(
        CURRENT_HASH_VERSION,
        tenant_id,
        at,
        actor,
        action,
        target,
        &detail,
        prev_hash.as_deref(),
    );
    sqlx::query(
        "INSERT INTO audit_log (hash_version, tenant_id, at, actor, action, target, detail, prev_hash, hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(CURRENT_HASH_VERSION)
    .bind(tenant_id)
    .bind(at)
    .bind(actor)
    .bind(action)
    .bind(target)
    .bind(&detail)
    .bind(prev_hash)
    .bind(hash)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

pub async fn list(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<AuditEntry>> {
    sqlx::query_as("SELECT * FROM audit_log WHERE tenant_id = $1 ORDER BY id")
        .bind(tenant_id)
        .fetch_all(pool)
        .await
}

/// An entry read as evidence, and whether it still is what was written: its own hash fits and the
/// entry after it, if there is one, names that hash. [`verify_chain`] checks the whole log.
#[derive(Debug, Clone)]
pub struct Evidence {
    pub entry: AuditEntry,
    pub intact: bool,
}

/// The entries of `action` on `target` whose detail contains `detail` (JSON containment).
pub async fn evidence(
    pool: &PgPool,
    tenant_id: Uuid,
    target: &str,
    action: &str,
    detail: &Value,
) -> sqlx::Result<Vec<Evidence>> {
    #[derive(FromRow)]
    struct Row {
        #[sqlx(flatten)]
        entry: AuditEntry,
        next_id: Option<i64>,
        next_prev_hash: Option<String>,
    }
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT a.id, a.hash_version, a.tenant_id, a.at, a.actor, a.action, a.target, a.detail,
                a.prev_hash, a.hash, n.id AS next_id, n.prev_hash AS next_prev_hash
           FROM audit_log a
           LEFT JOIN LATERAL (
                SELECT id, prev_hash FROM audit_log
                 WHERE tenant_id = a.tenant_id AND id > a.id ORDER BY id LIMIT 1) n ON true
          WHERE a.tenant_id = $1 AND a.target = $2 AND a.action = $3 AND a.detail @> $4
          ORDER BY a.id",
    )
    .bind(tenant_id)
    .bind(target)
    .bind(action)
    .bind(detail)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let e = r.entry;
            let own = entry_hash(
                e.hash_version,
                e.tenant_id,
                e.at,
                &e.actor,
                &e.action,
                &e.target,
                &e.detail,
                e.prev_hash.as_deref(),
            );
            let linked =
                r.next_id.is_none() || r.next_prev_hash.as_deref() == Some(e.hash.as_str());
            Evidence {
                intact: own == e.hash && linked,
                entry: e,
            }
        })
        .collect())
}

/// Recompute the chain. Returns the id of the first bad entry, if any.
pub async fn verify_chain(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Option<i64>> {
    let mut prev: Option<String> = None;
    for e in list(pool, tenant_id).await? {
        let expected = entry_hash(
            e.hash_version,
            e.tenant_id,
            e.at,
            &e.actor,
            &e.action,
            &e.target,
            &e.detail,
            prev.as_deref(),
        );
        if e.prev_hash != prev || e.hash != expected {
            return Ok(Some(e.id));
        }
        prev = Some(e.hash);
    }
    Ok(None)
}

/// Which entries [`recent`] returns; an empty filter means all.
#[derive(Debug, Clone, Default)]
pub struct Filter {
    pub actor: Option<String>,
    pub from: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
}

/// The filter of [`recent`] and [`count`]: `$1` to `$4`.
const FILTER: &str = "tenant_id = $1
            AND ($2::text IS NULL OR actor = $2)
            AND ($3::timestamptz IS NULL OR at >= $3) AND ($4::timestamptz IS NULL OR at <= $4)";

/// Newest entries first, for the console's audit view.
pub async fn recent(
    pool: &PgPool,
    tenant_id: Uuid,
    limit: i64,
    offset: i64,
    f: &Filter,
) -> sqlx::Result<Vec<AuditEntry>> {
    sqlx::query_as(&format!(
        "SELECT * FROM audit_log WHERE {FILTER} ORDER BY id DESC LIMIT $5 OFFSET $6"
    ))
    .bind(tenant_id)
    .bind(&f.actor)
    .bind(f.from)
    .bind(f.until)
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await
}

/// How many entries the filter matches.
pub async fn count(pool: &PgPool, tenant_id: Uuid, f: &Filter) -> sqlx::Result<i64> {
    sqlx::query_scalar(&format!("SELECT count(*) FROM audit_log WHERE {FILTER}"))
        .bind(tenant_id)
        .bind(&f.actor)
        .bind(f.from)
        .bind(f.until)
        .fetch_one(pool)
        .await
}
