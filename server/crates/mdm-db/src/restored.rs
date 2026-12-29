// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Noticing that this database came back from a backup, and the numbers that start above what the
//! lost copy may have given out (docs/design/backup-upgrade-and-rollback.md, "Numbers after a
//! restore"). Devices refuse numbers lower than the ones they hold, so a restored server must not
//! count on from the backup.
//!
//! The database can't be asked whether it was restored, but its traces show it. The setup step
//! [`IDENTITY`] records the transaction that wrote the row, the table's object ID and the WAL
//! timeline. Loading a dump writes the row in another transaction and makes a new table; a
//! point-in-time recovery (or a standby that took over) starts a new timeline. A copy of the
//! whole disk or virtual machine can't be told: `mdm-supervisor mark-restored` is for that.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

/// Setup step whose outcome names this very copy of the database.
pub const IDENTITY: &str = "database_identity";
/// Setup step of the last restore: `done_at` is when it was noticed. Its outcome is [`PENDING`]
/// until every group's manifest was signed again. `mdm-supervisor` writes it too (`restore.rs`).
pub const RESTORED: &str = "database_restored";
pub const PENDING: &str = "pending";
pub const DONE: &str = "done";

/// `<transaction>/<table>/<timeline>`, the timeline `-` when the server may not read it.
fn same_copy(recorded: &str, xmin: &str, oid: i64, timeline: Option<&str>) -> bool {
    let mut parts = recorded.split('/');
    let (x, o, t) = (parts.next(), parts.next(), parts.next());
    let same_line = match (t, timeline) {
        (Some(t), Some(now)) if t != "-" => t == now,
        _ => true,
    };
    x == Some(xmin) && o == Some(oid.to_string().as_str()) && same_line
}

/// Compares the database with what it recorded about itself, and records it anew. A database that
/// came back from a backup is marked as restored: `true`. The first call only records.
pub async fn notice(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<bool> {
    // Asked outside the transaction: a managed PostgreSQL may refuse it.
    let timeline: Option<String> =
        sqlx::query_scalar("SELECT left(pg_walfile_name(pg_current_wal_lsn()), 8)")
            .fetch_one(pool)
            .await
            .ok();
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('mdm.database_identity'))")
        .execute(&mut *tx)
        .await?;
    let row: Option<(String, String, i64)> = sqlx::query_as(
        "SELECT outcome, xmin::text, 'setup_steps'::regclass::oid::bigint FROM setup_steps
          WHERE tenant_id = $1 AND step = $2",
    )
    .bind(tenant_id)
    .bind(IDENTITY)
    .fetch_optional(&mut *tx)
    .await?;
    let restored = match &row {
        Some((recorded, xmin, oid)) => {
            if same_copy(recorded, xmin, *oid, timeline.as_deref()) {
                return Ok(false);
            }
            true
        }
        None => false,
    };
    // The row's own transaction ID goes into it, so this must not run inside a savepoint.
    sqlx::query(
        "INSERT INTO setup_steps (tenant_id, step, outcome)
         VALUES ($1, $2, pg_current_xact_id()::xid::text || '/'
                 || ('setup_steps'::regclass::oid::bigint)::text || '/' || $3)
         ON CONFLICT (tenant_id, step) DO UPDATE SET outcome = EXCLUDED.outcome, done_at = now()",
    )
    .bind(tenant_id)
    .bind(IDENTITY)
    .bind(timeline.as_deref().unwrap_or("-"))
    .execute(&mut *tx)
    .await?;
    if restored {
        mark(&mut tx, tenant_id).await?;
        let floor = floor(&mut tx, tenant_id).await?;
        crate::audit::append(
            &mut tx,
            tenant_id,
            "system:restore",
            "server.restored",
            "server",
            serde_json::json!({ "numbers_start_at": floor }),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(restored)
}

/// Marks the database as restored now.
pub async fn mark(conn: &mut PgConnection, tenant_id: Uuid) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO setup_steps (tenant_id, step, outcome) VALUES ($1, $2, $3)
         ON CONFLICT (tenant_id, step) DO UPDATE SET outcome = EXCLUDED.outcome, done_at = now()",
    )
    .bind(tenant_id)
    .bind(RESTORED)
    .bind(PENDING)
    .execute(conn)
    .await?;
    Ok(())
}

/// When a restore was noticed whose groups still wait for their new manifests.
pub async fn pending(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Option<DateTime<Utc>>> {
    sqlx::query_scalar(
        "SELECT done_at FROM setup_steps WHERE tenant_id = $1 AND step = $2 AND outcome = $3",
    )
    .bind(tenant_id)
    .bind(RESTORED)
    .bind(PENDING)
    .fetch_optional(pool)
    .await
}

/// Every group is signed again. Leaves a restore marked since `at` waiting.
pub async fn finish(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    at: DateTime<Utc>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE setup_steps SET outcome = $3 WHERE tenant_id = $1 AND step = $2 AND done_at = $4",
    )
    .bind(tenant_id)
    .bind(RESTORED)
    .bind(DONE)
    .bind(at)
    .execute(conn)
    .await?;
    Ok(())
}

/// The lowest number a restored server gives out: the minute of the last restore as
/// `YYMMDDHHMM` (UTC), 0 when it never was restored. Far above any count of published versions,
/// still readable, and higher for each later restore of the same backup.
pub async fn floor(conn: &mut PgConnection, tenant_id: Uuid) -> sqlx::Result<i64> {
    let f: Option<i64> = sqlx::query_scalar(
        "SELECT to_char(done_at AT TIME ZONE 'UTC', 'YYMMDDHH24MI')::bigint FROM setup_steps
          WHERE tenant_id = $1 AND step = $2",
    )
    .bind(tenant_id)
    .bind(RESTORED)
    .fetch_optional(conn)
    .await?;
    Ok(f.unwrap_or(0))
}

/// The groups (of devices and of people) whose newest manifest is older than `at`, with their
/// kind.
pub async fn groups_to_sign(
    pool: &PgPool,
    tenant_id: Uuid,
    at: DateTime<Utc>,
) -> sqlx::Result<Vec<(Uuid, String)>> {
    sqlx::query_as(
        "SELECT g.id, g.kind FROM device_groups g
          WHERE g.tenant_id = $1 AND g.deleted_at IS NULL
            AND (SELECT max(m.created_at) FROM group_manifests m
                  WHERE m.tenant_id = g.tenant_id AND m.group_id = g.id) < $2
          ORDER BY g.id",
    )
    .bind(tenant_id)
    .bind(at)
    .fetch_all(pool)
    .await
}

/// Work bundles for staging machines count on above the ones the lost copy made.
pub async fn raise_work_numbers(conn: &mut PgConnection, tenant_id: Uuid) -> sqlx::Result<()> {
    let floor = floor(&mut *conn, tenant_id).await?;
    sqlx::query(
        "UPDATE staging_machines SET last_work_number = GREATEST(last_work_number, $2)
          WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .bind(floor)
    .execute(conn)
    .await?;
    Ok(())
}

/// The server was restored and no key manifest was published since, so devices may hold a newer
/// one than the server knows.
pub async fn manifest_needed(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM setup_steps s WHERE s.tenant_id = $1 AND s.step = $2
            AND (SELECT max(k.created_at) FROM key_manifests k WHERE k.tenant_id = $1) < s.done_at)",
    )
    .bind(tenant_id)
    .bind(RESTORED)
    .fetch_one(pool)
    .await
}

#[cfg(test)]
mod tests {
    use super::same_copy;

    #[test]
    fn a_copy_is_known_by_its_traces() {
        assert!(same_copy(
            "740/16500/00000001",
            "740",
            16500,
            Some("00000001")
        ));
        // Loaded from a dump: another transaction, another table.
        assert!(!same_copy(
            "740/16500/00000001",
            "812",
            16500,
            Some("00000001")
        ));
        assert!(!same_copy(
            "740/16500/00000001",
            "740",
            17000,
            Some("00000001")
        ));
        // Recovered to a point in time.
        assert!(!same_copy(
            "740/16500/00000001",
            "740",
            16500,
            Some("00000002")
        ));
        // The timeline can't always be read.
        assert!(same_copy("740/16500/-", "740", 16500, Some("00000002")));
        assert!(same_copy("740/16500/00000001", "740", 16500, None));
        assert!(!same_copy("", "740", 16500, None));
    }
}
