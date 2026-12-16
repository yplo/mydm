// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! One-time setup steps at the first start (default feeds, demo data; `mdm-api` `setup.rs`):
//! `setup_steps` records each step once per tenant with what it did, so a step never runs twice
//! and an admin deleting what it made doesn't see it come back at the next start.
use sqlx::PgConnection;
use uuid::Uuid;

/// Takes the step for this tenant: `true` when it wasn't taken before (the caller runs it in the
/// same transaction), `false` when it already ran or another process just took it.
pub async fn claim(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    step: &str,
    outcome: &str,
) -> sqlx::Result<bool> {
    let r = sqlx::query(
        "INSERT INTO setup_steps (tenant_id, step, outcome) VALUES ($1, $2, $3)
         ON CONFLICT (tenant_id, step) DO NOTHING",
    )
    .bind(tenant_id)
    .bind(step)
    .bind(outcome)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// What a step that ran recorded, `None` when it hasn't run.
pub async fn outcome(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    step: &str,
) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar("SELECT outcome FROM setup_steps WHERE tenant_id = $1 AND step = $2")
        .bind(tenant_id)
        .bind(step)
        .fetch_optional(conn)
        .await
}

/// Moves a step from one outcome to another; `true` when this caller made the move (so only one
/// process runs a waiting step).
pub async fn take(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    step: &str,
    from: &str,
    to: &str,
) -> sqlx::Result<bool> {
    let r = sqlx::query(
        "UPDATE setup_steps SET outcome = $4 WHERE tenant_id = $1 AND step = $2 AND outcome = $3",
    )
    .bind(tenant_id)
    .bind(step)
    .bind(from)
    .bind(to)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Changes what a step recorded (e.g. how many feeds it created, written after creating them).
pub async fn set_outcome(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    step: &str,
    outcome: &str,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE setup_steps SET outcome = $3 WHERE tenant_id = $1 AND step = $2")
        .bind(tenant_id)
        .bind(step)
        .bind(outcome)
        .execute(conn)
        .await?;
    Ok(())
}

/// A new installation: no console account, device, device group or policy yet, not counting the
/// built-in default groups and policies (`default_policies`, `root_policies`), which come with the signing keys (feeds don't
/// count: the default feeds may have been added at an earlier start). Setup steps that add data
/// run only then, so an existing site never gets demo data or the default feeds from an upgrade.
pub async fn is_fresh(conn: &mut PgConnection, tenant_id: Uuid) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT NOT EXISTS (SELECT 1 FROM admin_users WHERE tenant_id = $1)
            AND NOT EXISTS (SELECT 1 FROM devices WHERE tenant_id = $1)
            AND NOT EXISTS (SELECT 1 FROM device_groups g WHERE g.tenant_id = $1
                AND NOT EXISTS (SELECT 1 FROM default_policies d WHERE d.device_group_id = g.id)
                AND NOT EXISTS (SELECT 1 FROM root_policies r WHERE r.ungrouped_group_id = g.id))
            AND NOT EXISTS (SELECT 1 FROM policies p WHERE p.tenant_id = $1
                AND NOT EXISTS (SELECT 1 FROM default_policies d WHERE d.policy_id = p.id)
                AND NOT EXISTS (SELECT 1 FROM root_policies r WHERE r.policy_id = p.id))",
    )
    .bind(tenant_id)
    .fetch_one(conn)
    .await
}

/// Whether the tenant has any feed.
pub async fn has_feeds(conn: &mut PgConnection, tenant_id: Uuid) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM app_feeds WHERE tenant_id = $1)")
        .bind(tenant_id)
        .fetch_one(conn)
        .await
}

/// One recorded setup step.
#[derive(Debug, Clone, serde::Serialize, sqlx::FromRow)]
pub struct Step {
    pub step: String,
    pub outcome: String,
    pub done_at: chrono::DateTime<chrono::Utc>,
}

/// Every step this tenant recorded, in the order they were first taken.
pub async fn list(pool: &sqlx::PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Step>> {
    sqlx::query_as("SELECT step, outcome, done_at FROM setup_steps WHERE tenant_id = $1 ORDER BY done_at, step")
        .bind(tenant_id)
        .fetch_all(pool)
        .await
}
