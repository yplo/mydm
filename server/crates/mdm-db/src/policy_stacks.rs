// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Stacked policies (docs/design/policy-stacking.md): the stack a version was resolved from and the
//! bases it used, for "Used by", the Dependencies tab and refreshing dependents.

use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// One base a policy version was built on.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Base {
    pub policy_id: Uuid,
    pub version: i64,
    pub layer: i32,
    pub kind: String,
    pub base_policy_id: Option<Uuid>,
    pub base_version: Option<i64>,
    pub follow_latest: bool,
    pub template_id: Option<String>,
    pub template_sha256: Option<String>,
}

/// Records the stack of a version just inserted, and its bases, in the publishing transaction.
pub async fn record(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    policy_id: Uuid,
    version: i64,
    stack: &Value,
    bases: &[Base],
) -> sqlx::Result<()> {
    sqlx::query("UPDATE policy_versions SET stack = $4 WHERE tenant_id = $1 AND policy_id = $2 AND version = $3")
        .bind(tenant_id)
        .bind(policy_id)
        .bind(version)
        .bind(stack)
        .execute(&mut *conn)
        .await?;
    for b in bases {
        sqlx::query(
            "INSERT INTO policy_stack_bases
                (tenant_id, policy_id, version, layer, kind, base_policy_id, base_version, follow_latest, template_id, template_sha256)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(tenant_id)
        .bind(policy_id)
        .bind(version)
        .bind(b.layer)
        .bind(&b.kind)
        .bind(b.base_policy_id)
        .bind(b.base_version)
        .bind(b.follow_latest)
        .bind(&b.template_id)
        .bind(&b.template_sha256)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// The stack a version was resolved from (`None` for a plain policy).
pub async fn stack_of(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    policy_id: Uuid,
    version: i64,
) -> sqlx::Result<Option<Value>> {
    sqlx::query_scalar("SELECT stack FROM policy_versions WHERE tenant_id = $1 AND policy_id = $2 AND version = $3")
        .bind(tenant_id)
        .bind(policy_id)
        .bind(version)
        .fetch_optional(conn)
        .await
        .map(Option::flatten)
}

/// The bases of each live policy's latest version: what every stacked policy is built from now.
pub async fn current_bases(
    ex: impl sqlx::PgExecutor<'_>,
    tenant_id: Uuid,
) -> sqlx::Result<Vec<Base>> {
    sqlx::query_as(
        "SELECT b.policy_id, b.version, b.layer, b.kind, b.base_policy_id, b.base_version, b.follow_latest,
                b.template_id, b.template_sha256
           FROM policy_stack_bases b
           JOIN policies p ON p.tenant_id = b.tenant_id AND p.id = b.policy_id AND p.deleted_at IS NULL
          WHERE b.tenant_id = $1
            AND b.version = (SELECT max(v.version) FROM policy_versions v
                              WHERE v.tenant_id = b.tenant_id AND v.policy_id = b.policy_id)
          ORDER BY b.policy_id, b.layer",
    )
    .bind(tenant_id)
    .fetch_all(ex)
    .await
}

/// The live groups any version of a policy is assigned to: id and name.
pub async fn groups_of(
    pool: &PgPool,
    tenant_id: Uuid,
    policy_id: Uuid,
) -> sqlx::Result<Vec<(Uuid, String)>> {
    sqlx::query_as(
        "SELECT DISTINCT g.id, g.name
           FROM group_policy_assignments a
           JOIN device_groups g ON g.tenant_id = a.tenant_id AND g.id = a.group_id AND g.deleted_at IS NULL
          WHERE a.tenant_id = $1 AND a.policy_id = $2
          ORDER BY g.name",
    )
    .bind(tenant_id)
    .bind(policy_id)
    .fetch_all(pool)
    .await
}

/// What one version was built on, lowest layer first.
pub async fn bases_of(
    ex: impl sqlx::PgExecutor<'_>,
    tenant_id: Uuid,
    policy_id: Uuid,
    version: i64,
) -> sqlx::Result<Vec<Base>> {
    sqlx::query_as(
        "SELECT policy_id, version, layer, kind, base_policy_id, base_version, follow_latest,
                template_id, template_sha256
           FROM policy_stack_bases
          WHERE tenant_id = $1 AND policy_id = $2 AND version = $3 ORDER BY layer",
    )
    .bind(tenant_id)
    .bind(policy_id)
    .bind(version)
    .fetch_all(ex)
    .await
}
