// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Since when the server uses each key from its environment (docs/design/key-inventory-and-rotation.md,
//! "Keys from the server's environment"). Holds key names and sealed marks, never a key.

use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// One key. Not `Serialize`: `mark` never leaves the server.
#[derive(Clone, FromRow)]
pub struct EnvironmentKey {
    pub id: Uuid,
    pub kind: String,
    pub kid: Option<String>,
    /// The secret's SHA-256, sealed under the KEK.
    pub mark: Option<String>,
    pub first_seen_at: DateTime<Utc>,
    /// `false`: it may be older than `first_seen_at`.
    pub age_known: bool,
    /// Place in the variable, 0 first; `None` once it was taken out.
    pub place: Option<i32>,
}

/// One process at a time compares the environment with the table.
pub async fn lock(conn: &mut PgConnection) -> sqlx::Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('mdm:environment_keys', 0))")
        .execute(conn)
        .await?;
    Ok(())
}

/// Every key ever seen, also those taken out: one that comes back keeps its age.
pub async fn all(conn: &mut PgConnection, tenant_id: Uuid) -> sqlx::Result<Vec<EnvironmentKey>> {
    sqlx::query_as(
        "SELECT id, kind, kid, mark, first_seen_at, age_known, place
           FROM environment_keys WHERE tenant_id = $1 ORDER BY kind, first_seen_at, id",
    )
    .bind(tenant_id)
    .fetch_all(conn)
    .await
}

/// The keys the server had at its last start, in the order of their variables.
pub async fn in_use(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<EnvironmentKey>> {
    sqlx::query_as(
        "SELECT id, kind, kid, mark, first_seen_at, age_known, place
           FROM environment_keys WHERE tenant_id = $1 AND place IS NOT NULL
          ORDER BY kind, place",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Remember a key from now on. Exactly one of `kid` and `mark` is set.
pub async fn add(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    kind: &str,
    kid: Option<&str>,
    mark: Option<&str>,
    age_known: bool,
    place: i32,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO environment_keys (id, tenant_id, kind, kid, mark, age_known, place)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(kind)
    .bind(kid)
    .bind(mark)
    .bind(age_known)
    .bind(place)
    .execute(conn)
    .await?;
    Ok(())
}

/// Where the key now stands in its variable, `None` when it was taken out.
pub async fn set_place(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    place: Option<i32>,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE environment_keys SET place = $3 WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_id)
        .bind(id)
        .bind(place)
        .execute(conn)
        .await?;
    Ok(())
}

/// The same mark, sealed under a newer KEK.
pub async fn set_mark(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    mark: &str,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE environment_keys SET mark = $3 WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_id)
        .bind(id)
        .bind(mark)
        .execute(conn)
        .await?;
    Ok(())
}
