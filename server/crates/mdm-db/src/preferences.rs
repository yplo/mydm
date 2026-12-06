// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Per-admin console preferences (PLAN.md, "Languages and translations"): today only the console
//! language. One row per tenant and person, updated by upsert.

use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Default, Serialize, FromRow)]
pub struct Preferences {
    /// BCP 47 tag, `system` (follow the browser), or `None` when the person never chose.
    pub locale: Option<String>,
}

pub async fn get(pool: &PgPool, tenant: Uuid, who: &str) -> sqlx::Result<Preferences> {
    Ok(sqlx::query_as::<_, Preferences>(
        "SELECT locale FROM admin_preferences WHERE tenant_id = $1 AND who = $2",
    )
    .bind(tenant)
    .bind(who)
    .fetch_optional(pool)
    .await?
    .unwrap_or_default())
}

pub async fn set_locale(
    conn: &mut PgConnection,
    tenant: Uuid,
    who: &str,
    locale: Option<&str>,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO admin_preferences (tenant_id, who, locale) VALUES ($1, $2, $3)
         ON CONFLICT (tenant_id, who) DO UPDATE SET locale = EXCLUDED.locale, updated_at = now()",
    )
    .bind(tenant)
    .bind(who)
    .bind(locale)
    .execute(conn)
    .await?;
    Ok(())
}
