// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Console sessions with another account's rights
//! (docs/design/role-based-access-control-for-admins.md, "Build spec: signing in as another
//! account"). They end with the person's own session (`oidc::live_session`) and with every change
//! that ends the other account's sessions (`users::end_sessions`).

use crate::oidc::Session;
use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use uuid::Uuid;

/// Open a session for the holder of `own`, with the role and device groups account `target` has
/// now. It ends at `until` or with `own`, whichever is first. `None` when the account can't be used
/// (disabled, deleted, the emergency account) or `own` is over. The account's row stays locked
/// until the transaction ends, so a role change at the same time either counts here or ends this
/// session.
pub async fn start(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    own: Uuid,
    target: Uuid,
    token_hash: &str,
    until: DateTime<Utc>,
) -> sqlx::Result<Option<Session>> {
    sqlx::query_as(
        "INSERT INTO admin_sessions (id, tenant_id, token_hash, subject, display, role, device_group_ids,
                                     expires_at, impersonated_user_id, own_session_id)
         SELECT $1, $2, $3, s.subject, s.display, u.role, u.device_group_ids, least($6, s.expires_at), u.id, s.id
           FROM (SELECT id, role, device_group_ids FROM admin_users
                  WHERE tenant_id = $2 AND id = $5 AND NOT break_glass
                    AND disabled_at IS NULL AND deleted_at IS NULL FOR SHARE) u,
                admin_sessions s
          WHERE s.tenant_id = $2 AND s.id = $4 AND s.own_session_id IS NULL
            AND s.revoked_at IS NULL AND s.expires_at > now()
         RETURNING id, tenant_id, subject, display, role, device_group_ids, expires_at, own_session_id",
    )
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(token_hash)
    .bind(own)
    .bind(target)
    .bind(until)
    .fetch_optional(conn)
    .await
}

/// End one such session; the person's own session goes on.
pub async fn end(conn: &mut PgConnection, tenant_id: Uuid, id: Uuid) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE admin_sessions SET revoked_at = now()
          WHERE tenant_id = $1 AND id = $2 AND own_session_id IS NOT NULL AND revoked_at IS NULL",
    )
    .bind(tenant_id)
    .bind(id)
    .execute(conn)
    .await?;
    Ok(())
}
