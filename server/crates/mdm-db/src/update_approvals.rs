// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Approvals with delivery (required or optional, WSUS or agent) for Windows updates and app
//! versions (PLAN.md, "App and update management in the console"). Insert-only history: a change
//! revokes the active row and inserts a new one. Read by the WSUS endpoint (`wsus::offers`).

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow, PartialEq)]
pub struct Approval {
    pub id: Uuid,
    pub item_kind: String,
    pub item_id: String,
    pub group_id: Option<Uuid>,
    pub action: String,
    pub route: String,
    pub deadline: Option<DateTime<Utc>>,
    pub approved_by: String,
    pub approved_at: DateTime<Utc>,
    pub rule: Option<String>,
    pub revoked_by: Option<String>,
    pub revoked_at: Option<DateTime<Utc>>,
}

const COLS: &str = "id, item_kind, item_id, group_id, action, route, deadline, approved_by, approved_at, rule, revoked_by, revoked_at";

pub struct NewApproval<'a> {
    pub item_kind: &'a str,
    pub item_id: &'a str,
    pub group_id: Option<Uuid>,
    pub action: &'a str,
    pub route: &'a str,
    pub deadline: Option<DateTime<Utc>>,
    pub rule: Option<&'a str>,
}

/// Set the approval for an item and group: revokes the active one (if any), inserts the new one.
/// Returns (new row, revoked row).
pub async fn put(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    a: &NewApproval<'_>,
    actor: &str,
) -> sqlx::Result<(Approval, Option<Approval>)> {
    let old = revoke_active(conn, tenant_id, a.item_kind, a.item_id, a.group_id, actor).await?;
    let row = sqlx::query_as(&format!(
        "INSERT INTO update_approvals (id, tenant_id, item_kind, item_id, group_id, action, route, deadline, approved_by, rule)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING {COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(a.item_kind)
    .bind(a.item_id)
    .bind(a.group_id)
    .bind(a.action)
    .bind(a.route)
    .bind(a.deadline)
    .bind(actor)
    .bind(a.rule)
    .fetch_one(conn)
    .await?;
    Ok((row, old))
}

/// Revoke the active approval of an item for a group (`None` = the all-groups one).
pub async fn revoke_active(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    item_kind: &str,
    item_id: &str,
    group_id: Option<Uuid>,
    actor: &str,
) -> sqlx::Result<Option<Approval>> {
    sqlx::query_as(&format!(
        "UPDATE update_approvals SET revoked_by = $5, revoked_at = now()
          WHERE tenant_id = $1 AND item_kind = $2 AND item_id = $3 AND group_id IS NOT DISTINCT FROM $4
            AND revoked_at IS NULL
          RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(item_kind)
    .bind(item_id)
    .bind(group_id)
    .bind(actor)
    .fetch_optional(conn)
    .await
}

pub async fn revoke(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    actor: &str,
) -> sqlx::Result<Option<Approval>> {
    sqlx::query_as(&format!(
        "UPDATE update_approvals SET revoked_by = $3, revoked_at = now()
          WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(actor)
    .fetch_optional(conn)
    .await
}

pub async fn get(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<Option<Approval>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM update_approvals WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// Active approvals, optionally for one kind, item or group (`all_groups` = only the rows for
/// every group).
pub async fn list(
    pool: &PgPool,
    tenant_id: Uuid,
    item_kind: Option<&str>,
    item_id: Option<&str>,
    group_id: Option<Uuid>,
    include_revoked: bool,
    limit: i64,
) -> sqlx::Result<Vec<Approval>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM update_approvals WHERE tenant_id = $1
            AND ($2::text IS NULL OR item_kind = $2) AND ($3::text IS NULL OR item_id = $3)
            AND ($4::uuid IS NULL OR group_id = $4) AND ($5 OR revoked_at IS NULL)
          ORDER BY approved_at DESC LIMIT $6"
    ))
    .bind(tenant_id)
    .bind(item_kind)
    .bind(item_id)
    .bind(group_id)
    .bind(include_revoked)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// What applies to a device in these groups: the active rows for those groups and the
/// all-groups rows, one per item (a group's own row wins over the all-groups one; between two
/// groups, `install` wins over `optional` and the earlier deadline wins).
pub async fn active_for_groups(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    groups: &[Uuid],
) -> sqlx::Result<Vec<Approval>> {
    let rows: Vec<Approval> = sqlx::query_as(&format!(
        "SELECT {COLS} FROM update_approvals WHERE tenant_id = $1 AND revoked_at IS NULL
            AND (group_id IS NULL OR group_id = ANY($2))"
    ))
    .bind(tenant_id)
    .bind(groups)
    .fetch_all(conn)
    .await?;
    Ok(effective(rows))
}

/// One approval per item from candidate rows (see [`active_for_groups`]).
pub fn effective(rows: Vec<Approval>) -> Vec<Approval> {
    use std::collections::BTreeMap;
    let mut best: BTreeMap<(String, String), Approval> = BTreeMap::new();
    for r in rows {
        let key = (r.item_kind.clone(), r.item_id.clone());
        let replace = match best.get(&key) {
            None => true,
            Some(b) => {
                let rank = |a: &Approval| {
                    (
                        a.group_id.is_some(),
                        a.action == "install",
                        std::cmp::Reverse(a.deadline.unwrap_or(DateTime::<Utc>::MAX_UTC)),
                    )
                };
                rank(&r) > rank(b)
            }
        };
        if replace {
            best.insert(key, r);
        }
    }
    best.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(item: &str, group: Option<u128>, action: &str, deadline: Option<i64>) -> Approval {
        Approval {
            id: Uuid::now_v7(),
            item_kind: "os_update".into(),
            item_id: item.into(),
            group_id: group.map(Uuid::from_u128),
            action: action.into(),
            route: "auto".into(),
            deadline: deadline.map(|d| DateTime::from_timestamp(d, 0).unwrap()),
            approved_by: "t".into(),
            approved_at: Utc::now(),
            rule: None,
            revoked_by: None,
            revoked_at: None,
        }
    }

    #[test]
    fn group_rows_win_then_install_then_earliest_deadline() {
        let e = effective(vec![
            a("u1", None, "install", Some(100)),
            a("u1", Some(1), "optional", None),
            a("u2", Some(1), "optional", None),
            a("u2", Some(2), "install", Some(500)),
            a("u2", Some(3), "install", Some(200)),
            a("u3", None, "optional", None),
        ]);
        let get = |i: &str| e.iter().find(|x| x.item_id == i).unwrap();
        assert_eq!(get("u1").action, "optional");
        assert_eq!(get("u2").deadline.unwrap().timestamp(), 200);
        assert_eq!(get("u3").group_id, None);
        assert_eq!(e.len(), 3);
    }
}
