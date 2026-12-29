// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The daily check of device users' groups at the directory (docs/design/user-groups.md, "The
//! daily check at the directory"): which server runs the round (a lease, so nobody keeps a
//! database connection for it), who is still to be asked, and what an answer changes.
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// Setting: ask the directory once a day for people's groups.
pub const SETTING: &str = "identity.groups_check_daily";

/// The round that runs or waits to go on, or how the last one ended.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Check {
    /// A server works on it now.
    pub running: bool,
    /// Set while a round isn't finished.
    pub round_started_at: Option<DateTime<Utc>>,
    pub started_by: Option<String>,
    /// The next round, or when an unfinished one goes on.
    pub next_at: DateTime<Utc>,
    pub people_total: i32,
    /// People the directory gave a clear answer about.
    pub people: i32,
    /// People whose groups changed.
    pub changed: i32,
    /// People the directory doesn't know any more.
    pub missing: i32,
    /// People whose account is disabled at the directory.
    pub disabled: i32,
    /// People without a clear answer; their groups stay as they were.
    pub failed: i32,
    /// Devices told to sync because their policies changed.
    pub devices: i32,
    /// Whether MyDM may read if accounts are disabled.
    pub accounts_readable: bool,
    pub last_finished_at: Option<DateTime<Utc>>,
    /// When a round last got through everybody.
    pub last_completed_at: Option<DateTime<Utc>>,
    /// Why the last round stopped or held something back.
    pub problem: Option<String>,
    /// What the directory said about it.
    pub problem_detail: Option<String>,
}

const COLS: &str =
    "coalesce(lease_until > now(), false) AS running, round_started_at, started_by, next_at,
    people_total, people, changed, missing, disabled, failed, devices, accounts_readable,
    last_finished_at, last_completed_at, problem, problem_detail";

/// `None` until a round ran.
pub async fn get(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Option<Check>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM directory_group_checks WHERE tenant_id = $1"
    ))
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
}

/// Take the round, for 15 minutes at a time ([`renew`]). `None` when another server has it, or
/// (without `now`) nothing is due. An unfinished round of the last day goes on where it stopped;
/// `now` always starts a new one.
pub async fn claim(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    lease: Uuid,
    started_by: &str,
    now: bool,
) -> sqlx::Result<Option<Check>> {
    sqlx::query(
        "INSERT INTO directory_group_checks (tenant_id) VALUES ($1) ON CONFLICT DO NOTHING",
    )
    .bind(tenant_id)
    .execute(&mut *conn)
    .await?;
    let fresh =
        "($4 OR round_started_at IS NULL OR round_started_at < now() - interval '24 hours')";
    sqlx::query_as(&format!(
        "UPDATE directory_group_checks SET lease = $2, lease_until = now() + interval '15 minutes',
                started_by = CASE WHEN {fresh} THEN $3 ELSE started_by END,
                round_started_at = CASE WHEN {fresh} THEN now() ELSE round_started_at END,
                people_total = CASE WHEN {fresh} THEN 0 ELSE people_total END,
                people = CASE WHEN {fresh} THEN 0 ELSE people END,
                changed = CASE WHEN {fresh} THEN 0 ELSE changed END,
                missing = CASE WHEN {fresh} THEN 0 ELSE missing END,
                disabled = CASE WHEN {fresh} THEN 0 ELSE disabled END,
                failed = 0,
                devices = CASE WHEN {fresh} THEN 0 ELSE devices END,
                accounts_readable = true
          WHERE tenant_id = $1 AND (lease_until IS NULL OR lease_until < now())
            AND ($4 OR next_at <= now())
          RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(lease)
    .bind(started_by)
    .bind(now)
    .fetch_optional(conn)
    .await
}

/// Keep the round and show how far it is. `false` when another server took it over.
pub async fn renew(pool: &PgPool, tenant_id: Uuid, lease: Uuid, c: &Check) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE directory_group_checks SET lease_until = now() + interval '15 minutes',
                people_total = $3, people = $4, changed = $5, disabled = $6, failed = $7,
                devices = $8, accounts_readable = $9
          WHERE tenant_id = $1 AND lease = $2",
    )
    .bind(tenant_id)
    .bind(lease)
    .bind(c.people_total)
    .bind(c.people)
    .bind(c.changed)
    .bind(c.disabled)
    .bind(c.failed)
    .bind(c.devices)
    .bind(c.accounts_readable)
    .execute(pool)
    .await?
    .rows_affected()
        > 0)
}

/// End this server's work on the round. `stopped`: it didn't get through everybody and goes on in
/// an hour; otherwise the next one starts a day after this one did. `false` when another server
/// has it.
pub async fn finish(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    lease: Uuid,
    c: &Check,
    problem: Option<(&str, &str)>,
    stopped: bool,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE directory_group_checks SET lease = NULL, lease_until = NULL,
                people_total = $3, people = $4, changed = $5, disabled = $6, failed = $7,
                devices = $8, accounts_readable = $9, missing = $10, problem = $11,
                problem_detail = $12, last_finished_at = now(),
                last_completed_at = CASE WHEN $13 THEN last_completed_at ELSE now() END,
                next_at = CASE WHEN $13 THEN now() + interval '1 hour'
                               ELSE greatest(round_started_at + interval '24 hours',
                                             now() + interval '1 hour') END,
                round_started_at = CASE WHEN $13 THEN round_started_at ELSE NULL END
          WHERE tenant_id = $1 AND lease = $2",
    )
    .bind(tenant_id)
    .bind(lease)
    .bind(c.people_total)
    .bind(c.people)
    .bind(c.changed)
    .bind(c.disabled)
    .bind(c.failed)
    .bind(c.devices)
    .bind(c.accounts_readable)
    .bind(c.missing)
    .bind(problem.map(|p| p.0))
    .bind(problem.map(|p| p.1))
    .bind(stopped)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// Somebody to ask the directory about.
#[derive(Debug, Clone, FromRow)]
pub struct Person {
    pub id: Uuid,
    /// `oid:<tenant>:<object id>`.
    pub idp_subject: String,
}

/// People of one directory tenant (`prefix`: `oid:<tenant>:`) not asked since `since`. Disabled
/// people are in no group, so nobody asks about them.
const DUE: &str = "tenant_id = $1 AND starts_with(idp_subject, $2) AND disabled_at IS NULL
            AND (directory_asked_at IS NULL OR directory_asked_at < $3)";

pub async fn due(
    pool: &PgPool,
    tenant_id: Uuid,
    prefix: &str,
    since: DateTime<Utc>,
    after: Option<Uuid>,
    limit: i64,
) -> sqlx::Result<Vec<Person>> {
    sqlx::query_as(&format!(
        "SELECT id, idp_subject FROM end_users
          WHERE {DUE} AND ($4::uuid IS NULL OR id > $4) ORDER BY id LIMIT $5"
    ))
    .bind(tenant_id)
    .bind(prefix)
    .bind(since)
    .bind(after)
    .bind(limit)
    .fetch_all(pool)
    .await
}

pub async fn count_due(
    pool: &PgPool,
    tenant_id: Uuid,
    prefix: &str,
    since: DateTime<Utc>,
) -> sqlx::Result<i64> {
    sqlx::query_scalar(&format!("SELECT count(*) FROM end_users WHERE {DUE}"))
        .bind(tenant_id)
        .bind(prefix)
        .bind(since)
        .fetch_one(pool)
        .await
}

/// Whether a value of `idp_groups` is an object ID of the directory. App roles and groups sent by
/// name aren't: the directory's list of groups says nothing about them.
pub fn is_object_id(v: &str) -> bool {
    v.len() == 36 && Uuid::try_parse(v).is_ok()
}

/// What the person's groups become: the directory's list, and the values it says nothing about.
fn merged(old: &[String], directory: &[String]) -> Vec<String> {
    let mut out: Vec<String> = old.iter().filter(|v| !is_object_id(v)).cloned().collect();
    for g in directory {
        if !out.contains(g) {
            out.push(g.clone());
        }
    }
    out
}

fn same(a: &[String], b: &[String]) -> bool {
    a.len() == b.len() && a.iter().all(|v| b.contains(v))
}

/// What an answer about a person changed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Stored {
    pub groups_changed: bool,
    /// Devices that get other policies now; they were told to sync.
    pub devices: Vec<Uuid>,
}

/// The user groups with policies each of the person's devices gets.
async fn reach(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    user: Uuid,
) -> sqlx::Result<Vec<(Uuid, Vec<Uuid>)>> {
    sqlx::query_as(&format!(
        "SELECT x.device_id, array_agg(x.group_id ORDER BY x.group_id) FROM ({}) x
          WHERE x.tenant_id = $1
            AND x.device_id IN (SELECT id FROM devices WHERE tenant_id = $1 AND primary_user_id = $2
                                   AND status <> 'retired')
            AND EXISTS (SELECT 1 FROM group_policy_assignments a WHERE a.group_id = x.group_id)
          GROUP BY x.device_id ORDER BY x.device_id",
        crate::user_groups::device_groups_sql()
    ))
    .bind(tenant_id)
    .bind(user)
    .fetch_all(conn)
    .await
}

fn differing(a: &[(Uuid, Vec<Uuid>)], b: &[(Uuid, Vec<Uuid>)]) -> Vec<Uuid> {
    let mut out: Vec<Uuid> = a.iter().filter(|x| !b.contains(x)).map(|x| x.0).collect();
    out.extend(b.iter().filter(|x| !a.contains(x)).map(|x| x.0));
    out.sort();
    out.dedup();
    out
}

/// The person's groups as the directory listed them at `asked`. A sign-in since then is newer and
/// wins. `state`: `active` or `disabled`; `None` when MyDM can't read it.
pub async fn store_groups(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    user: Uuid,
    groups: &[String],
    asked: DateTime<Utc>,
    state: Option<&str>,
) -> sqlx::Result<Stored> {
    let Some((old, synced)) = sqlx::query_as::<_, (Vec<String>, Option<DateTime<Utc>>)>(
        "SELECT idp_groups, groups_synced_at FROM end_users
          WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(user)
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(Stored::default());
    };
    if synced.is_some_and(|t| t > asked) {
        sqlx::query(
            "UPDATE end_users SET directory_asked_at = now(), directory_state = $3
              WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id)
        .bind(user)
        .bind(state)
        .execute(conn)
        .await?;
        return Ok(Stored::default());
    }
    let before = reach(&mut *conn, tenant_id, user).await?;
    let new = merged(&old, groups);
    sqlx::query(
        "UPDATE end_users SET idp_groups = $3, groups_checked_at = now(),
                directory_asked_at = now(), directory_state = $4
          WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(user)
    .bind(&new)
    .bind(state)
    .execute(&mut *conn)
    .await?;
    let devices = differing(&before, &reach(&mut *conn, tenant_id, user).await?);
    crate::user_groups::nudge(conn, tenant_id, &devices).await?;
    Ok(Stored {
        groups_changed: !same(&old, &new),
        devices,
    })
}

/// The directory, asked at `asked`, doesn't know the person. Their groups stay until
/// [`clear_missing`]; a sign-in since then shows otherwise.
pub async fn mark_missing(
    pool: &PgPool,
    tenant_id: Uuid,
    user: Uuid,
    asked: DateTime<Utc>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE end_users SET directory_asked_at = now(), directory_state = 'missing'
          WHERE tenant_id = $1 AND id = $2
            AND (groups_synced_at IS NULL OR groups_synced_at <= $3)",
    )
    .bind(tenant_id)
    .bind(user)
    .bind(asked)
    .execute(pool)
    .await?;
    Ok(())
}

/// How many people the directory doesn't know, and those of them who still have groups.
pub async fn missing(
    pool: &PgPool,
    tenant_id: Uuid,
    prefix: &str,
) -> sqlx::Result<(i64, Vec<Uuid>)> {
    let rows: Vec<(Uuid, bool)> = sqlx::query_as(
        "SELECT id, cardinality(idp_groups) > 0 FROM end_users
          WHERE tenant_id = $1 AND starts_with(idp_subject, $2) AND disabled_at IS NULL
            AND directory_state = 'missing' ORDER BY id",
    )
    .bind(tenant_id)
    .bind(prefix)
    .fetch_all(pool)
    .await?;
    let with_groups = rows.iter().filter(|r| r.1).map(|r| r.0).collect();
    Ok((rows.len() as i64, with_groups))
}

/// Take the groups from a person the directory doesn't know; a sign-in meanwhile keeps them.
pub async fn clear_missing(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    user: Uuid,
) -> sqlx::Result<Stored> {
    let before = reach(&mut *conn, tenant_id, user).await?;
    let done = sqlx::query(
        "UPDATE end_users SET idp_groups = '{}', groups_checked_at = now()
          WHERE tenant_id = $1 AND id = $2 AND directory_state = 'missing'",
    )
    .bind(tenant_id)
    .bind(user)
    .execute(&mut *conn)
    .await?
    .rows_affected()
        > 0;
    if !done {
        return Ok(Stored::default());
    }
    let devices = differing(&before, &reach(&mut *conn, tenant_id, user).await?);
    crate::user_groups::nudge(conn, tenant_id, &devices).await?;
    Ok(Stored {
        groups_changed: true,
        devices,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "11111111-0000-4000-8000-000000000001";
    const B: &str = "11111111-0000-4000-8000-000000000002";

    fn list(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn only_what_the_directory_knows_is_replaced() {
        assert!(is_object_id(A));
        assert!(!is_object_id("MyDM.Admin"));
        assert!(!is_object_id("11111111000040008000000000000001"));
        // The app role and the group sent by name stay; the group left goes.
        let old = list(&[A, "Device.User", "CORP\\Sales"]);
        let new = merged(&old, &list(&[B]));
        assert_eq!(new, list(&["Device.User", "CORP\\Sales", B]));
        assert!(!same(&old, &new));
        assert!(same(&list(&[A, B]), &merged(&list(&[A]), &list(&[B, A]))));
        assert_eq!(merged(&list(&[A]), &[]), Vec::<String>::new());
    }

    #[test]
    fn devices_whose_groups_differ() {
        let (d1, d2, g1, g2) = (
            Uuid::from_u128(1),
            Uuid::from_u128(2),
            Uuid::from_u128(3),
            Uuid::from_u128(4),
        );
        let a = vec![(d1, vec![g1]), (d2, vec![g1, g2])];
        assert!(differing(&a, &a).is_empty());
        assert_eq!(differing(&a, &[(d1, vec![g1])]), vec![d2]);
        assert_eq!(
            differing(&a, &[(d1, vec![g2]), (d2, vec![g1, g2])]),
            vec![d1]
        );
    }
}
