// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! User groups (docs/design/user-groups.md): groups of device users whose policies go to the
//! devices those people have. Who is in a group is worked out when it is asked (picked by hand,
//! or a group of the identity provider mapped to it), never stored a second time. A group is a
//! row in `device_groups` with kind `user`; `policy_groups` is the one answer to "which groups'
//! policies does this device get".
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// The first agent release that reads the signed group list (contract §7) and so lets go of the
/// policies of a group it left. Older ones would keep a person's policies for ever.
pub const MIN_AGENT: (u64, u64, u64) = (26, 12, 17);

/// Setting: days after which groups of the identity provider that neither a sign-in nor the daily
/// check confirmed no longer count (0: never).
pub const MAX_AGE_SETTING: &str = "identity.groups_max_age_days";
/// Setting: Helpdesk may give devices to, and add, people whose user groups carry policies.
pub const HELPDESK_SETTING: &str = "identity.helpdesk_assigns_group_users";

/// Whether an agent of this version gets policies through user groups.
pub fn agent_can(version: Option<&str>) -> bool {
    version
        .and_then(mdm_core::release::parse_version)
        .is_some_and(|v| v >= MIN_AGENT)
}

/// Whether the group `i.claim_value` of a person still counts (`u`: `end_users`, `i`:
/// `identity_group_mappings`). A sign-in confirms every value; the daily check at the directory
/// (`directory_check`) only object IDs, since it knows nothing about app roles.
const FRESH: &str = "(SELECT NOT EXISTS (SELECT 1 FROM server_settings s
             WHERE s.tenant_id = u.tenant_id AND s.key = 'identity.groups_max_age_days'
               AND (s.value #>> '{}')::int > 0
               AND coalesce(CASE WHEN i.claim_value ~* '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
                                 THEN greatest(u.groups_synced_at, u.groups_checked_at)
                                 ELSE u.groups_synced_at END, '-infinity')
                   < now() - make_interval(days => (s.value #>> '{}')::int)))";

/// `u` (an `end_users` row) is in `g` (a `device_groups` row): by hand, or through a mapping while
/// the person's groups are fresh enough. Disabled people are in no group.
fn member() -> String {
    format!(
        "(u.disabled_at IS NULL AND (
            EXISTS (SELECT 1 FROM user_group_members m
                     WHERE m.group_id = g.id AND m.end_user_id = u.id)
            OR EXISTS (SELECT 1 FROM identity_group_mappings i
                        WHERE i.tenant_id = u.tenant_id AND i.group_id = g.id
                          AND i.claim_value = ANY(u.idp_groups) AND {FRESH})))"
    )
}

/// `SELECT tenant_id, device_id, group_id`: every user group each device gets policies from, for
/// queries that go from devices to assignments. The same rules as [`policy_groups`], which reads
/// it, so no query can disagree about what a device gets.
pub fn device_groups_sql() -> String {
    let (y, m, d) = MIN_AGENT;
    format!(
        "SELECT d.tenant_id, d.id AS device_id, g.id AS group_id
           FROM device_groups g JOIN end_users u ON u.tenant_id = g.tenant_id
           JOIN devices d ON d.tenant_id = g.tenant_id AND d.primary_user_id = u.id
          WHERE g.kind = 'user' AND g.deleted_at IS NULL AND {}
            AND (regexp_match(d.agent_version, '^([0-9]{{1,6}})[.]([0-9]{{1,6}})[.]([0-9]{{1,6}})([-+]|$)'))[1:3]::int[]
                >= ARRAY[{y}, {m}, {d}]",
        member()
    )
}

#[derive(Debug, Clone, Serialize, FromRow, PartialEq, Eq)]
pub struct GroupRef {
    pub id: Uuid,
    pub name: String,
}

/// The user groups a person is in now, by name.
pub async fn of_user(pool: &PgPool, tenant_id: Uuid, user: Uuid) -> sqlx::Result<Vec<GroupRef>> {
    sqlx::query_as(&format!(
        "SELECT g.id, g.name FROM end_users u JOIN device_groups g
             ON g.tenant_id = u.tenant_id AND g.kind = 'user' AND g.deleted_at IS NULL
          WHERE u.tenant_id = $1 AND u.id = $2 AND {} ORDER BY g.name, g.id",
        member()
    ))
    .bind(tenant_id)
    .bind(user)
    .fetch_all(pool)
    .await
}

/// Every group whose policies a device gets: its own (or the group kept for devices without one,
/// `root_policy::policy_group`) first, then the user groups of its device user. Only the own
/// group for agents older than [`MIN_AGENT`]. Approvals, rollouts and trial groups keep going by
/// the own group alone.
pub async fn policy_groups(
    pool: &PgPool,
    tenant_id: Uuid,
    d: &crate::devices::Device,
) -> sqlx::Result<Vec<Uuid>> {
    let own = crate::root_policy::policy_group(pool, tenant_id, d.device_group_id).await?;
    let mut out: Vec<Uuid> = own.into_iter().collect();
    if d.primary_user_id.is_some() {
        let theirs: Vec<Uuid> = sqlx::query_scalar(&format!(
            "SELECT group_id FROM ({}) x WHERE tenant_id = $1 AND device_id = $2 ORDER BY group_id",
            device_groups_sql()
        ))
        .bind(tenant_id)
        .bind(d.id)
        .fetch_all(pool)
        .await?;
        out.extend(theirs);
    }
    Ok(out)
}

/// The group's name when it is a user group.
pub async fn name(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<Option<GroupRef>> {
    sqlx::query_as(
        "SELECT id, name FROM device_groups WHERE tenant_id = $1 AND id = $2 AND kind = 'user'",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// The devices of a device group and platform that also get user groups' policies, with those
/// groups in the order of [`policy_groups`].
pub async fn by_device(
    pool: &PgPool,
    tenant_id: Uuid,
    device_group: Uuid,
    platform: &str,
) -> sqlx::Result<Vec<(Uuid, Vec<Uuid>)>> {
    sqlx::query_as(&format!(
        "SELECT d.id, array_agg(x.group_id ORDER BY x.group_id) FROM ({}) x
           JOIN devices d ON d.id = x.device_id
          WHERE d.tenant_id = $1 AND d.device_group_id = $2 AND d.platform = $3 AND d.status <> 'retired'
          GROUP BY d.id",
        device_groups_sql()
    ))
    .bind(tenant_id)
    .bind(device_group)
    .bind(platform)
    .fetch_all(pool)
    .await
}

/// A device with the merged policy it last reported and every group it gets policies from
/// ([`policy_groups`]).
#[derive(Debug, Clone, FromRow)]
pub struct Holder {
    pub id: Uuid,
    pub hostname: Option<String>,
    pub merged_policy_sha256: Option<String>,
    pub last_report_at: Option<DateTime<Utc>>,
    /// Its own group; `None`: the group kept for devices without one counts.
    pub device_group_id: Option<Uuid>,
    /// In the order of [`policy_groups`]; empty for agents older than [`MIN_AGENT`].
    pub user_groups: Vec<Uuid>,
}

/// The devices (not retired) of one platform in a device group, or that get policies through a
/// user group, by host name. Give one of the two.
pub async fn holders(
    pool: &PgPool,
    tenant_id: Uuid,
    platform: &str,
    device_group: Option<Uuid>,
    user_group: Option<Uuid>,
) -> sqlx::Result<Vec<Holder>> {
    sqlx::query_as(&format!(
        "SELECT d.id, d.hostname, d.merged_policy_sha256, d.last_report_at, d.device_group_id,
                coalesce(x.ids, '{{}}'::uuid[]) AS user_groups
           FROM devices d
           LEFT JOIN (SELECT y.device_id, array_agg(y.group_id ORDER BY y.group_id) AS ids
                        FROM ({}) y WHERE y.tenant_id = $1 GROUP BY y.device_id) x
             ON x.device_id = d.id
          WHERE d.tenant_id = $1 AND d.platform = $2 AND d.status <> 'retired'
            AND ($3::uuid IS NULL OR d.device_group_id = $3)
            AND ($4::uuid IS NULL OR $4 = ANY(x.ids))
          ORDER BY d.hostname NULLS LAST, d.id",
        device_groups_sql()
    ))
    .bind(tenant_id)
    .bind(platform)
    .bind(device_group)
    .bind(user_group)
    .fetch_all(pool)
    .await
}

/// A user group as the console lists it.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct UserGroup {
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub created_at: DateTime<Utc>,
    /// People in it now, however they got there.
    pub member_count: i64,
    /// Devices of those people that aren't retired.
    pub device_count: i64,
    pub policy_count: i64,
    /// Groups of the identity provider that fill it.
    pub mappings: Vec<String>,
}

fn select(filter: &str) -> String {
    let member = member();
    format!(
        "SELECT g.id, g.name, g.description, g.created_at,
            (SELECT count(*) FROM end_users u WHERE u.tenant_id = g.tenant_id AND {member}) AS member_count,
            (SELECT count(*) FROM end_users u JOIN devices d ON d.primary_user_id = u.id AND d.status <> 'retired'
              WHERE u.tenant_id = g.tenant_id AND {member}) AS device_count,
            (SELECT count(*) FROM group_policy_assignments a WHERE a.group_id = g.id) AS policy_count,
            ARRAY(SELECT i.claim_value FROM identity_group_mappings i WHERE i.group_id = g.id
                   ORDER BY i.claim_value) AS mappings
           FROM device_groups g
          WHERE g.tenant_id = $1 AND g.kind = 'user' AND g.deleted_at IS NULL {filter}
          ORDER BY g.name, g.id"
    )
}

pub async fn list(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<UserGroup>> {
    sqlx::query_as(&select(""))
        .bind(tenant_id)
        .fetch_all(pool)
        .await
}

pub async fn get(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<Option<UserGroup>> {
    sqlx::query_as(&select("AND g.id = $2"))
        .bind(tenant_id)
        .bind(id)
        .fetch_optional(pool)
        .await
}

/// Somebody in a user group, and why.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Member {
    pub id: Uuid,
    pub username: String,
    pub display_name: String,
    pub disabled: bool,
    /// Picked by hand.
    pub by_hand: bool,
    /// Mapped groups of the identity provider that put the person here.
    pub through: Vec<String>,
    pub groups_synced_at: Option<DateTime<Utc>>,
    /// When the daily check last confirmed them at the directory.
    pub groups_checked_at: Option<DateTime<Utc>>,
    pub device_count: i64,
}

/// The people in a group now, and disabled ones picked by hand (who count again once enabled).
pub async fn members(
    ex: impl sqlx::PgExecutor<'_>,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Vec<Member>> {
    let member = member();
    sqlx::query_as(&format!(
        "SELECT u.id, u.username, u.display_name, u.disabled_at IS NOT NULL AS disabled,
                EXISTS (SELECT 1 FROM user_group_members m
                         WHERE m.group_id = g.id AND m.end_user_id = u.id) AS by_hand,
                ARRAY(SELECT i.claim_value FROM identity_group_mappings i
                       WHERE i.group_id = g.id AND i.claim_value = ANY(u.idp_groups)
                         AND {FRESH}
                       ORDER BY 1) AS through,
                u.groups_synced_at, u.groups_checked_at,
                (SELECT count(*) FROM devices d WHERE d.primary_user_id = u.id
                    AND d.status <> 'retired') AS device_count
           FROM device_groups g JOIN end_users u ON u.tenant_id = g.tenant_id
          WHERE g.tenant_id = $1 AND g.id = $2 AND g.kind = 'user' AND g.deleted_at IS NULL
            AND ({member} OR EXISTS (SELECT 1 FROM user_group_members m
                                        WHERE m.group_id = g.id AND m.end_user_id = u.id))
          ORDER BY u.display_name, u.username"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_all(ex)
    .await
}

/// The people in a group now.
pub async fn people(conn: &mut PgConnection, tenant_id: Uuid, id: Uuid) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar(&format!(
        "SELECT u.id FROM device_groups g JOIN end_users u ON u.tenant_id = g.tenant_id
          WHERE g.tenant_id = $1 AND g.id = $2 AND g.kind = 'user' AND g.deleted_at IS NULL AND {}",
        member()
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_all(conn)
    .await
}

/// A device a user group reaches through its device user.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Reached {
    pub id: Uuid,
    pub hostname: Option<String>,
    pub platform: String,
    pub agent_version: Option<String>,
    pub end_user_id: Uuid,
    /// The agent is new enough to get policies through user groups.
    #[sqlx(skip)]
    pub supported: bool,
}

/// Devices (not retired) whose device user is in the group.
pub async fn devices(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Vec<Reached>> {
    let member = member();
    let mut rows: Vec<Reached> = sqlx::query_as(&format!(
        "SELECT d.id, d.hostname, d.platform, d.agent_version, u.id AS end_user_id
           FROM device_groups g JOIN end_users u ON u.tenant_id = g.tenant_id
           JOIN devices d ON d.primary_user_id = u.id AND d.status <> 'retired'
          WHERE g.tenant_id = $1 AND g.id = $2 AND g.kind = 'user' AND g.deleted_at IS NULL
            AND {member}
          ORDER BY d.hostname NULLS LAST, d.id"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_all(conn)
    .await?;
    for r in &mut rows {
        r.supported = agent_can(r.agent_version.as_deref());
    }
    Ok(rows)
}

/// Devices (not retired) of a person.
pub async fn devices_of_user(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    user: Uuid,
) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar(
        "SELECT id FROM devices WHERE tenant_id = $1 AND primary_user_id = $2 AND status <> 'retired'",
    )
    .bind(tenant_id)
    .bind(user)
    .fetch_all(conn)
    .await
}

/// The tenant's user groups that aren't deleted.
pub async fn ids(conn: &mut PgConnection, tenant_id: Uuid) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar(
        "SELECT id FROM device_groups WHERE tenant_id = $1 AND kind = 'user' AND deleted_at IS NULL",
    )
    .bind(tenant_id)
    .fetch_all(conn)
    .await
}

/// `None` when a device or user group has the name already.
pub async fn create(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    name: &str,
    description: Option<&str>,
) -> sqlx::Result<Option<Uuid>> {
    sqlx::query_scalar(
        "INSERT INTO device_groups (id, tenant_id, name, description, kind)
         VALUES ($1, $2, $3, $4, 'user') ON CONFLICT (tenant_id, name) DO NOTHING RETURNING id",
    )
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(name)
    .bind(description)
    .fetch_optional(conn)
    .await
}

/// `false` when another group has the name.
pub async fn rename(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    name: &str,
    description: Option<&str>,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE device_groups SET name = $3, description = $4
          WHERE tenant_id = $1 AND id = $2 AND kind = 'user'
            AND NOT EXISTS (SELECT 1 FROM device_groups o
                             WHERE o.tenant_id = $1 AND o.name = $3 AND o.id <> $2)",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(name)
    .bind(description)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// Replace the people picked by hand. Who added somebody and when stays for those kept.
/// Returns the people added and removed; people of other tenants are left out.
pub async fn set_members(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    users: &[Uuid],
    actor: &str,
) -> sqlx::Result<(Vec<Uuid>, Vec<Uuid>)> {
    let removed = sqlx::query_scalar(
        "DELETE FROM user_group_members WHERE tenant_id = $1 AND group_id = $2
            AND NOT end_user_id = ANY($3) RETURNING end_user_id",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(users)
    .fetch_all(&mut *conn)
    .await?;
    let added = sqlx::query_scalar(
        "INSERT INTO user_group_members (tenant_id, group_id, end_user_id, added_by)
         SELECT $1, $2, u.id, $4 FROM end_users u WHERE u.tenant_id = $1 AND u.id = ANY($3)
         ON CONFLICT DO NOTHING RETURNING end_user_id",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(users)
    .bind(actor)
    .fetch_all(conn)
    .await?;
    Ok((added, removed))
}

/// Replace the groups of the identity provider that fill a user group.
pub async fn set_mappings(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    values: &[String],
    actor: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "DELETE FROM identity_group_mappings WHERE tenant_id = $1 AND group_id = $2
            AND NOT claim_value = ANY($3)",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(values)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "INSERT INTO identity_group_mappings (tenant_id, claim_value, group_id, created_by)
         SELECT $1, v, $2, $4 FROM unnest($3::text[]) v ON CONFLICT DO NOTHING",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(values)
    .bind(actor)
    .execute(conn)
    .await?;
    Ok(())
}

/// A group of the identity provider seen at sign-ins, and how many people have it.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct SeenGroup {
    pub value: String,
    pub people: i64,
}

pub async fn seen_groups(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<SeenGroup>> {
    sqlx::query_as(
        "SELECT v AS value, count(*) AS people FROM end_users u, unnest(u.idp_groups) v
          WHERE u.tenant_id = $1 GROUP BY v ORDER BY v LIMIT 2000",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Those of these policies that are attached to a group of the other kind: policy and group name.
pub async fn attached_to_other_kind(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    policies: &[Uuid],
    kind: &str,
) -> sqlx::Result<Vec<(Uuid, String)>> {
    sqlx::query_as(
        "SELECT a.policy_id, g.name FROM group_policy_assignments a JOIN device_groups g ON g.id = a.group_id
          WHERE a.tenant_id = $1 AND a.policy_id = ANY($2) AND g.kind <> $3 AND g.deleted_at IS NULL
          ORDER BY g.name",
    )
    .bind(tenant_id)
    .bind(policies)
    .bind(kind)
    .fetch_all(conn)
    .await
}

/// One signing of user groups at a time: a policy in several of them moves in all at once.
pub async fn lock(conn: &mut PgConnection) -> sqlx::Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('mdm.user_groups'))")
        .execute(conn)
        .await?;
    Ok(())
}

/// The user groups other than `except` that hold one of these policies at another version.
pub async fn behind(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    except: Uuid,
    items: &[(Uuid, i64, i32)],
) -> sqlx::Result<Vec<Uuid>> {
    let (ids, versions): (Vec<Uuid>, Vec<i64>) = items.iter().map(|i| (i.0, i.1)).unzip();
    sqlx::query_scalar(
        "SELECT DISTINCT g.id FROM unnest($3::uuid[], $4::bigint[]) n(policy_id, version)
           JOIN group_policy_assignments a ON a.policy_id = n.policy_id AND a.version <> n.version
           JOIN device_groups g ON g.id = a.group_id AND g.kind = 'user' AND g.deleted_at IS NULL
          WHERE a.tenant_id = $1 AND g.id <> $2 ORDER BY g.id",
    )
    .bind(tenant_id)
    .bind(except)
    .bind(ids)
    .bind(versions)
    .fetch_all(conn)
    .await
}

/// Nudge devices to sync now (`mdm-broker` sends it on each device's own topic). Lost nudges only
/// delay a device until its next check-in.
pub async fn nudge(conn: &mut PgConnection, tenant_id: Uuid, devices: &[Uuid]) -> sqlx::Result<()> {
    // PostgreSQL refuses notifications over 8000 bytes.
    for part in devices.chunks(150) {
        let payload = serde_json::json!({"kind": "device_policy", "tenant_id": tenant_id,
                                         "device_ids": part});
        sqlx::query("SELECT pg_notify('mdm_push', $1)")
            .bind(payload.to_string())
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_agents_that_read_the_group_list() {
        for (v, can) in [
            (Some("26.12.16"), false),
            (Some("26.12.17"), true),
            (Some("26.12.17+g1234567"), true),
            (Some("27.1.2"), true),
            (Some("0.1.0"), false),
            (Some("unknown"), false),
            (None, false),
        ] {
            assert_eq!(agent_can(v), can, "{v:?}");
        }
    }
}
