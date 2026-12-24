// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Device naming rules and the devices named by them (docs/design/device-naming-rules.md).

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// A naming rule: the default one (no group), or what a policy says for a device group.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct NamingRule {
    pub id: Uuid,
    pub device_group_id: Option<Uuid>,
    pub device_group_name: Option<String>,
    /// The policy the rule comes from; absent in the default rule.
    pub policy_id: Option<Uuid>,
    pub policy_name: Option<String>,
    /// Platforms the policy's rule is for; empty: all.
    pub platforms: Vec<String>,
    /// Off: the devices it covers aren't named.
    pub enabled: bool,
    pub template: String,
    /// Windows, Linux and FreeBSD: change the computer's own host name too, once.
    pub change_hostname: bool,
    /// Windows, with `change_hostname`: restart when the update schedule allows it.
    pub restart: bool,
    /// Devices enrolled from then on are named by themselves.
    pub started_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub updated_by: String,
    /// Devices in use that carry a name from this rule.
    pub named_devices: i64,
}

impl NamingRule {
    pub fn covers(&self, d: &NamingDevice) -> bool {
        self.policy_id.is_some()
            && self.device_group_id == d.policy_group
            && self.platforms.contains(&d.platform)
    }
}

/// The rule of a device: its group's policy first, then the default.
pub fn rule_for<'a>(rules: &'a [NamingRule], d: &NamingDevice) -> Option<&'a NamingRule> {
    rules
        .iter()
        .find(|r| r.covers(d))
        .or_else(|| rules.iter().find(|r| r.policy_id.is_none()))
}

const RULES: &str = "SELECT r.id, r.device_group_id, g.name AS device_group_name, r.policy_id, p.name AS policy_name,
       r.platforms, r.enabled, r.template, r.change_hostname, r.restart, r.started_at, r.updated_at, r.updated_by,
       (SELECT count(*) FROM device_naming n JOIN devices d ON d.id = n.device_id
         WHERE n.rule_id = r.id AND n.name_key IS NOT NULL AND d.status <> 'retired') AS named_devices
  FROM naming_rules r LEFT JOIN device_groups g ON g.id = r.device_group_id
       LEFT JOIN policies p ON p.id = r.policy_id
 WHERE r.tenant_id = $1 AND g.deleted_at IS NULL";

/// Every rule: the default first, then by group name.
pub async fn rules(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<NamingRule>> {
    sqlx::query_as(&format!(
        "{RULES} ORDER BY r.policy_id IS NOT NULL, g.name, r.setting_id"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn rule(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<NamingRule>> {
    sqlx::query_as(&format!("{RULES} AND r.id = $2"))
        .bind(tenant_id)
        .bind(id)
        .fetch_optional(conn)
        .await
}

/// The default rule as a server starts with it: on, for devices enrolled from now on.
pub async fn ensure_default(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    template: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO naming_rules (id, tenant_id, template, updated_by) VALUES ($1, $2, $3, 'system')
         ON CONFLICT (tenant_id, device_group_id, policy_id, setting_id) DO NOTHING",
    )
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(template)
    .execute(conn)
    .await?;
    Ok(())
}

pub struct SaveRule<'a> {
    pub enabled: bool,
    pub template: &'a str,
    pub change_hostname: bool,
    pub restart: bool,
    pub by: &'a str,
}

/// Change the default rule. Turned on again, it is for devices enrolled from then on.
pub async fn save_default(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    r: &SaveRule<'_>,
) -> sqlx::Result<Uuid> {
    sqlx::query_scalar(
        "UPDATE naming_rules
            SET started_at = CASE WHEN $2 AND NOT enabled THEN now() ELSE started_at END,
                enabled = $2, template = $3, change_hostname = $4, restart = $5, updated_by = $6,
                updated_at = now()
          WHERE tenant_id = $1 AND policy_id IS NULL RETURNING id",
    )
    .bind(tenant_id)
    .bind(r.enabled)
    .bind(r.template)
    .bind(r.change_hostname)
    .bind(r.restart)
    .bind(r.by)
    .fetch_one(conn)
    .await
}

/// What a group's policies say about naming.
#[derive(Debug, Clone, PartialEq)]
pub struct PolicyRule {
    pub device_group_id: Uuid,
    pub policy_id: Uuid,
    pub setting_id: String,
    pub platforms: Vec<String>,
    pub enabled: bool,
    pub template: String,
    pub change_hostname: bool,
    pub restart: bool,
    /// When the group's manifest was signed.
    pub since: DateTime<Utc>,
}

/// The latest signed manifest of every group in use.
pub async fn revisions(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<(Uuid, i64)>> {
    sqlx::query_as(
        "SELECT m.group_id, max(m.revision) FROM group_manifests m
           JOIN device_groups g ON g.id = m.group_id AND g.deleted_at IS NULL
          WHERE m.tenant_id = $1 GROUP BY m.group_id",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Make the stored policy rules those of the groups' policies. A rule that stays keeps its start.
pub async fn sync_policy_rules(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    rules: &[PolicyRule],
) -> sqlx::Result<()> {
    let mut keep = vec![];
    for r in rules {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO naming_rules AS n (id, tenant_id, device_group_id, policy_id, setting_id, platforms,
                    enabled, template, change_hostname, restart, started_at, updated_by)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'policy')
             ON CONFLICT (tenant_id, device_group_id, policy_id, setting_id) DO UPDATE
                SET started_at = CASE WHEN EXCLUDED.enabled AND NOT n.enabled THEN EXCLUDED.started_at
                                      ELSE n.started_at END,
                    platforms = EXCLUDED.platforms, enabled = EXCLUDED.enabled,
                    template = EXCLUDED.template, change_hostname = EXCLUDED.change_hostname,
                    restart = EXCLUDED.restart,
                    updated_at = CASE WHEN n.updated_at < EXCLUDED.started_at THEN EXCLUDED.started_at
                                      ELSE n.updated_at END
             RETURNING id",
        )
        .bind(Uuid::now_v7())
        .bind(tenant_id)
        .bind(r.device_group_id)
        .bind(r.policy_id)
        .bind(&r.setting_id)
        .bind(&r.platforms)
        .bind(r.enabled)
        .bind(&r.template)
        .bind(r.change_hostname)
        .bind(r.restart)
        .bind(r.since)
        .fetch_one(&mut *conn)
        .await?;
        keep.push(id);
    }
    sqlx::query(
        "DELETE FROM naming_rules WHERE tenant_id = $1 AND policy_id IS NOT NULL AND id <> ALL($2)",
    )
    .bind(tenant_id)
    .bind(&keep)
    .execute(conn)
    .await?;
    Ok(())
}

/// What a rule needs to know about a device, and what an earlier round left.
#[derive(Debug, Clone, FromRow)]
pub struct NamingDevice {
    pub id: Uuid,
    pub platform: String,
    pub device_group_id: Option<Uuid>,
    /// The group its policies come from (`root_policy::policy_group`).
    pub policy_group: Option<Uuid>,
    pub group_name: Option<String>,
    pub enrolled_at: DateTime<Utc>,
    pub shown: Option<String>,
    pub custom_name: Option<String>,
    pub reported_hostname: Option<String>,
    pub serial: Option<String>,
    pub asset_tag: Option<String>,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub user_name: Option<String>,
    pub username: Option<String>,
    pub department: Option<String>,
    /// The `mdm` inventory section, once reported.
    pub mdm: Option<serde_json::Value>,
    /// Whether a rule names this device (`device_naming` has a row).
    pub by_rule: bool,
    pub rule_id: Option<Uuid>,
    /// The device's group when it was named.
    pub named_group: Option<Uuid>,
    pub template: Option<String>,
    pub name_key: Option<String>,
    pub number: Option<i32>,
    pub host_pending: Option<bool>,
    pub restart: Option<bool>,
}

/// Every device in use, oldest first, so that numbers follow the order of enrollment.
pub async fn devices(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<NamingDevice>> {
    sqlx::query_as(
        "SELECT d.id, d.platform, d.device_group_id,
                COALESCE(d.device_group_id, (SELECT r.ungrouped_group_id FROM root_policies r
                    JOIN device_groups u ON u.id = r.ungrouped_group_id AND u.deleted_at IS NULL
                   WHERE r.tenant_id = $1 LIMIT 1)) AS policy_group,
                g.name AS group_name, d.enrolled_at,
                d.hostname AS shown, d.custom_name, d.reported_hostname, d.serial, d.asset_tag,
                h.data->>'manufacturer' AS manufacturer, h.data->>'model' AS model,
                NULLIF(u.display_name, '') AS user_name, u.username, u.department, m.data AS mdm,
                n.device_id IS NOT NULL AS by_rule, n.rule_id, n.device_group_id AS named_group, n.template, n.name_key, n.number,
                n.host_pending, n.restart
           FROM devices d
           LEFT JOIN device_groups g ON g.id = d.device_group_id
           LEFT JOIN end_users u ON u.id = d.primary_user_id
           LEFT JOIN device_inventory h ON h.device_id = d.id AND h.section = 'hardware'
           LEFT JOIN device_inventory m ON m.device_id = d.id AND m.section = 'mdm'
           LEFT JOIN device_naming n ON n.device_id = d.id
          WHERE d.tenant_id = $1 AND d.status <> 'retired'
          ORDER BY d.enrolled_at, d.id",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// One round at a time, whatever number of servers runs. Held until the transaction ends.
pub async fn lock(conn: &mut PgConnection) -> sqlx::Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('mdm.device_naming'))")
        .execute(conn)
        .await?;
    Ok(())
}

/// Whether the device's name is still the one the round read, with the device locked: an admin may
/// have renamed it since.
pub async fn unchanged(conn: &mut PgConnection, d: &NamingDevice) -> sqlx::Result<bool> {
    let now: Option<(Option<String>, bool)> = sqlx::query_as(
        "SELECT custom_name, EXISTS (SELECT 1 FROM device_naming n WHERE n.device_id = devices.id)
           FROM devices WHERE id = $1 AND status <> 'retired' FOR UPDATE",
    )
    .bind(d.id)
    .fetch_optional(conn)
    .await?;
    Ok(now == Some((d.custom_name.clone(), d.by_rule)))
}

/// Whether another device in use shows this name.
pub async fn name_taken(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    name: &str,
) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM devices
          WHERE tenant_id = $1 AND id <> $2 AND status <> 'retired' AND lower(hostname) = lower($3))",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(name)
    .fetch_one(conn)
    .await
}

/// The number after the highest one given under this key. Numbers of retired devices don't return.
pub async fn next_number(conn: &mut PgConnection, tenant_id: Uuid, key: &str) -> sqlx::Result<i32> {
    sqlx::query_scalar(
        "SELECT COALESCE(max(number), 0) + 1 FROM device_naming WHERE tenant_id = $1 AND name_key = $2",
    )
    .bind(tenant_id)
    .bind(key)
    .fetch_one(conn)
    .await
}

/// Whether another device in use was told to take this host name and hasn't reported it yet.
pub async fn host_name_promised(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    name: &str,
) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM device_commands c JOIN devices d ON d.id = c.device_id
          WHERE c.tenant_id = $1 AND c.device_id <> $2 AND c.type = 'set_hostname'
            AND c.status NOT IN ('failed', 'rejected', 'unsupported', 'expired') AND c.expires_at > now() AND d.status <> 'retired'
            AND lower(c.params->>'hostname') = lower($3))",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(name)
    .fetch_one(conn)
    .await
}

pub struct Named<'a> {
    pub rule_id: Uuid,
    pub device_group_id: Option<Uuid>,
    pub template: &'a str,
    pub name_key: &'a str,
    pub number: Option<i32>,
    pub host_pending: bool,
    pub restart: bool,
}

pub async fn set_named(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    n: &Named<'_>,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO device_naming (device_id, tenant_id, rule_id, device_group_id, template, name_key, number, host_pending, restart)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT (device_id) DO UPDATE
            SET rule_id = EXCLUDED.rule_id, device_group_id = EXCLUDED.device_group_id,
                template = EXCLUDED.template, name_key = EXCLUDED.name_key,
                number = EXCLUDED.number, host_pending = EXCLUDED.host_pending,
                restart = EXCLUDED.restart, updated_at = now()",
    )
    .bind(device_id)
    .bind(tenant_id)
    .bind(n.rule_id)
    .bind(n.device_group_id)
    .bind(n.template)
    .bind(n.name_key)
    .bind(n.number)
    .bind(n.host_pending)
    .bind(n.restart)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn host_done(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE device_naming SET host_pending = false, updated_at = now() WHERE tenant_id = $1 AND device_id = $2",
    )
    .bind(tenant_id)
    .bind(device_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// An admin chose a name: no rule touches it. Without one, a rule may name the device again.
pub async fn admin_named(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    has_name: bool,
) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM device_naming WHERE tenant_id = $1 AND device_id = $2")
        .bind(tenant_id)
        .bind(device_id)
        .execute(&mut *conn)
        .await?;
    if !has_name {
        // Only where a rule covers the device now: a later one is for devices enrolled after it.
        sqlx::query(
            "INSERT INTO device_naming (device_id, tenant_id)
             SELECT d.id, d.tenant_id FROM devices d
              WHERE d.id = $1 AND d.tenant_id = $2
                AND EXISTS (SELECT 1 FROM naming_rules r WHERE r.tenant_id = $2 AND r.enabled
                             AND (r.policy_id IS NULL OR r.device_group_id = d.device_group_id))",
        )
        .bind(device_id)
        .bind(tenant_id)
        .execute(conn)
        .await?;
    }
    Ok(())
}

/// A record that takes another's place keeps its rule name as one, with its number. The host name
/// question was settled for the old record.
pub async fn inherit(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    new_id: Uuid,
    old_id: Uuid,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO device_naming (device_id, tenant_id, rule_id, device_group_id, template, name_key, number)
         SELECT $2, tenant_id, rule_id, device_group_id, template, name_key, number
           FROM device_naming WHERE tenant_id = $1 AND device_id = $3
         ON CONFLICT (device_id) DO NOTHING",
    )
    .bind(tenant_id)
    .bind(new_id)
    .bind(old_id)
    .execute(conn)
    .await?;
    Ok(())
}
