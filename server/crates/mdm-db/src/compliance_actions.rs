// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Compliance actions (docs/design/compliance-configuration.md, "Actions when a device isn't
//! compliant"): each device group's plan of steps, every device's current non-compliance and
//! quarantine, and the lookups network access control systems make.
//!
//! A device is non-compliant when its last policy report says so (`devices.compliance`) or a
//! compliance profile's latest result does (`device_compliance.state`); it is compliant again
//! when neither does and at least one says compliant. A device that reports nothing is neither
//! (AGENTS.md rule 5): its steps pause and nothing new happens to it.

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Plan {
    pub device_group_id: Uuid,
    pub enabled: bool,
    pub steps: Value,
    pub updated_by: String,
    pub updated_at: DateTime<Utc>,
}

pub async fn plans(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Plan>> {
    sqlx::query_as(
        "SELECT device_group_id, enabled, steps, updated_by, updated_at
           FROM compliance_action_plans WHERE tenant_id = $1 ORDER BY device_group_id",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn plan(pool: &PgPool, tenant_id: Uuid, group: Uuid) -> sqlx::Result<Option<Plan>> {
    sqlx::query_as(
        "SELECT device_group_id, enabled, steps, updated_by, updated_at
           FROM compliance_action_plans WHERE tenant_id = $1 AND device_group_id = $2",
    )
    .bind(tenant_id)
    .bind(group)
    .fetch_optional(pool)
    .await
}

pub async fn put_plan(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    group: Uuid,
    enabled: bool,
    steps: &Value,
    actor: &str,
) -> sqlx::Result<Plan> {
    sqlx::query_as(
        "INSERT INTO compliance_action_plans (tenant_id, device_group_id, enabled, steps, updated_by)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (tenant_id, device_group_id) DO UPDATE
            SET enabled = $3, steps = $4, updated_by = $5, updated_at = now()
         RETURNING device_group_id, enabled, steps, updated_by, updated_at",
    )
    .bind(tenant_id)
    .bind(group)
    .bind(enabled)
    .bind(steps)
    .bind(actor)
    .fetch_one(conn)
    .await
}

pub async fn delete_plan(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    group: Uuid,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "DELETE FROM compliance_action_plans WHERE tenant_id = $1 AND device_group_id = $2",
    )
    .bind(tenant_id)
    .bind(group)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// A live device's compliance as the actions see it, with its group's plan and its state row.
#[derive(Debug, Clone, FromRow)]
pub struct Candidate {
    pub device_id: Uuid,
    pub platform: String,
    pub device_group_id: Option<Uuid>,
    /// `non_compliant`, `compliant` or NULL (nothing reported).
    pub verdict: Option<String>,
    pub plan_enabled: Option<bool>,
    pub steps: Option<Value>,
    pub since: Option<DateTime<Utc>>,
    pub steps_done: Option<Value>,
    pub quarantined_at: Option<DateTime<Utc>>,
    pub quarantine_source: Option<String>,
    /// When a plan paused the device's work apps (Android); resumed when compliant again.
    pub apps_paused_at: Option<DateTime<Utc>>,
    pub has_row: bool,
}

/// Devices the engine looks at: every live device that is non-compliant now, or has a state
/// row (to release it or keep counting).
pub async fn candidates(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Candidate>> {
    sqlx::query_as(
        "WITH v AS (
            SELECT d.id, d.platform, d.device_group_id,
                   CASE
                     WHEN d.compliance = 'non_compliant'
                          OR EXISTS (SELECT 1 FROM device_compliance c
                                      WHERE c.device_id = d.id AND c.state = 'non_compliant')
                       THEN 'non_compliant'
                     WHEN d.compliance = 'compliant'
                          OR EXISTS (SELECT 1 FROM device_compliance c
                                      WHERE c.device_id = d.id AND c.state = 'compliant')
                       THEN 'compliant'
                   END AS verdict
              FROM devices d
             WHERE d.tenant_id = $1 AND d.status <> 'retired')
         SELECT v.id AS device_id, v.platform, v.device_group_id, v.verdict,
                p.enabled AS plan_enabled, p.steps, n.since, n.steps_done, n.quarantined_at,
                n.quarantine_source, n.apps_paused_at, n.device_id IS NOT NULL AS has_row
           FROM v
           LEFT JOIN compliance_action_plans p
                  ON p.tenant_id = $1 AND p.device_group_id = v.device_group_id
           LEFT JOIN device_noncompliance n ON n.device_id = v.id
          WHERE v.verdict = 'non_compliant' OR n.device_id IS NOT NULL",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Starts counting a device's non-compliance (keeps an earlier start).
pub async fn mark_since(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    at: DateTime<Utc>,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO device_noncompliance (device_id, tenant_id, since) VALUES ($1, $2, $3)
         ON CONFLICT (device_id) DO UPDATE
            SET since = coalesce(device_noncompliance.since, $3), updated_at = now()",
    )
    .bind(device_id)
    .bind(tenant_id)
    .bind(at)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn step_done(conn: &mut PgConnection, device_id: Uuid, step: usize) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE device_noncompliance
            SET steps_done = steps_done || to_jsonb($2::int), updated_at = now()
          WHERE device_id = $1 AND NOT steps_done @> to_jsonb($2::int)",
    )
    .bind(device_id)
    .bind(step as i32)
    .execute(conn)
    .await?;
    Ok(())
}

/// Records that a plan paused the device's work apps (`at`), or that they were resumed (None).
pub async fn set_apps_paused(
    conn: &mut PgConnection,
    device_id: Uuid,
    at: Option<DateTime<Utc>>,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE device_noncompliance SET apps_paused_at = $2, updated_at = now() WHERE device_id = $1")
        .bind(device_id)
        .bind(at)
        .execute(conn)
        .await?;
    Ok(())
}

/// Puts a device in quarantine (a manual quarantine wins over a plan's).
pub async fn quarantine(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    vlan: Option<&str>,
    source: &str,
    reason: Option<&str>,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO device_noncompliance (device_id, tenant_id, quarantined_at, quarantine_vlan,
                quarantine_source, quarantine_reason)
         VALUES ($1, $2, now(), $3, $4, $5)
         ON CONFLICT (device_id) DO UPDATE
            SET quarantined_at = coalesce(device_noncompliance.quarantined_at, now()),
                quarantine_vlan = coalesce($3, device_noncompliance.quarantine_vlan),
                quarantine_source = CASE WHEN device_noncompliance.quarantine_source = 'manual'
                                         THEN 'manual' ELSE $4 END,
                quarantine_reason = coalesce($5, device_noncompliance.quarantine_reason),
                updated_at = now()",
    )
    .bind(device_id)
    .bind(tenant_id)
    .bind(vlan)
    .bind(source)
    .bind(reason)
    .execute(conn)
    .await?;
    Ok(())
}

/// Ends a device's non-compliance and quarantine (row removed). Returns whether it had one.
pub async fn clear(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<bool> {
    Ok(
        sqlx::query("DELETE FROM device_noncompliance WHERE tenant_id = $1 AND device_id = $2")
            .bind(tenant_id)
            .bind(device_id)
            .execute(conn)
            .await?
            .rows_affected()
            > 0,
    )
}

/// Releases a quarantine by hand: the device stays counted as non-compliant (if it is), but
/// leaves quarantine; a plan's quarantine step done already doesn't run again until the device
/// was compliant once.
pub async fn release(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE device_noncompliance
            SET quarantined_at = NULL, quarantine_vlan = NULL, quarantine_source = NULL,
                quarantine_reason = NULL, updated_at = now()
          WHERE tenant_id = $1 AND device_id = $2 AND quarantined_at IS NOT NULL",
    )
    .bind(tenant_id)
    .bind(device_id)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// A device's state for the console and for network access control.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct State {
    pub device_id: Uuid,
    pub hostname: Option<String>,
    pub serial: Option<String>,
    pub platform: String,
    pub device_group_id: Option<Uuid>,
    pub since: Option<DateTime<Utc>>,
    pub steps_done: Value,
    pub quarantined_at: Option<DateTime<Utc>>,
    pub quarantine_vlan: Option<String>,
    pub quarantine_source: Option<String>,
    pub quarantine_reason: Option<String>,
}

const STATE_COLS: &str =
    "n.device_id, d.hostname, d.serial, d.platform, d.device_group_id, n.since,
     n.steps_done, n.quarantined_at, n.quarantine_vlan, n.quarantine_source, n.quarantine_reason";

/// Every device with a state row (in scope), quarantined first.
pub async fn states(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    quarantined_only: bool,
) -> sqlx::Result<Vec<State>> {
    sqlx::query_as(&format!(
        "SELECT {STATE_COLS} FROM device_noncompliance n JOIN devices d ON d.id = n.device_id
          WHERE n.tenant_id = $1 AND d.status <> 'retired'
            AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
            AND (NOT $3 OR n.quarantined_at IS NOT NULL)
          ORDER BY n.quarantined_at IS NULL, n.since NULLS LAST, d.hostname"
    ))
    .bind(tenant_id)
    .bind(groups)
    .bind(quarantined_only)
    .fetch_all(pool)
    .await
}

pub async fn state(pool: &PgPool, tenant_id: Uuid, device_id: Uuid) -> sqlx::Result<Option<State>> {
    sqlx::query_as(&format!(
        "SELECT {STATE_COLS} FROM device_noncompliance n JOIN devices d ON d.id = n.device_id
          WHERE n.tenant_id = $1 AND n.device_id = $2"
    ))
    .bind(tenant_id)
    .bind(device_id)
    .fetch_optional(pool)
    .await
}

/// MAC address as 12 lower-case hex digits (any separators), or `None`.
pub fn normalise_mac(s: &str) -> Option<String> {
    let hex: String = s
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | '.' | ' '))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    (hex.len() == 12 && hex.chars().all(|c| c.is_ascii_hexdigit()) && hex != "000000000000")
        .then_some(hex)
}

/// Live devices of the tenant matching one identifier a network access control system knows:
/// a MAC address of an interface in the `network` inventory, the SHA-256 of a device
/// certificate (live or revoked: a revoked one still names the device), or a serial number.
pub async fn lookup(
    pool: &PgPool,
    tenant_id: Uuid,
    mac: Option<&str>,
    cert_sha256: Option<&str>,
    serial: Option<&str>,
) -> sqlx::Result<Vec<(Uuid, Option<String>)>> {
    sqlx::query_as(
        "SELECT d.id, d.compliance FROM devices d
          WHERE d.tenant_id = $1 AND d.status <> 'retired'
            AND (($2::text IS NOT NULL AND EXISTS (
                    SELECT 1 FROM device_inventory i,
                           jsonb_array_elements(coalesce(i.data->'interfaces', '[]')) x
                     WHERE i.device_id = d.id AND i.section = 'network'
                       AND lower(regexp_replace(x->>'mac', '[^0-9A-Fa-f]', '', 'g')) = $2))
              OR ($3::text IS NOT NULL AND EXISTS (
                    SELECT 1 FROM issued_certs c
                     WHERE c.tenant_id = $1 AND c.sha256 = $3
                       AND (c.device_id = d.id OR c.network_device_id = d.id)))
              OR ($4::text IS NOT NULL AND d.serial = $4))
          ORDER BY d.last_seen DESC NULLS LAST LIMIT 5",
    )
    .bind(tenant_id)
    .bind(mac)
    .bind(cert_sha256)
    .bind(serial)
    .fetch_all(pool)
    .await
}

#[cfg(test)]
mod tests {
    use super::normalise_mac;

    #[test]
    fn macs_in_any_notation() {
        let want = Some("001a2b3c4d5e".to_string());
        assert_eq!(normalise_mac("00:1A:2B:3C:4D:5E"), want);
        assert_eq!(normalise_mac("00-1a-2b-3c-4d-5e"), want);
        assert_eq!(normalise_mac("001a.2b3c.4d5e"), want);
        assert_eq!(normalise_mac("001A2B3C4D5E"), want);
        assert_eq!(normalise_mac("00:00:00:00:00:00"), None);
        assert_eq!(normalise_mac("zz:1a:2b:3c:4d:5e"), None);
        assert_eq!(normalise_mac("00:1a:2b"), None);
    }
}
