// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Windows services across the fleet (contract §26.4; PLAN.md, Windows service hardening): read
//! from the `services` inventory section each Windows agent reports (`device_inventory`), so no
//! table of its own. Devices whose agent doesn't send the section are simply not in the counts
//! (rule 5).

use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

/// Every service item of every visible, non-retired device.
const ITEMS: &str = "SELECT d.id AS device_id, d.hostname,
            d.device_group_id AS group_id, g.name AS group_name, lower(e->>'name') AS key,
            e->>'name' AS name, e->>'display_name' AS display_name,
            e->>'startup' AS startup, e->>'state' AS state, e->>'account' AS account,
            e->>'binary_path' AS binary_path,
            COALESCE(e->'findings', '[]'::jsonb) AS findings
       FROM devices d
       JOIN device_inventory i ON i.device_id = d.id AND i.section = 'services'
       LEFT JOIN device_groups g ON g.id = d.device_group_id AND g.tenant_id = d.tenant_id AND g.deleted_at IS NULL
       CROSS JOIN LATERAL jsonb_array_elements(COALESCE(i.data->'items', '[]'::jsonb)) e
      WHERE d.tenant_id = $1 AND d.status <> 'retired'
        AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))";

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct FleetService {
    pub name: String,
    pub display_name: Option<String>,
    pub devices: i64,
    pub automatic: i64,
    pub manual: i64,
    pub disabled: i64,
    pub other_startup: i64,
    pub running: i64,
    pub stopped: i64,
    pub unquoted_path: i64,
    pub writable: i64,
}

/// `q`: substring of the name or display name; `finding`: only services with that finding.
pub async fn fleet(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    q: Option<&str>,
    finding: Option<&str>,
    offset: i64,
    limit: i64,
) -> sqlx::Result<(i64, Vec<FleetService>)> {
    let pattern = q.map(|q| {
        format!(
            "%{}%",
            q.to_lowercase().replace('%', "\\%").replace('_', "\\_")
        )
    });
    let sql = format!(
        "WITH s AS ({ITEMS}),
              f AS (SELECT * FROM s
                     WHERE ($3::text IS NULL OR key LIKE $3 OR lower(display_name) LIKE $3)
                       AND ($4::text IS NULL OR findings ? $4)),
              g AS (SELECT max(name) AS name, max(display_name) AS display_name,
                           count(DISTINCT device_id) AS devices,
                           count(*) FILTER (WHERE startup IN ('automatic', 'automatic_delayed')) AS automatic,
                           count(*) FILTER (WHERE startup = 'manual') AS manual,
                           count(*) FILTER (WHERE startup = 'disabled') AS disabled,
                           count(*) FILTER (WHERE startup NOT IN ('automatic', 'automatic_delayed', 'manual', 'disabled') OR startup IS NULL) AS other_startup,
                           count(*) FILTER (WHERE state = 'running') AS running,
                           count(*) FILTER (WHERE state = 'stopped') AS stopped,
                           count(*) FILTER (WHERE findings ? 'unquoted_path') AS unquoted_path,
                           count(*) FILTER (WHERE findings ? 'writable_binary' OR findings ? 'writable_folder') AS writable
                      FROM f GROUP BY key)
         SELECT g.*, count(*) OVER () AS total FROM g ORDER BY lower(name) OFFSET $5 LIMIT $6"
    );
    let rows = sqlx::query(&sql)
        .bind(tenant_id)
        .bind(groups)
        .bind(pattern)
        .bind(finding)
        .bind(offset)
        .bind(limit)
        .fetch_all(pool)
        .await?;
    use sqlx::Row;
    let total = rows.first().map(|r| r.get::<i64, _>("total")).unwrap_or(0);
    let items = rows
        .iter()
        .map(FleetService::from_row)
        .collect::<sqlx::Result<Vec<_>>>()?;
    Ok((total, items))
}

/// A device group with devices that have a service.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct GroupCount {
    /// The service's name in lower case.
    #[serde(skip)]
    pub key: String,
    pub id: Uuid,
    pub name: String,
    pub devices: i64,
}

/// The device groups whose devices have the services `keys` (names in lower case), with how many
/// devices each; `finding` as in [`fleet`]. Devices in no group are left out.
pub async fn groups_with(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    keys: &[String],
    finding: Option<&str>,
) -> sqlx::Result<Vec<GroupCount>> {
    let sql = format!(
        "WITH s AS ({ITEMS})
         SELECT key, group_id AS id, group_name AS name, count(DISTINCT device_id) AS devices
           FROM s
          WHERE key = ANY($3) AND group_name IS NOT NULL
            AND ($4::text IS NULL OR findings ? $4)
          GROUP BY key, group_id, group_name
          ORDER BY devices DESC, lower(group_name)"
    );
    sqlx::query_as(&sql)
        .bind(tenant_id)
        .bind(groups)
        .bind(keys)
        .bind(finding)
        .fetch_all(pool)
        .await
}

/// A device's `services` inventory items (empty when it doesn't send the section).
const DEVICE_ITEMS: &str = "SELECT e FROM device_inventory i
            CROSS JOIN LATERAL jsonb_array_elements(COALESCE(i.data->'items', '[]'::jsonb)) e
           WHERE i.device_id = devices.id AND i.section = 'services'";

/// The `windows.service@1` results of a device's latest report.
const DEVICE_RESULTS: &str = "SELECT x->>'state' AS state, COALESCE(x->>'detail', '') AS detail
       FROM (SELECT r.settings FROM device_reports r
              WHERE r.device_id = devices.id AND r.tenant_id = devices.tenant_id
              ORDER BY r.observed_at DESC, r.id DESC LIMIT 1) l
       CROSS JOIN LATERAL jsonb_array_elements(l.settings) x
      WHERE x->>'type' LIKE 'windows.service@%'";

/// What each number of the Services tile counts, as a condition on a row of `devices`: the
/// summary counts the devices that meet it, and the device list's `?services=` lists them, so a
/// tile opens exactly its devices. Devices that don't report services meet none (rule 5).
pub fn device_conditions() -> [(&'static str, String); 5] {
    [
        ("reporting", format!("EXISTS ({DEVICE_ITEMS})")),
        (
            "finding",
            format!("EXISTS ({DEVICE_ITEMS} AND jsonb_array_length(COALESCE(e->'findings', '[]'::jsonb)) > 0)"),
        ),
        ("failed", format!("EXISTS ({DEVICE_RESULTS} AND x->>'state' = 'failed')")),
        (
            "rolled_back",
            format!("EXISTS ({DEVICE_RESULTS} AND COALESCE(x->>'detail', '') LIKE 'rolled_back%')"),
        ),
        (
            "pending_reboot",
            format!(
                "EXISTS ({DEVICE_RESULTS} AND x->>'state' = 'pending' AND COALESCE(x->>'detail', '') LIKE 'pending_reboot%')"
            ),
        ),
    ]
}

/// Every value of the device list's `?services=`.
pub const DEVICE_STATES: &[&str] = &[
    "reporting",
    "finding",
    "failed",
    "rolled_back",
    "pending_reboot",
];

/// The device list's `?services=` as a condition on `devices`, with the value bound as `param`.
pub fn device_filter_sql(param: &str) -> String {
    let any = device_conditions()
        .iter()
        .map(|(k, c)| format!("({param} = '{k}' AND {c})"))
        .collect::<Vec<_>>()
        .join(" OR ");
    format!("({param}::text IS NULL OR (devices.status <> 'retired' AND ({any})))")
}

/// Fleet totals for the console's Services tile: from each device's latest report, devices with a
/// `windows.service@1` setting failed, rolled back by safe apply or waiting for a restart; from
/// the inventory, devices reporting services and devices with a privilege-escalation finding.
#[derive(Debug, Clone, Default, Serialize, FromRow)]
pub struct Summary {
    pub devices_reporting: i64,
    pub devices_with_findings: i64,
    pub devices_failed: i64,
    pub devices_rolled_back: i64,
    pub devices_pending_reboot: i64,
}

pub async fn summary(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
) -> sqlx::Result<Summary> {
    let [reporting, finding, failed, rolled_back, pending] = device_conditions().map(|(_, c)| c);
    let sql = format!(
        "SELECT count(*) FILTER (WHERE {reporting}) AS devices_reporting,
                count(*) FILTER (WHERE {finding}) AS devices_with_findings,
                count(*) FILTER (WHERE {failed}) AS devices_failed,
                count(*) FILTER (WHERE {rolled_back}) AS devices_rolled_back,
                count(*) FILTER (WHERE {pending}) AS devices_pending_reboot
           FROM devices
          WHERE devices.tenant_id = $1 AND devices.status <> 'retired'
            AND ($2::uuid[] IS NULL OR devices.device_group_id = ANY($2))"
    );
    sqlx::query_as(&sql)
        .bind(tenant_id)
        .bind(groups)
        .fetch_one(pool)
        .await
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct DeviceService {
    pub device_id: Uuid,
    pub hostname: Option<String>,
    pub group_id: Option<Uuid>,
    pub group_name: Option<String>,
    pub name: String,
    pub startup: Option<String>,
    pub state: Option<String>,
    pub account: Option<String>,
    pub binary_path: Option<String>,
    pub findings: Value,
}

/// Devices that have the service `name`, with its values there (at most 1000).
#[allow(clippy::too_many_arguments)]
pub async fn devices_with(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    name: &str,
    startup: Option<&str>,
    state: Option<&str>,
    finding: Option<&str>,
) -> sqlx::Result<Vec<DeviceService>> {
    let sql = format!(
        "WITH s AS ({ITEMS})
         SELECT device_id, hostname, group_id, group_name, name, startup, state, account, binary_path, findings
           FROM s
          WHERE key = lower($3)
            AND ($4::text IS NULL OR startup = $4)
            AND ($5::text IS NULL OR state = $5)
            AND ($6::text IS NULL OR findings ? $6)
          ORDER BY hostname LIMIT 1000"
    );
    sqlx::query_as(&sql)
        .bind(tenant_id)
        .bind(groups)
        .bind(name)
        .bind(startup)
        .bind(state)
        .bind(finding)
        .fetch_all(pool)
        .await
}

/// The policy versions assigned to groups (the caller's groups when scoped), with the policy's
/// name and signed envelope, for working out which policy manages which service.
pub async fn assigned_policies(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
) -> sqlx::Result<Vec<(Uuid, String, serde_json::Value)>> {
    sqlx::query_as(
        "SELECT DISTINCT p.id, p.name, v.envelope
           FROM group_policy_assignments a
           JOIN policies p ON p.id = a.policy_id AND p.tenant_id = a.tenant_id
           JOIN policy_versions v ON v.policy_id = a.policy_id AND v.version = a.version AND v.tenant_id = a.tenant_id
          WHERE a.tenant_id = $1 AND ($2::uuid[] IS NULL OR a.group_id = ANY($2))",
    )
    .bind(tenant_id)
    .bind(groups)
    .fetch_all(pool)
    .await
}
