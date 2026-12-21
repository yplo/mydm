// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Windows and Linux services across the fleet (contract §26.4, §52.3): read from the inventory
//! section each agent reports (`services` on Windows, `systemd_units` on Linux; in
//! `device_inventory`), so no table of its own. Devices whose agent doesn't send the section are
//! simply not in the counts (rule 5).

use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

/// Whose services: the two sections have their own field names, the views one shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    Windows,
    Linux,
}

impl Os {
    /// The setting type that manages one service, without its major.
    pub fn setting(self) -> &'static str {
        match self {
            Os::Windows => mdm_core::services::SETTING_NAME,
            Os::Linux => mdm_core::systemd_units::SETTING_NAME,
        }
    }
    /// The inventory section that lists the services.
    fn section(self) -> &'static str {
        match self {
            Os::Windows => mdm_core::services::SECTION,
            Os::Linux => mdm_core::systemd_units::SECTION,
        }
    }
    /// Every service item of every visible, non-retired device (`$1` tenant, `$2` groups).
    fn items(self) -> String {
        let section = self.section();
        let (display_name, account) = match self {
            Os::Windows => ("display_name", "account"),
            Os::Linux => ("description", "user"),
        };
        format!(
            "SELECT d.id AS device_id, d.hostname,
            d.device_group_id AS group_id, g.name AS group_name, lower(e->>'name') AS key,
            e->>'name' AS name, e->>'{display_name}' AS display_name,
            e->>'startup' AS startup, e->>'state' AS state, e->>'{account}' AS account,
            e->>'binary_path' AS binary_path,
            COALESCE(e->'findings', '[]'::jsonb) AS findings
       FROM devices d
       JOIN device_inventory i ON i.device_id = d.id AND i.section = '{section}'
       LEFT JOIN device_groups g ON g.id = d.device_group_id AND g.tenant_id = d.tenant_id AND g.deleted_at IS NULL
       CROSS JOIN LATERAL jsonb_array_elements(COALESCE(i.data->'items', '[]'::jsonb)) e
      WHERE d.tenant_id = $1 AND d.status <> 'retired'
        AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))"
        )
    }
}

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
    /// Linux: blocked (masked), and failed at its last run. Always 0 for Windows.
    pub masked: i64,
    pub failed: i64,
}

/// `q`: substring of the name or display name; `finding`: only services with that finding.
#[allow(clippy::too_many_arguments)]
pub async fn fleet(
    pool: &PgPool,
    tenant_id: Uuid,
    os: Os,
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
    let items = os.items();
    let sql = format!(
        "WITH s AS ({items}),
              f AS (SELECT * FROM s
                     WHERE ($3::text IS NULL OR key LIKE $3 OR lower(display_name) LIKE $3)
                       AND ($4::text IS NULL OR findings ? $4)),
              g AS (SELECT max(name) AS name, max(display_name) AS display_name,
                           count(DISTINCT device_id) AS devices,
                           count(*) FILTER (WHERE startup IN ('automatic', 'automatic_delayed', 'enabled', 'enabled-runtime')) AS automatic,
                           count(*) FILTER (WHERE startup = 'manual') AS manual,
                           count(*) FILTER (WHERE startup = 'disabled') AS disabled,
                           count(*) FILTER (WHERE startup NOT IN ('automatic', 'automatic_delayed', 'manual', 'disabled', 'enabled', 'enabled-runtime', 'masked', 'masked-runtime') OR startup IS NULL) AS other_startup,
                           count(*) FILTER (WHERE startup IN ('masked', 'masked-runtime')) AS masked,
                           count(*) FILTER (WHERE state = 'failed') AS failed,
                           count(*) FILTER (WHERE state = 'running') AS running,
                           count(*) FILTER (WHERE state = 'stopped') AS stopped,
                           count(*) FILTER (WHERE findings ? 'unquoted_path') AS unquoted_path,
                           count(*) FILTER (WHERE findings ?| ARRAY['writable_binary', 'writable_folder', 'writable_unit', 'writable_program']) AS writable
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
    os: Os,
    groups: Option<&[Uuid]>,
    keys: &[String],
    finding: Option<&str>,
) -> sqlx::Result<Vec<GroupCount>> {
    let items = os.items();
    let sql = format!(
        "WITH s AS ({items})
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

/// What each number of the Services tile counts, as a condition on a row of `devices`: the
/// summary counts the devices that meet it, and the device list's `?services=` lists them, so a
/// tile opens exactly its devices. Devices that don't report services meet none (rule 5).
pub fn device_conditions(os: Os) -> [(&'static str, String); 5] {
    // The device's items in the inventory (none when it doesn't send the section).
    let items = format!(
        "SELECT e FROM device_inventory i
            CROSS JOIN LATERAL jsonb_array_elements(COALESCE(i.data->'items', '[]'::jsonb)) e
           WHERE i.device_id = devices.id AND i.section = '{}'",
        os.section()
    );
    // The results of its service settings in its latest report.
    let results = format!(
        "SELECT x->>'state' AS state, COALESCE(x->>'detail', '') AS detail
       FROM (SELECT r.settings FROM device_reports r
              WHERE r.device_id = devices.id AND r.tenant_id = devices.tenant_id
              ORDER BY r.observed_at DESC, r.id DESC LIMIT 1) l
       CROSS JOIN LATERAL jsonb_array_elements(l.settings) x
      WHERE x->>'type' LIKE '{}@%'",
        os.setting()
    );
    [
        ("reporting", format!("EXISTS ({items})")),
        (
            "finding",
            format!("EXISTS ({items} AND jsonb_array_length(COALESCE(e->'findings', '[]'::jsonb)) > 0)"),
        ),
        ("failed", format!("EXISTS ({results} AND x->>'state' = 'failed')")),
        (
            "rolled_back",
            format!("EXISTS ({results} AND COALESCE(x->>'detail', '') LIKE 'rolled_back%')"),
        ),
        (
            "pending_reboot",
            format!(
                "EXISTS ({results} AND x->>'state' = 'pending' AND COALESCE(x->>'detail', '') LIKE 'pending_reboot%')"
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

/// The device list's `?services=` as a condition on `devices`, with the value bound as `param`
/// and the list's platform filter as `platform`. It means Linux devices only with `platform` =
/// `linux`, and Windows otherwise, as `platform=` does on the service views (contract §52.3).
pub fn device_filter_sql(param: &str, platform: &str) -> String {
    let any = |os: Os| {
        device_conditions(os)
            .iter()
            .map(|(k, c)| format!("({param} = '{k}' AND {c})"))
            .collect::<Vec<_>>()
            .join(" OR ")
    };
    format!(
        "({param}::text IS NULL OR (devices.status <> 'retired'
            AND CASE WHEN {platform}::text = 'linux' THEN ({}) ELSE ({}) END))",
        any(Os::Linux),
        any(Os::Windows)
    )
}

/// Fleet totals for the console's Services tile: from each device's latest report, devices with a
/// service setting (`windows.service@1`, `linux.systemd_unit@1`) failed, rolled back by safe apply or waiting for a restart; from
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
    os: Os,
    groups: Option<&[Uuid]>,
) -> sqlx::Result<Summary> {
    let [reporting, finding, failed, rolled_back, pending] = device_conditions(os).map(|(_, c)| c);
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
    os: Os,
    groups: Option<&[Uuid]>,
    name: &str,
    startup: Option<&str>,
    state: Option<&str>,
    finding: Option<&str>,
) -> sqlx::Result<Vec<DeviceService>> {
    let items = os.items();
    let sql = format!(
        "WITH s AS ({items})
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
