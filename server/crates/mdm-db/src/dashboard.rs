// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The console's home page (docs/design/console-look-and-feel-icons-and-layout.md, "Dashboard
//! home"; docs/design/compliance-configuration.md, "Fleet dashboard"): read-only counts over the
//! live devices in the caller's device-group scope. Compliance per profile and platform and the
//! devices reporting none come from [`crate::compliance`].

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

/// Live devices (not retired) by platform, by their last policy report's compliance (`null`
/// when the device never sent one) and by when they were last seen: `recent`, `not_seen` (longer
/// ago than `not_seen_days`) or `never`. One row per combination, summed by the caller.
#[derive(Debug, Clone, FromRow)]
pub struct DeviceCount {
    pub platform: String,
    pub compliance: Option<String>,
    pub seen: String,
    pub devices: i64,
}

/// A device's state on the home page: the compliance of its last policy report, or
/// `not_reporting` when it never sent one. The same expression filters `GET /api/v1/devices`
/// (`?compliance=`, [`crate::devices::DeviceFilter`]), so the list's total is the tile's number.
pub const STATE_SQL: &str = "coalesce(devices.compliance, 'not_reporting')";

/// Every value [`STATE_SQL`] gives: what a policy report sets (`mdm-device` `apply_report`) and
/// `not_reporting`.
pub const STATES: &[&str] = &["compliant", "non_compliant", "pending", "not_reporting"];

/// When a device was last seen, against the setting `devices.not_seen_days` bound as `days`
/// (a SQL parameter such as `$3`): `never`, `not_seen` (longer ago) or `recent`. Shared with
/// the device list's `?seen=` filter like [`STATE_SQL`].
pub fn seen_sql(days: &str) -> String {
    format!(
        "CASE WHEN devices.last_seen IS NULL THEN 'never'
              WHEN devices.last_seen < now() - make_interval(days => {days}) THEN 'not_seen'
              ELSE 'recent' END"
    )
}

/// Every value [`seen_sql`] gives.
pub const SEEN: &[&str] = &["recent", "not_seen", "never"];

/// How far a device's clock was off when it last reported (inventory `os.clock.skew_seconds`:
/// system clock minus MyDM's signed time, docs/contracts/v1.md §33), against the setting
/// `devices.clock_off_secs` bound as `limit` (a SQL parameter such as `$33`): `off`, `right` or
/// `not_reported`. An agent that sends no clock, or no checked offset yet, is `not_reported`,
/// never `off` (AGENTS.md rule 5). Shared with the device list's `?clock=` filter like
/// [`STATE_SQL`], so the list opened from the tile counts what the tile counted
/// (docs/design/time-synchronization-optional.md, "What is built").
pub fn clock_sql(limit: &str) -> String {
    let skew = "(SELECT (c.data #>> '{clock,skew_seconds}')::bigint FROM device_inventory c
                  WHERE c.device_id = devices.id AND c.section = 'os'
                    AND jsonb_typeof(c.data #> '{clock,skew_seconds}') = 'number')";
    // Ahead or behind both count; NULL (nothing checked) never reaches the comparison.
    format!(
        "CASE WHEN {skew} IS NULL THEN 'not_reported'
              WHEN abs({skew}) > {limit} THEN 'off'
              ELSE 'right' END"
    )
}

/// Every value [`clock_sql`] gives.
pub const CLOCKS: &[&str] = &["off", "right", "not_reported"];

/// Live Windows, Linux and FreeBSD devices by [`clock_sql`] (Android keeps its own signed time).
pub async fn clock_counts(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    limit_secs: i64,
) -> sqlx::Result<Vec<(String, i64)>> {
    sqlx::query_as(&format!(
        "SELECT {} AS clock, count(*)
           FROM devices
          WHERE tenant_id = $1 AND status <> 'retired' AND platform <> 'android'
            AND ($2::uuid[] IS NULL OR device_group_id = ANY($2))
          GROUP BY 1",
        clock_sql("$3")
    ))
    .bind(tenant_id)
    .bind(groups)
    .bind(limit_secs)
    .fetch_all(pool)
    .await
}

pub async fn device_counts(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    not_seen_days: i32,
) -> sqlx::Result<Vec<DeviceCount>> {
    sqlx::query_as(&format!(
        "SELECT platform, {STATE_SQL} AS compliance, {} AS seen, count(*) AS devices
           FROM devices
          WHERE tenant_id = $1 AND status <> 'retired'
            AND ($2::uuid[] IS NULL OR device_group_id = ANY($2))
          GROUP BY 1, 2, 3",
        seen_sql("$3")
    ))
    .bind(tenant_id)
    .bind(groups)
    .bind(not_seen_days)
    .fetch_all(pool)
    .await
}

/// Compliance profile results per device group (devices outside any group under `group_id`
/// `null`): devices with a result, and how many of those are compliant, non-compliant or
/// neither. A device with several profiles counts once per profile.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct GroupCompliance {
    pub group_id: Option<Uuid>,
    pub group_name: Option<String>,
    pub results: i64,
    pub compliant: i64,
    pub non_compliant: i64,
    pub unknown: i64,
    pub last_checked_at: Option<DateTime<Utc>>,
}

pub async fn compliance_by_group(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
) -> sqlx::Result<Vec<GroupCompliance>> {
    sqlx::query_as(&format!(
        "SELECT d.device_group_id AS group_id, g.name AS group_name, count(*) AS results,
                count(*) FILTER (WHERE c.state = 'compliant') AS compliant,
                count(*) FILTER (WHERE c.state = 'non_compliant') AS non_compliant,
                count(*) FILTER (WHERE c.state NOT IN ('compliant', 'non_compliant')) AS unknown,
                max(c.checked_at) AS last_checked_at
           FROM device_compliance c
           JOIN devices d ON d.id = c.device_id
           LEFT JOIN device_groups g ON g.id = d.device_group_id
          WHERE c.tenant_id = $1 AND d.status <> 'retired' AND {one}
            AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
          GROUP BY 1, 2 ORDER BY count(*) FILTER (WHERE c.state = 'non_compliant') DESC, 2",
        one = crate::compliance::ONE_PER_PROFILE
    ))
    .bind(tenant_id)
    .bind(groups)
    .fetch_all(pool)
    .await
}

/// Approvals waiting for an admin, by kind (`approval_kinds`): how many, and since when the
/// oldest waits. Kinds bound to a device count only devices in `groups` (`None`: all).
#[derive(Debug, Clone, Serialize, FromRow, PartialEq)]
pub struct Waiting {
    pub kind: String,
    pub waiting: i64,
    pub oldest_at: Option<DateTime<Utc>>,
}

/// Every kind of approval the home page counts, with whether it belongs to a device (and so
/// follows device-group scopes). The SQL of each is what its own list calls waiting:
/// - `admin_access`: temporary admin rights (`admin_access_requests`, pending and not expired);
/// - `credential_view`: password views waiting for a second admin (`credential_requests`);
/// - `store`: App Store requests for apps outside the catalog (`store_requests`);
/// - `app_control`: requests to run a blocked program (`app_control_requests`);
/// - `settings`: security settings changes waiting for a second Owner (`setting_change_requests`);
/// - `script`: script versions waiting for a second admin (`script_versions`);
/// - `reconnect`: devices whose certificate ended too long ago, asking to come back
///   (`device_reconnects`);
/// - `replacement`: device replacements waiting for a second admin (`device_replacements`);
/// - `keys`: operations on keys and CAs waiting for a second admin (`key_requests`).
/// - `roles`: changes of roles and accounts waiting for a second Owner (`role_requests`).
pub const APPROVAL_KINDS: &[(&str, bool)] = &[
    ("admin_access", true),
    ("credential_view", true),
    ("store", true),
    ("app_control", true),
    ("settings", false),
    ("script", false),
    ("reconnect", true),
    ("replacement", true),
    ("keys", false),
    ("roles", false),
];

fn waiting_sql(kind: &str) -> Option<String> {
    let device = |table: &str, open: &str| {
        format!(
            "SELECT count(*) AS waiting, min(r.requested_at) AS oldest_at
               FROM {table} r JOIN devices d ON d.id = r.device_id
              WHERE r.tenant_id = $1 AND {open}
                AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))"
        )
    };
    Some(match kind {
        "admin_access" => device(
            "admin_access_requests",
            &format!(
                "r.status = 'pending' AND COALESCE(r.request_expires_at,
                     r.received_at + {} * interval '1 hour') >= now()",
                mdm_core::admin_access::REQUEST_HOURS
            ),
        ),
        "credential_view" => device(
            "credential_requests",
            "r.status = 'pending' AND r.expires_at > now()",
        ),
        "store" => device("store_requests", "r.state = 'pending'"),
        "app_control" => device(
            "app_control_requests",
            "r.status = 'pending' AND r.expires_at >= now()",
        ),
        "reconnect" => device(
            "device_reconnects",
            &format!(
                "d.status <> 'retired' AND {}",
                crate::reconnect::WAITING_SQL
            ),
        ),
        "replacement" => format!(
            "SELECT count(*) AS waiting, min(r.created_at) AS oldest_at
               FROM device_replacements r JOIN devices d ON d.id = r.old_device_id
              WHERE r.tenant_id = $1 AND {}
                AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))",
            crate::replacements::WAITING_SQL
        ),
        "settings" => "SELECT count(*) AS waiting, min(requested_at) AS oldest_at
                         FROM setting_change_requests
                        WHERE tenant_id = $1 AND status = 'pending' AND expires_at > now()"
            .into(),
        "keys" => "SELECT count(*) AS waiting, min(requested_at) AS oldest_at
                     FROM key_requests
                    WHERE tenant_id = $1 AND status = 'pending' AND expires_at > now()"
            .into(),
        "roles" => "SELECT count(*) AS waiting, min(requested_at) AS oldest_at
                      FROM role_requests
                     WHERE tenant_id = $1 AND status = 'pending' AND expires_at > now()"
            .into(),
        "script" => "SELECT count(*) AS waiting, min(created_at) AS oldest_at
                       FROM script_versions
                      WHERE tenant_id = $1 AND status = 'pending_approval'"
            .into(),
        _ => return None,
    })
}

/// How many approvals of each of `kinds` wait (unknown kinds are left out). Kinds bound to a
/// device count only the devices in `groups`.
pub async fn waiting(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    kinds: &[&str],
) -> sqlx::Result<Vec<Waiting>> {
    let mut out = vec![];
    for kind in kinds {
        let Some(sql) = waiting_sql(kind) else {
            continue;
        };
        let device_bound = APPROVAL_KINDS.iter().any(|(k, d)| k == kind && *d);
        let q = sqlx::query_as(&sql).bind(tenant_id);
        // Only the device-bound kinds name `$2`: Postgres refuses a parameter it can't type.
        let q = if device_bound { q.bind(groups) } else { q };
        let (waiting, oldest_at): (i64, Option<DateTime<Utc>>) = q.fetch_one(pool).await?;
        out.push(Waiting {
            kind: (*kind).to_string(),
            waiting,
            oldest_at,
        });
    }
    Ok(out)
}

/// What counts as a recently failed command: the device ran it and it failed, or refused it
/// (`failed`, `rejected`), within `$2` days, on a live device in the caller's groups (`$3`).
/// `unsupported` (an older agent) and `expired` (never delivered) are not failures. The time
/// is the expression of `device_commands_done_idx`, so the index finds the tenant's rows.
const FAILED: &str = "FROM device_commands c JOIN devices d ON d.id = c.device_id
     WHERE c.tenant_id = $1
       AND coalesce(c.result_at, c.expires_at, c.issued_at) >= now() - make_interval(days => $2)
       AND c.status IN ('failed', 'rejected') AND d.status <> 'retired'
       AND ($3::uuid[] IS NULL OR d.device_group_id = ANY($3))";

/// Recently failed commands per command type.
#[derive(Debug, Clone, Serialize, FromRow, PartialEq)]
pub struct FailedType {
    #[serde(rename = "type")]
    #[sqlx(rename = "type")]
    pub kind: String,
    pub commands: i64,
    pub devices: i64,
}

pub async fn failed_by_type(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    days: i32,
) -> sqlx::Result<Vec<FailedType>> {
    sqlx::query_as(&format!(
        "SELECT c.type, count(*) AS commands, count(DISTINCT c.device_id) AS devices {FAILED}
          GROUP BY c.type ORDER BY count(*) DESC, c.type"
    ))
    .bind(tenant_id)
    .bind(days)
    .bind(groups)
    .fetch_all(pool)
    .await
}

/// One recently failed command, with its device.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct FailedCommand {
    pub id: Uuid,
    pub device_id: Uuid,
    pub hostname: Option<String>,
    pub platform: String,
    #[serde(rename = "type")]
    #[sqlx(rename = "type")]
    pub kind: String,
    pub status: String,
    pub result_detail: Option<String>,
    pub issued_at: DateTime<Utc>,
    pub result_at: Option<DateTime<Utc>>,
    pub created_by: String,
}

/// The recently failed commands, newest first, a page at a time, with the total.
pub async fn failed_commands(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    days: i32,
    kind: Option<&str>,
    limit: i64,
    offset: i64,
) -> sqlx::Result<(Vec<FailedCommand>, i64)> {
    let items = sqlx::query_as(&format!(
        "SELECT c.id, c.device_id, d.hostname, d.platform, c.type, c.status, c.result_detail,
                c.issued_at, c.result_at, c.created_by {FAILED}
           AND ($4::text IS NULL OR c.type = $4)
          ORDER BY coalesce(c.result_at, c.expires_at, c.issued_at) DESC, c.id
          LIMIT $5 OFFSET $6"
    ))
    .bind(tenant_id)
    .bind(days)
    .bind(groups)
    .bind(kind)
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await?;
    let (total,): (i64,) = sqlx::query_as(&format!(
        "SELECT count(*) {FAILED} AND ($4::text IS NULL OR c.type = $4)"
    ))
    .bind(tenant_id)
    .bind(days)
    .bind(groups)
    .bind(kind)
    .fetch_one(pool)
    .await?;
    Ok((items, total))
}
