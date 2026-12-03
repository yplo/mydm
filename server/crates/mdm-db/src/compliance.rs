// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Compliance profile results (PLAN.md, Compliance configuration; docs/contracts/v1.md §20).
//!
//! `device_compliance` holds the latest result per device and compliance setting;
//! `compliance_results` keeps the per-rule history, written only when a device's result changed.
//! Devices whose agent doesn't know compliance profiles never appear here: summaries count them
//! as "not reporting", never as failing (AGENTS.md rule 5).

use chrono::{DateTime, Utc};
use mdm_core::compliance::Report;
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

fn as_str<T: Serialize>(v: T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(String::from))
        .unwrap_or_else(|| "unknown".into())
}

/// Stores a device's result. Returns whether the per-rule results changed (and were written).
pub async fn store_report(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    setting_id: &str,
    report: &Report,
    results_sha256: &str,
) -> sqlx::Result<bool> {
    let previous: Option<String> = sqlx::query_scalar(
        "SELECT results_sha256 FROM device_compliance WHERE device_id = $1 AND setting_id = $2",
    )
    .bind(device_id)
    .bind(setting_id)
    .fetch_optional(&mut *conn)
    .await?;
    let changed = previous.as_deref() != Some(results_sha256);
    sqlx::query(
        "INSERT INTO device_compliance (device_id, tenant_id, setting_id, profile_id, profile_version,
             state, score, counts, results_sha256, checked_at, received_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now())
         ON CONFLICT (device_id, setting_id) DO UPDATE SET
             profile_id = EXCLUDED.profile_id, profile_version = EXCLUDED.profile_version,
             state = EXCLUDED.state, score = EXCLUDED.score, counts = EXCLUDED.counts,
             results_sha256 = EXCLUDED.results_sha256, checked_at = EXCLUDED.checked_at,
             received_at = now()",
    )
    .bind(device_id)
    .bind(tenant_id)
    .bind(setting_id)
    .bind(&report.profile_id)
    .bind(report.profile_version as i64)
    .bind(as_str(report.state))
    .bind(report.score.map(|s| s as i16))
    .bind(serde_json::to_value(report.counts).unwrap_or_default())
    .bind(results_sha256)
    .bind(report.checked_at)
    .execute(&mut *conn)
    .await?;
    if !changed {
        return Ok(false);
    }
    let rule_ids: Vec<&str> = report.results.iter().map(|r| r.rule_id.as_str()).collect();
    let outcomes: Vec<String> = report.results.iter().map(|r| as_str(r.outcome)).collect();
    let actual: Vec<Option<&str>> = report.results.iter().map(|r| r.actual.as_deref()).collect();
    let detail: Vec<Option<&str>> = report.results.iter().map(|r| r.detail.as_deref()).collect();
    sqlx::query(
        "INSERT INTO compliance_results (tenant_id, device_id, setting_id, profile_id,
             profile_version, rule_id, outcome, actual, detail, checked_at)
         SELECT $1, $2, $3, $4, $5, r.rule_id, r.outcome, r.actual, r.detail, $6
           FROM unnest($7::text[], $8::text[], $9::text[], $10::text[])
             AS r(rule_id, outcome, actual, detail)",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(setting_id)
    .bind(&report.profile_id)
    .bind(report.profile_version as i64)
    .bind(report.checked_at)
    .bind(&rule_ids)
    .bind(&outcomes)
    .bind(&actual)
    .bind(&detail)
    .execute(&mut *conn)
    .await?;
    Ok(true)
}

/// One profile across the fleet.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct ProfileSummary {
    pub profile_id: String,
    pub platform: String,
    pub devices: i64,
    pub compliant: i64,
    pub non_compliant: i64,
    pub unknown: i64,
    pub average_score: Option<f64>,
    pub last_checked_at: Option<DateTime<Utc>>,
}

/// Compliance rate per profile and platform over the tenant's live devices, optionally limited
/// to device groups (scope) or one group.
pub async fn summary(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    group_id: Option<Uuid>,
) -> sqlx::Result<Vec<ProfileSummary>> {
    sqlx::query_as(
        "SELECT c.profile_id, d.platform, count(*) AS devices,
                count(*) FILTER (WHERE c.state = 'compliant') AS compliant,
                count(*) FILTER (WHERE c.state = 'non_compliant') AS non_compliant,
                count(*) FILTER (WHERE c.state NOT IN ('compliant', 'non_compliant')) AS unknown,
                avg(c.score)::float8 AS average_score, max(c.checked_at) AS last_checked_at
           FROM device_compliance c JOIN devices d ON d.id = c.device_id
          WHERE c.tenant_id = $1 AND d.status <> 'retired'
            AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
            AND ($3::uuid IS NULL OR d.device_group_id = $3)
          GROUP BY 1, 2 ORDER BY 1, 2",
    )
    .bind(tenant_id)
    .bind(groups)
    .bind(group_id)
    .fetch_all(pool)
    .await
}

/// Live devices of the tenant (in scope) that report no compliance result at all, per platform:
/// agents without compliance profiles or devices without the setting.
pub async fn not_reporting(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    group_id: Option<Uuid>,
) -> sqlx::Result<Vec<(String, i64)>> {
    sqlx::query_as(
        "SELECT d.platform, count(*) FROM devices d
          WHERE d.tenant_id = $1 AND d.status <> 'retired' AND d.platform IN ('windows', 'linux')
            AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
            AND ($3::uuid IS NULL OR d.device_group_id = $3)
            AND NOT EXISTS (SELECT 1 FROM device_compliance c WHERE c.device_id = d.id)
          GROUP BY 1 ORDER BY 1",
    )
    .bind(tenant_id)
    .bind(groups)
    .bind(group_id)
    .fetch_all(pool)
    .await
}

/// A device's latest result for one compliance setting.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct DeviceCompliance {
    pub device_id: Uuid,
    pub setting_id: String,
    pub profile_id: String,
    pub profile_version: i64,
    pub state: String,
    pub score: Option<i16>,
    pub counts: serde_json::Value,
    pub checked_at: DateTime<Utc>,
    pub received_at: DateTime<Utc>,
}

/// Latest results per device and setting (in scope), newest first; retired devices only when
/// `device_id` names one.
pub async fn devices(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    device_id: Option<Uuid>,
    profile_id: Option<&str>,
    state: Option<&str>,
    limit: i64,
) -> sqlx::Result<Vec<DeviceCompliance>> {
    sqlx::query_as(
        "SELECT c.device_id, c.setting_id, c.profile_id, c.profile_version, c.state, c.score,
                c.counts, c.checked_at, c.received_at
           FROM device_compliance c JOIN devices d ON d.id = c.device_id
          WHERE c.tenant_id = $1
            AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
            AND ($3::uuid IS NULL OR c.device_id = $3)
            -- Retired devices only when asked for by ID.
            AND ($3::uuid IS NOT NULL OR d.status <> 'retired')
            AND ($4::text IS NULL OR c.profile_id = $4)
            AND ($5::text IS NULL OR c.state = $5)
          ORDER BY c.checked_at DESC LIMIT $6",
    )
    .bind(tenant_id)
    .bind(groups)
    .bind(device_id)
    .bind(profile_id)
    .bind(state)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// One rule's latest result on a device.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct RuleResultRow {
    pub rule_id: String,
    pub outcome: String,
    pub actual: Option<String>,
    pub detail: Option<String>,
    pub checked_at: DateTime<Utc>,
}

/// The per-rule results of a device's latest changed report for a setting, optionally only one
/// outcome. The caller checks the device is in scope.
pub async fn rules(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
    setting_id: &str,
    outcome: Option<&str>,
) -> sqlx::Result<Vec<RuleResultRow>> {
    sqlx::query_as(
        "SELECT rule_id, outcome, actual, detail, checked_at FROM compliance_results
          WHERE tenant_id = $1 AND device_id = $2 AND setting_id = $3
            AND checked_at = (SELECT max(checked_at) FROM compliance_results
                               WHERE tenant_id = $1 AND device_id = $2 AND setting_id = $3)
            AND ($4::text IS NULL OR outcome = $4)
          ORDER BY id",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(setting_id)
    .bind(outcome)
    .fetch_all(pool)
    .await
}

/// Rules failing on the most devices for a profile (latest result per device).
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct FailingRule {
    pub rule_id: String,
    pub devices: i64,
}

pub async fn failing_rules(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    profile_id: &str,
    limit: i64,
) -> sqlx::Result<Vec<FailingRule>> {
    sqlx::query_as(
        "WITH latest AS (
            SELECT r.device_id, r.setting_id, max(r.checked_at) AS at FROM compliance_results r
              JOIN device_compliance c ON c.device_id = r.device_id AND c.setting_id = r.setting_id
              JOIN devices d ON d.id = r.device_id
             WHERE r.tenant_id = $1 AND c.profile_id = $3 AND d.status <> 'retired'
               AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
             GROUP BY 1, 2)
         SELECT r.rule_id, count(DISTINCT r.device_id) AS devices FROM compliance_results r
           JOIN latest l ON l.device_id = r.device_id AND l.setting_id = r.setting_id AND l.at = r.checked_at
          WHERE r.outcome = 'fail'
          GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT $4",
    )
    .bind(tenant_id)
    .bind(groups)
    .bind(profile_id)
    .bind(limit)
    .fetch_all(pool)
    .await
}
