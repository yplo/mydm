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

/// A profile result that is neither compliant nor non-compliant (an error, not applicable): the
/// summary's `unknown` and the results list's `state=unknown`, so a number opens its own list.
pub const UNKNOWN_SQL: &str = "c.state NOT IN ('compliant', 'non_compliant')";

/// A live Windows, Linux or FreeBSD device without any compliance profile result (older agents, no
/// profile assigned): the summary's `not_reporting` and the device list's `profile_results=none`.
/// Never a failure.
pub const NO_RESULTS_SQL: &str =
    "devices.status <> 'retired' AND devices.platform IN ('windows', 'linux', 'freebsd')
            AND NOT EXISTS (SELECT 1 FROM device_compliance c WHERE c.device_id = devices.id)";

/// The filter of [`devices`] and [`count_devices`]: tenant `$1`, scope `$2`, device `$3`,
/// profile `$4`, state `$5` (`unknown` also matches [`UNKNOWN_SQL`]), platform `$6`.
const RESULTS_FILTER: &str = "c.tenant_id = $1
            AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
            AND ($3::uuid IS NULL OR c.device_id = $3)
            -- Retired devices only when asked for by ID.
            AND ($3::uuid IS NOT NULL OR d.status <> 'retired')
            AND ($4::text IS NULL OR c.profile_id = $4)
            AND ($5::text IS NULL OR c.state = $5
                 OR ($5 = 'unknown' AND c.state NOT IN ('compliant', 'non_compliant')))
            AND ($6::text IS NULL OR d.platform = $6)";

/// What [`devices`] and [`count_devices`] match.
#[derive(Debug, Clone, Copy, Default)]
pub struct ResultsFilter<'a> {
    pub device_id: Option<Uuid>,
    pub profile_id: Option<&'a str>,
    pub state: Option<&'a str>,
    pub platform: Option<&'a str>,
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
    sqlx::query_as(&format!(
        "SELECT c.profile_id, d.platform, count(*) AS devices,
                count(*) FILTER (WHERE c.state = 'compliant') AS compliant,
                count(*) FILTER (WHERE c.state = 'non_compliant') AS non_compliant,
                count(*) FILTER (WHERE {UNKNOWN_SQL}) AS unknown,
                avg(c.score)::float8 AS average_score, max(c.checked_at) AS last_checked_at
           FROM device_compliance c JOIN devices d ON d.id = c.device_id
          WHERE c.tenant_id = $1 AND d.status <> 'retired'
            AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
            AND ($3::uuid IS NULL OR d.device_group_id = $3)
          GROUP BY 1, 2 ORDER BY 1, 2"
    ))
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
    sqlx::query_as(&format!(
        "SELECT devices.platform, count(*) FROM devices
          WHERE devices.tenant_id = $1 AND {NO_RESULTS_SQL}
            AND ($2::uuid[] IS NULL OR devices.device_group_id = ANY($2))
            AND ($3::uuid IS NULL OR devices.device_group_id = $3)
          GROUP BY 1 ORDER BY 1"
    ))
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
    /// The device's name and platform (added 17 Dec 2026), so a list names its devices.
    pub hostname: Option<String>,
    pub platform: Option<String>,
}

/// Latest results per device and setting (in scope), newest first; retired devices only when
/// `device_id` names one.
pub async fn devices(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    f: ResultsFilter<'_>,
    limit: i64,
) -> sqlx::Result<Vec<DeviceCompliance>> {
    sqlx::query_as(&format!(
        "SELECT c.device_id, c.setting_id, c.profile_id, c.profile_version, c.state, c.score,
                c.counts, c.checked_at, c.received_at, d.hostname, d.platform
           FROM device_compliance c JOIN devices d ON d.id = c.device_id
          WHERE {RESULTS_FILTER}
          ORDER BY c.checked_at DESC LIMIT $7"
    ))
    .bind(tenant_id)
    .bind(groups)
    .bind(f.device_id)
    .bind(f.profile_id)
    .bind(f.state)
    .bind(f.platform)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// How many results [`devices`] would list without its limit.
pub async fn count_devices(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    f: ResultsFilter<'_>,
) -> sqlx::Result<i64> {
    sqlx::query_scalar(&format!(
        "SELECT count(*) FROM device_compliance c JOIN devices d ON d.id = c.device_id
          WHERE {RESULTS_FILTER}"
    ))
    .bind(tenant_id)
    .bind(groups)
    .bind(f.device_id)
    .bind(f.profile_id)
    .bind(f.state)
    .bind(f.platform)
    .fetch_one(pool)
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

/// Rules failing on the most devices (latest result per device and setting), across the fleet or
/// for one profile, group or platform (docs/design/compliance-configuration.md, "Failing-rule
/// report"). Devices that report no results are never counted here; see [`not_reporting`].
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct FailingRule {
    pub rule_id: String,
    /// Devices whose latest result of the rule is `fail`.
    pub devices: i64,
    pub profile_id: String,
    /// The rule's title from the published profile, when the profile was indexed with one.
    pub title: Option<String>,
    /// Devices of the same scope that report this profile at all.
    pub reporting: i64,
}

/// Which devices a failing-rule query looks at.
#[derive(Debug, Clone, Copy, Default)]
pub struct FailingScope<'a> {
    pub profile_id: Option<&'a str>,
    pub group_id: Option<Uuid>,
    pub platform: Option<&'a str>,
}

/// The time of each in-scope device's latest stored results per compliance setting. Starts from
/// `device_compliance` (one row per device and setting) and takes `max(checked_at)` per row, which
/// PostgreSQL answers from `compliance_results_device_idx (device_id, setting_id, checked_at
/// DESC)` with one index lookup, so the report never reads older results. (Results are stored only
/// when they change, so `device_compliance.checked_at` can be newer than the latest stored rows.)
/// `MATERIALIZED` makes the join back to the results use all three columns of that index
/// (device, setting and time), not the first two with the time as a filter.
const LATEST: &str = "latest AS MATERIALIZED (
            SELECT c.device_id, c.setting_id, c.profile_id, x.at
              FROM device_compliance c
              JOIN devices d ON d.id = c.device_id
              CROSS JOIN LATERAL (
                  SELECT max(r.checked_at) AS at FROM compliance_results r
                   WHERE r.device_id = c.device_id AND r.setting_id = c.setting_id) x
             WHERE c.tenant_id = $1 AND d.status <> 'retired' AND x.at IS NOT NULL
               AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
               AND ($3::text IS NULL OR c.profile_id = $3)
               AND ($4::uuid IS NULL OR d.device_group_id = $4)
               AND ($5::text IS NULL OR d.platform = $5))";

pub async fn failing_rules(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    scope: FailingScope<'_>,
    limit: i64,
) -> sqlx::Result<Vec<FailingRule>> {
    sqlx::query_as(&format!(
        "WITH {LATEST},
         reporting AS (SELECT profile_id, count(DISTINCT device_id) AS n FROM latest GROUP BY 1),
         failing AS (
            SELECT l.profile_id, r.rule_id, count(DISTINCT r.device_id) AS devices
              FROM compliance_results r
              JOIN latest l ON l.device_id = r.device_id AND l.setting_id = r.setting_id
                           AND l.at = r.checked_at
             WHERE r.tenant_id = $1 AND r.outcome = 'fail'
             GROUP BY 1, 2)
         SELECT f.rule_id, f.devices, f.profile_id,
                (SELECT x.title FROM compliance_rule_refs x
                  WHERE x.tenant_id = $1 AND x.profile_id = f.profile_id AND x.rule_id = f.rule_id
                  ORDER BY x.profile_version DESC LIMIT 1) AS title,
                coalesce(p.n, 0) AS reporting
           FROM failing f LEFT JOIN reporting p ON p.profile_id = f.profile_id
          ORDER BY f.devices DESC, f.profile_id, f.rule_id LIMIT $6"
    ))
    .bind(tenant_id)
    .bind(groups)
    .bind(scope.profile_id)
    .bind(scope.group_id)
    .bind(scope.platform)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// A device whose latest result of a rule is `fail`, with what it found.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct FailingDevice {
    pub device_id: Uuid,
    pub hostname: Option<String>,
    pub platform: String,
    pub group_id: Option<Uuid>,
    pub group_name: Option<String>,
    pub profile_id: String,
    pub profile_version: i64,
    pub actual: Option<String>,
    pub detail: Option<String>,
    pub checked_at: DateTime<Utc>,
}

/// The devices behind one failing rule, in the same scope as [`failing_rules`].
pub async fn failing_devices(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    scope: FailingScope<'_>,
    rule_id: &str,
    limit: i64,
) -> sqlx::Result<Vec<FailingDevice>> {
    sqlx::query_as(&format!(
        "WITH {LATEST}
         SELECT DISTINCT ON (d.id) d.id AS device_id, d.hostname, d.platform,
                d.device_group_id AS group_id, g.name AS group_name, l.profile_id,
                r.profile_version, r.actual, r.detail, r.checked_at
           FROM compliance_results r
           JOIN latest l ON l.device_id = r.device_id AND l.setting_id = r.setting_id
                        AND l.at = r.checked_at
           JOIN devices d ON d.id = r.device_id
           LEFT JOIN device_groups g ON g.id = d.device_group_id
          WHERE r.tenant_id = $1 AND r.outcome = 'fail' AND r.rule_id = $6
          ORDER BY d.id, r.checked_at DESC
          LIMIT $7"
    ))
    .bind(tenant_id)
    .bind(groups)
    .bind(scope.profile_id)
    .bind(scope.group_id)
    .bind(scope.platform)
    .bind(rule_id)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// One line of a signed evidence report (docs/design/compliance-configuration.md, "Signed
/// evidence reports"): a device's latest result of one rule, with the framework controls the
/// rule serves.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct EvidenceRow {
    pub device_id: Uuid,
    pub hostname: Option<String>,
    pub serial: Option<String>,
    pub platform: String,
    pub group_name: Option<String>,
    pub profile_id: String,
    pub profile_version: i64,
    pub device_state: String,
    pub score: Option<i16>,
    pub rule_id: String,
    pub outcome: String,
    pub actual: Option<String>,
    pub detail: Option<String>,
    pub checked_at: DateTime<Utc>,
    /// `framework:ref_id` of every control the rule serves, `; `-separated, sorted.
    pub references: Option<String>,
}

/// Every rule result of each live device's latest report per compliance setting (in scope),
/// optionally one group, profile or framework (rules citing it), ordered by device and rule.
/// At most `limit` rows; the caller asks for one more to tell the report would be cut.
#[allow(clippy::too_many_arguments)]
pub async fn evidence_rows(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    group_id: Option<Uuid>,
    profile_id: Option<&str>,
    framework: Option<&str>,
    limit: i64,
) -> sqlx::Result<Vec<EvidenceRow>> {
    sqlx::query_as(
        "SELECT d.id AS device_id, d.hostname, d.serial, d.platform, g.name AS group_name,
                r.profile_id, r.profile_version, c.state AS device_state, c.score, r.rule_id,
                r.outcome, r.actual, r.detail, r.checked_at,
                (SELECT string_agg(DISTINCT f.framework || ':' || f.ref_id, '; '
                                   ORDER BY f.framework || ':' || f.ref_id)
                   FROM compliance_rule_refs f
                  WHERE f.tenant_id = r.tenant_id AND f.profile_id = r.profile_id
                    AND f.profile_version = r.profile_version AND f.rule_id = r.rule_id) AS references
           FROM device_compliance c
           JOIN devices d ON d.id = c.device_id
           LEFT JOIN device_groups g ON g.id = d.device_group_id
           JOIN compliance_results r ON r.tenant_id = c.tenant_id AND r.device_id = c.device_id
                AND r.setting_id = c.setting_id
                AND r.checked_at = (SELECT max(x.checked_at) FROM compliance_results x
                                     WHERE x.tenant_id = c.tenant_id AND x.device_id = c.device_id
                                       AND x.setting_id = c.setting_id)
          WHERE c.tenant_id = $1 AND d.status <> 'retired'
            AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
            AND ($3::uuid IS NULL OR d.device_group_id = $3)
            AND ($4::text IS NULL OR c.profile_id = $4)
            AND ($5::text IS NULL OR EXISTS (
                  SELECT 1 FROM compliance_rule_refs f
                   WHERE f.tenant_id = r.tenant_id AND f.profile_id = r.profile_id
                     AND f.profile_version = r.profile_version AND f.rule_id = r.rule_id
                     AND f.framework = $5))
          ORDER BY coalesce(d.hostname, ''), d.id, c.setting_id, r.rule_id, r.id
          LIMIT $6",
    )
    .bind(tenant_id)
    .bind(groups)
    .bind(group_id)
    .bind(profile_id)
    .bind(framework)
    .bind(limit)
    .fetch_all(pool)
    .await
}
