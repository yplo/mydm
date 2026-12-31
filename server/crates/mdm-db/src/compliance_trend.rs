// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Compliance over time (docs/design/compliance-configuration.md, "Fleet dashboard"): a daily
//! summary per device group, platform and profile in `compliance_daily`, written once a day and
//! never changed, so the trend survives the pruning of the live results. Profile `""` is the
//! devices' last policy report (`devices.compliance`); every other profile is a compliance
//! profile (`device_compliance`). `devices` counts devices that reported, `not_reporting` those
//! that didn't; the rate is `compliant / devices`, never counting the silent ones as failing
//! (AGENTS.md rule 5).

use chrono::{DateTime, NaiveDate, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

/// The profile id of the devices' last policy report.
pub const POLICY_REPORT: &str = "";

/// Write `day`'s summary from the live tables. Writing a day again adds nothing (the rows of
/// that day stay as first written); the number of rows added.
///
/// - Policy report: per group and platform, the live devices with a report (`devices`), how many
///   are compliant or not, and those that never sent one (`not_reporting`).
/// - Each compliance profile: the devices' results for it, counted as the home page counts them
///   (`compliance::summary`: one per device and compliance setting, so the rate of a day is the
///   home page's of that day); `devices - compliant - non_compliant` reported another state
///   (pending, error), which lowers the rate on both pages; `not_reporting` counts the live
///   devices of that group and platform without a result for it, on platforms where the profile
///   has a result somewhere in the tenant (an Android phone never counts against a Windows
///   profile).
pub async fn record(pool: &PgPool, tenant_id: Uuid, day: NaiveDate) -> sqlx::Result<u64> {
    let r = sqlx::query(&format!(
        "WITH live AS (
             SELECT id, device_group_id AS g, platform, compliance FROM devices
              WHERE tenant_id = $1 AND status <> 'retired'),
         policy AS (
             SELECT g, platform, ''::text AS profile_id,
                    count(*) FILTER (WHERE compliance IS NOT NULL) AS devices,
                    count(*) FILTER (WHERE compliance = 'compliant') AS compliant,
                    count(*) FILTER (WHERE compliance = 'non_compliant') AS non_compliant,
                    count(*) FILTER (WHERE compliance IS NULL) AS not_reporting
               FROM live GROUP BY g, platform),
         results AS (
             SELECT c.device_id, c.profile_id, c.state, l.platform
               FROM device_compliance c JOIN live l ON l.id = c.device_id
              WHERE c.tenant_id = $1 AND {one}),
         profiles AS (SELECT DISTINCT platform, profile_id FROM results),
         per_profile AS (
             SELECT l.g, l.platform, p.profile_id,
                    count(n.device_id) AS devices,
                    count(*) FILTER (WHERE n.state = 'compliant') AS compliant,
                    count(*) FILTER (WHERE n.state = 'non_compliant') AS non_compliant,
                    count(*) FILTER (WHERE n.device_id IS NULL) AS not_reporting
               FROM live l JOIN profiles p ON p.platform = l.platform
               LEFT JOIN results n ON n.device_id = l.id AND n.profile_id = p.profile_id
              GROUP BY l.g, l.platform, p.profile_id)
         INSERT INTO compliance_daily (tenant_id, day, device_group_id, platform, profile_id,
                                       devices, compliant, non_compliant, not_reporting)
         SELECT $1, $2, g, platform, profile_id, devices, compliant, non_compliant, not_reporting
           FROM (SELECT * FROM policy UNION ALL SELECT * FROM per_profile) x
         ON CONFLICT DO NOTHING",
        one = crate::compliance::ONE_PER_PROFILE
    ))
    .bind(tenant_id)
    .bind(day)
    .execute(pool)
    .await?;
    Ok(r.rows_affected())
}

/// Whether `day` has been written for the tenant.
pub async fn recorded(pool: &PgPool, tenant_id: Uuid, day: NaiveDate) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM compliance_daily WHERE tenant_id = $1 AND day = $2)",
    )
    .bind(tenant_id)
    .bind(day)
    .fetch_one(pool)
    .await
}

/// One day of the trend, summed over the groups and platforms asked for.
#[derive(Debug, Clone, Serialize, FromRow, PartialEq)]
pub struct Point {
    pub day: NaiveDate,
    pub profile_id: String,
    pub devices: i64,
    pub compliant: i64,
    pub non_compliant: i64,
    pub not_reporting: i64,
}

/// What to sum: `scope` is the caller's device groups (`None`: all), `group` and `platform`
/// narrow it, `profile` one profile (`Some("")`: the policy report; `None`: every profile).
pub struct Filter<'a> {
    pub scope: Option<&'a [Uuid]>,
    pub group: Option<Uuid>,
    pub platform: Option<&'a str>,
    pub profile: Option<&'a str>,
    pub since: NaiveDate,
}

/// The trend since `f.since`, oldest day first, one point per day and profile.
pub async fn trend(pool: &PgPool, tenant_id: Uuid, f: &Filter<'_>) -> sqlx::Result<Vec<Point>> {
    sqlx::query_as(
        "SELECT day, profile_id, sum(devices)::bigint AS devices,
                sum(compliant)::bigint AS compliant, sum(non_compliant)::bigint AS non_compliant,
                sum(not_reporting)::bigint AS not_reporting
           FROM compliance_daily
          WHERE tenant_id = $1 AND day >= $2
            AND ($3::uuid[] IS NULL OR device_group_id = ANY($3))
            AND ($4::uuid IS NULL OR device_group_id = $4)
            AND ($5::text IS NULL OR platform = $5)
            AND ($6::text IS NULL OR profile_id = $6)
          GROUP BY day, profile_id ORDER BY day, profile_id",
    )
    .bind(tenant_id)
    .bind(f.since)
    .bind(f.scope)
    .bind(f.group)
    .bind(f.platform)
    .bind(f.profile)
    .fetch_all(pool)
    .await
}

/// The first day the trend has, for the tenant (`None` while nothing was written).
pub async fn first_day(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Option<NaiveDate>> {
    sqlx::query_scalar("SELECT min(day) FROM compliance_daily WHERE tenant_id = $1")
        .bind(tenant_id)
        .fetch_one(pool)
        .await
}

/// When `record` last wrote, for the answer.
pub async fn last_recorded(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Option<DateTime<Utc>>> {
    sqlx::query_scalar("SELECT max(recorded_at) FROM compliance_daily WHERE tenant_id = $1")
        .bind(tenant_id)
        .fetch_one(pool)
        .await
}
