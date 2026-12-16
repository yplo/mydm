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

pub async fn device_counts(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    not_seen_days: i32,
) -> sqlx::Result<Vec<DeviceCount>> {
    sqlx::query_as(
        "SELECT platform, compliance,
                CASE WHEN last_seen IS NULL THEN 'never'
                     WHEN last_seen < now() - make_interval(days => $3) THEN 'not_seen'
                     ELSE 'recent' END AS seen,
                count(*) AS devices
           FROM devices
          WHERE tenant_id = $1 AND status <> 'retired'
            AND ($2::uuid[] IS NULL OR device_group_id = ANY($2))
          GROUP BY 1, 2, 3",
    )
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
    sqlx::query_as(
        "SELECT d.device_group_id AS group_id, g.name AS group_name, count(*) AS results,
                count(*) FILTER (WHERE c.state = 'compliant') AS compliant,
                count(*) FILTER (WHERE c.state = 'non_compliant') AS non_compliant,
                count(*) FILTER (WHERE c.state NOT IN ('compliant', 'non_compliant')) AS unknown,
                max(c.checked_at) AS last_checked_at
           FROM device_compliance c
           JOIN devices d ON d.id = c.device_id
           LEFT JOIN device_groups g ON g.id = d.device_group_id
          WHERE c.tenant_id = $1 AND d.status <> 'retired'
            AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
          GROUP BY 1, 2 ORDER BY count(*) FILTER (WHERE c.state = 'non_compliant') DESC, 2",
    )
    .bind(tenant_id)
    .bind(groups)
    .fetch_all(pool)
    .await
}
