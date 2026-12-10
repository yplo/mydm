// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! App versions an allow list learns from install traces (docs/design/app-provenance-tracing.md,
//! "Learnt traces in policy"): the traces of the list's catalog apps, and what became of each
//! version. The rules are in `mdm_api::trace_learning`.

use chrono::{DateTime, Utc};
use futures_util::TryStreamExt;
use mdm_core::provenance::{Fact, Trace, SECTION};
use serde::{Deserialize, Serialize};
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgPool};
use std::collections::BTreeSet;
use uuid::Uuid;

/// A program of a version, as the devices report it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Program {
    pub sha256: String,
    pub path: String,
    pub devices: u32,
    pub first_seen: DateTime<Utc>,
    /// Enough devices report the same file.
    #[serde(default)]
    pub agreed: bool,
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Learnt {
    pub id: Uuid,
    pub app_id: Uuid,
    pub version: String,
    /// training, held, learnt, in_policy, replaced or refused
    pub state: String,
    /// Why it waits for an admin.
    pub reasons: Json<Vec<String>>,
    pub programs: Json<Vec<Program>>,
    /// Signer, channel and origin most devices report.
    pub facts: Json<Vec<Fact>>,
    #[serde(skip)]
    pub app_keys: Vec<String>,
    pub delivered: bool,
    pub devices: i32,
    pub most_devices: i32,
    pub entry_id: Option<String>,
    pub decided_by: Option<String>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub changed_at: DateTime<Utc>,
}

impl Learnt {
    /// Whether the list has an entry for it.
    pub fn on_list(&self) -> bool {
        matches!(self.state.as_str(), "learnt" | "in_policy")
    }
}

const COLS: &str = "id, app_id, version, state, reasons, programs, facts, app_keys, delivered,
    devices, most_devices, entry_id, decided_by, first_seen, last_seen, changed_at";

pub async fn rows(conn: &mut PgConnection, list_id: Uuid) -> sqlx::Result<Vec<Learnt>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM app_list_learnt WHERE list_id = $1 ORDER BY changed_at DESC, id"
    ))
    .bind(list_id)
    .fetch_all(conn)
    .await
}

pub async fn save(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    list_id: Uuid,
    r: &Learnt,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO app_list_learnt
            (id, tenant_id, list_id, app_id, version, state, reasons, programs, facts, app_keys,
             delivered, devices, most_devices, entry_id, decided_by, first_seen, last_seen, changed_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
         ON CONFLICT (id) DO UPDATE SET
            state = excluded.state, reasons = excluded.reasons, programs = excluded.programs,
            facts = excluded.facts, app_keys = excluded.app_keys, delivered = excluded.delivered,
            devices = excluded.devices, most_devices = excluded.most_devices,
            entry_id = excluded.entry_id, decided_by = excluded.decided_by,
            last_seen = excluded.last_seen, changed_at = excluded.changed_at",
    )
    .bind(r.id)
    .bind(tenant_id)
    .bind(list_id)
    .bind(r.app_id)
    .bind(&r.version)
    .bind(&r.state)
    .bind(&r.reasons)
    .bind(&r.programs)
    .bind(&r.facts)
    .bind(&r.app_keys)
    .bind(r.delivered)
    .bind(r.devices)
    .bind(r.most_devices)
    .bind(&r.entry_id)
    .bind(&r.decided_by)
    .bind(r.first_seen)
    .bind(r.last_seen)
    .bind(r.changed_at)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn forget(conn: &mut PgConnection, id: Uuid) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM app_list_learnt WHERE id = $1")
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

/// Calls `each` with every trace that names its programs, of the platform's devices and these
/// catalog apps, device by device. An app is recognised by the ID the agent installed it for, or
/// by its key on the device: one that MyDM's own installs of exactly one catalog app have, or one
/// of `keys` (key, app), remembered from earlier.
pub async fn each_trace(
    pool: &PgPool,
    tenant_id: Uuid,
    platform: &str,
    apps: &[Uuid],
    keys: &[(String, Uuid)],
    mut each: impl FnMut(Uuid, Uuid, Trace),
) -> sqlx::Result<()> {
    let (known, known_apps): (Vec<String>, Vec<Uuid>) = keys.iter().cloned().unzip();
    let sql = format!(
        "WITH named AS (
            SELECT a.app_key, a.catalog_app_id AS app_id
              FROM device_apps a JOIN devices d ON d.id = a.device_id
             WHERE d.tenant_id = $1 AND d.platform = $2 AND d.status <> 'retired'
               AND a.origin = 'mdm' AND a.catalog_app_id IS NOT NULL
            UNION SELECT k, i FROM unnest($4::text[], $5::uuid[]) AS u(k, i)
         ), keys AS (
            SELECT app_key, min(app_id::text) AS app_id FROM named
             GROUP BY app_key HAVING count(DISTINCT app_id) = 1
         )
         SELECT d.id, COALESCE(t.trace->>'app_id', k.app_id), t.trace
           FROM devices d
           JOIN device_inventory i ON i.device_id = d.id AND i.section = '{SECTION}'
          CROSS JOIN LATERAL jsonb_array_elements(i.data->'apps') AS t(trace)
           LEFT JOIN keys k ON k.app_key = t.trace->>'app_key'
          WHERE d.tenant_id = $1 AND d.platform = $2 AND d.status <> 'retired'
            AND t.trace ? 'programs' AND t.trace ? 'version'
            AND COALESCE(t.trace->>'app_id', k.app_id) = ANY($3)
          ORDER BY d.id"
    );
    let ids: Vec<String> = apps.iter().map(Uuid::to_string).collect();
    let mut stream = sqlx::query_as::<_, (Uuid, String, serde_json::Value)>(&sql)
        .bind(tenant_id)
        .bind(platform)
        .bind(ids)
        .bind(known)
        .bind(known_apps)
        .fetch(pool);
    while let Some((device, app, trace)) = stream.try_next().await? {
        if let (Ok(app), Ok(trace)) = (app.parse(), serde_json::from_value(trace)) {
            each(device, app, trace);
        }
    }
    Ok(())
}

/// Packages MyDM delivers for these apps: (app, SHA-256) of every approved or uploaded version.
pub async fn delivered_packages(
    pool: &PgPool,
    tenant_id: Uuid,
    apps: &[Uuid],
) -> sqlx::Result<BTreeSet<(Uuid, String)>> {
    let rows: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT s.app_id, v.sha256 FROM app_upstream_versions v
           JOIN app_sources s ON s.id = v.source_id AND s.tenant_id = v.tenant_id
          WHERE v.tenant_id = $1 AND s.app_id = ANY($2) AND v.sha256 IS NOT NULL
            AND v.approved_at IS NOT NULL AND v.status IN ('approved', 'retired')
         UNION SELECT app_id, sha256 FROM app_versions WHERE tenant_id = $1 AND app_id = ANY($2)",
    )
    .bind(tenant_id)
    .bind(apps)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().collect())
}

/// Devices of the list's platform that aren't retired.
pub async fn platform_devices(conn: &mut PgConnection, list_id: Uuid) -> sqlx::Result<i64> {
    sqlx::query_scalar(
        "SELECT count(*) FROM devices d
           JOIN app_lists l ON l.tenant_id = d.tenant_id AND l.platform = d.platform
          WHERE l.id = $1 AND d.status <> 'retired'",
    )
    .bind(list_id)
    .fetch_one(conn)
    .await
}

/// Whether a device still has this version, traced or not.
pub async fn in_use(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    platform: &str,
    r: &Learnt,
) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM device_apps a JOIN devices d ON d.id = a.device_id
                         WHERE d.tenant_id = $1 AND d.platform = $2 AND d.status <> 'retired'
                           AND a.app_key = ANY($3) AND a.version = $4)",
    )
    .bind(tenant_id)
    .bind(platform)
    .bind(&r.app_keys)
    .bind(&r.version)
    .fetch_one(conn)
    .await
}
