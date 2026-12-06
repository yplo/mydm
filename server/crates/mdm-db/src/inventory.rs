// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Device inventory: current copy per section, current app list, and the
//! append-only change log (PLAN.md, Device inventory and change history).

use chrono::{DateTime, Utc};
use mdm_core::{
    api::{InventoryReport, InventoryReportResponse},
    inventory::{
        diff_apps, diff_containers, diff_object, diff_tools, hash_value, is_known_section,
        normalize_section, parse_apps, AppEntry, APPS_SECTION,
    },
    security_tools::{self, SecurityTool},
};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use std::collections::{BTreeMap, HashMap};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct SectionRow {
    pub section: String,
    pub data: Value,
    pub sha256: String,
    pub observed_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct DeviceApp {
    pub app_key: String,
    pub name: String,
    pub version: Option<String>,
    pub publisher: Option<String>,
    pub source: Option<String>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct InventoryChange {
    pub id: i64,
    pub section: String,
    pub item: String,
    pub change: String,
    pub old_value: Option<Value>,
    pub new_value: Option<Value>,
    pub observed_at: DateTime<Utc>,
    pub received_at: DateTime<Utc>,
}

/// Check every section of a report before anything is written. Sections this server doesn't
/// know are skipped, not refused (must-ignore, AGENTS.md rule 1), so a newer agent's report
/// still lands.
pub fn validate(report: &InventoryReport) -> Result<(), String> {
    if report.sections.is_empty() {
        return Err("report has no sections".into());
    }
    for (name, value) in &report.sections {
        if is_known_section(name) {
            normalize_section(name, value)?;
        }
    }
    Ok(())
}

pub async fn hashes(
    conn: &mut PgConnection,
    device_id: Uuid,
) -> sqlx::Result<BTreeMap<String, String>> {
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT section, sha256 FROM device_inventory WHERE device_id = $1")
            .bind(device_id)
            .fetch_all(conn)
            .await?;
    Ok(rows.into_iter().collect())
}

/// Whether the device's assigned policies turn on quiet reporting's `inventory_churn` preset: a
/// `desktop.app_control@1` setting whose `report_handling` isn't switched off (absent = on).
/// Devices without an app control setting keep every change (PLAN.md, "Quiet reporting").
async fn inventory_churn_on(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<bool> {
    let envelopes: Vec<serde_json::Value> = sqlx::query_scalar(
        "SELECT v.envelope FROM devices d
           JOIN group_policy_assignments a ON a.tenant_id = d.tenant_id AND a.group_id = d.device_group_id
           JOIN policy_versions v ON v.tenant_id = a.tenant_id AND v.policy_id = a.policy_id AND v.version = a.version
          WHERE d.tenant_id = $1 AND d.id = $2",
    )
    .bind(tenant_id)
    .bind(device_id)
    .fetch_all(conn)
    .await?;
    Ok(envelopes.iter().any(|e| {
        serde_json::from_value::<mdm_core::envelope::Envelope>(e.clone())
            .ok()
            .and_then(|env| env.payload_bytes().ok())
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .is_some_and(|p| {
                p["settings"].as_array().into_iter().flatten().any(|s| {
                    let rh = &s["value"]["report_handling"];
                    s["type"]
                        .as_str()
                        .is_some_and(|t| t.starts_with("desktop.app_control@"))
                        && rh["enabled"] != false
                        && rh["presets"]["inventory_churn"] != false
                })
            })
    }))
}

/// Store a report inside the caller's transaction. Sections whose hash is
/// unchanged are skipped; for the rest, every added, removed or changed item
/// goes to `inventory_changes` and the current copy is replaced.
pub async fn apply_report(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    report: &InventoryReport,
) -> anyhow::Result<InventoryReportResponse> {
    let observed_at = report.observed_at.unwrap_or_else(Utc::now);

    // Lock the device row so two reports from one device apply one after the other.
    sqlx::query("SELECT 1 FROM devices WHERE id = $1 FOR UPDATE")
        .bind(device_id)
        .execute(&mut *conn)
        .await?;
    let existing: HashMap<String, SectionRow> = sqlx::query_as::<_, SectionRow>(
        "SELECT section, data, sha256, observed_at, updated_at FROM device_inventory WHERE device_id = $1",
    )
    .bind(device_id)
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(|r| (r.section.clone(), r))
    .collect();

    let mut changed = Vec::new();
    let mut unchanged = Vec::new();
    let mut ignored = Vec::new();

    for (name, raw) in &report.sections {
        if !is_known_section(name) {
            ignored.push(name.chars().take(64).collect());
            continue;
        }
        let value = normalize_section(name, raw).map_err(anyhow::Error::msg)?;
        let sha = hash_value(&value);
        let prev = existing.get(name);
        if prev.is_some_and(|p| p.sha256 == sha) {
            unchanged.push(name.clone());
            continue;
        }

        let changes = if name == APPS_SECTION {
            let new_apps = parse_apps(&value).map_err(anyhow::Error::msg)?;
            let old_apps = match prev {
                Some(p) => parse_apps(&p.data).map_err(anyhow::Error::msg)?,
                None => Vec::new(),
            };
            sync_apps(&mut *conn, device_id, &new_apps, observed_at).await?;
            diff_apps(&old_apps, &new_apps)
        } else if name == security_tools::SECTION {
            let new_tools = security_tools::parse_tools(&value).map_err(anyhow::Error::msg)?;
            let old_tools = match prev {
                Some(p) => security_tools::parse_tools(&p.data).map_err(anyhow::Error::msg)?,
                None => Vec::new(),
            };
            sync_tools(&mut *conn, device_id, &new_tools, observed_at).await?;
            diff_tools(&old_tools, &new_tools)
        } else if name == mdm_core::drivers::SECTION {
            let new_d = mdm_core::drivers::parse(&value).map_err(anyhow::Error::msg)?;
            let old_d = match prev {
                Some(p) => Some(mdm_core::drivers::parse(&p.data).map_err(anyhow::Error::msg)?),
                None => None,
            };
            mdm_core::inventory::diff_pnp(old_d.as_ref(), &new_d)
        } else if name == mdm_core::services::SECTION {
            let new_s = mdm_core::services::parse(&value).map_err(anyhow::Error::msg)?;
            let old_s = match prev {
                Some(p) => Some(mdm_core::services::parse(&p.data).map_err(anyhow::Error::msg)?),
                None => None,
            };
            mdm_core::inventory::diff_services(old_s.as_ref(), &new_s)
        } else if name == mdm_core::containers::SECTION {
            let new_c = mdm_core::containers::parse(&value).map_err(anyhow::Error::msg)?;
            let old_c = match prev {
                Some(p) => Some(mdm_core::containers::parse(&p.data).map_err(anyhow::Error::msg)?),
                None => None,
            };
            diff_containers(old_c.as_ref(), &new_c)
        } else {
            diff_object(prev.map(|p| &p.data), &value)
        };

        // Quiet reporting's inventory churn: an app that changes version again the same day
        // adds no second entry (the current copy keeps the newest version).
        let churn =
            name == APPS_SECTION && inventory_churn_on(&mut *conn, tenant_id, device_id).await?;
        for c in &changes {
            if churn && c.kind.as_str() == "changed" {
                let today: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM inventory_changes
                                     WHERE device_id = $1 AND section = $2 AND item = $3
                                       AND change = 'changed' AND received_at >= date_trunc('day', now()))",
                )
                .bind(device_id)
                .bind(name)
                .bind(&c.item)
                .fetch_one(&mut *conn)
                .await?;
                if today {
                    continue;
                }
            }
            sqlx::query(
                "INSERT INTO inventory_changes
                   (tenant_id, device_id, section, item, change, old_value, new_value, observed_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            )
            .bind(tenant_id)
            .bind(device_id)
            .bind(name)
            .bind(&c.item)
            .bind(c.kind.as_str())
            .bind(&c.old)
            .bind(&c.new)
            .bind(observed_at)
            .execute(&mut *conn)
            .await?;
        }

        sqlx::query(
            "INSERT INTO device_inventory (device_id, section, data, sha256, observed_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, now())
             ON CONFLICT (device_id, section) DO UPDATE
               SET data = EXCLUDED.data, sha256 = EXCLUDED.sha256,
                   observed_at = EXCLUDED.observed_at, updated_at = now()",
        )
        .bind(device_id)
        .bind(name)
        .bind(&value)
        .bind(&sha)
        .bind(observed_at)
        .execute(&mut *conn)
        .await?;
        changed.push(name.clone());
    }

    let hashes = hashes(&mut *conn, device_id).await?;
    Ok(InventoryReportResponse {
        changed,
        unchanged,
        hashes,
        ignored,
    })
}

/// Make `device_security_tools` match the new list, keeping `first_seen` for products that stay.
async fn sync_tools(
    conn: &mut PgConnection,
    device_id: Uuid,
    tools: &[SecurityTool],
    seen: DateTime<Utc>,
) -> sqlx::Result<()> {
    let keys: Vec<&str> = tools.iter().map(|t| t.product_key.as_str()).collect();
    sqlx::query(
        "DELETE FROM device_security_tools WHERE device_id = $1 AND NOT (product_key = ANY($2))",
    )
    .bind(device_id)
    .bind(&keys)
    .execute(&mut *conn)
    .await?;
    for t in tools {
        let sig = t.signatures.as_ref();
        sqlx::query(
            "INSERT INTO device_security_tools
               (device_id, product_key, name, vendor, categories, version, running, enabled,
                sig_version, sig_updated_at, sig_up_to_date, first_seen, last_seen)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $12)
             ON CONFLICT (device_id, product_key) DO UPDATE
               SET name = EXCLUDED.name, vendor = EXCLUDED.vendor, categories = EXCLUDED.categories,
                   version = EXCLUDED.version, running = EXCLUDED.running, enabled = EXCLUDED.enabled,
                   sig_version = EXCLUDED.sig_version, sig_updated_at = EXCLUDED.sig_updated_at,
                   sig_up_to_date = EXCLUDED.sig_up_to_date, last_seen = EXCLUDED.last_seen",
        )
        .bind(device_id)
        .bind(&t.product_key)
        .bind(&t.name)
        .bind(&t.vendor)
        .bind(&t.categories)
        .bind(&t.version)
        .bind(t.running)
        .bind(t.enabled)
        .bind(sig.and_then(|s| s.version.as_deref()))
        .bind(sig.and_then(|s| s.updated_at))
        .bind(sig.and_then(|s| s.up_to_date))
        .bind(seen)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// Make `device_apps` match the new list, keeping `first_seen` for apps that stay.
async fn sync_apps(
    conn: &mut PgConnection,
    device_id: Uuid,
    apps: &[AppEntry],
    seen: DateTime<Utc>,
) -> sqlx::Result<()> {
    let keys: Vec<&str> = apps.iter().map(|a| a.app_key.as_str()).collect();
    let names: Vec<&str> = apps.iter().map(|a| a.name.as_str()).collect();
    let versions: Vec<Option<&str>> = apps.iter().map(|a| a.version.as_deref()).collect();
    let publishers: Vec<Option<&str>> = apps.iter().map(|a| a.publisher.as_deref()).collect();
    let sources: Vec<Option<&str>> = apps.iter().map(|a| a.source.as_deref()).collect();

    sqlx::query("DELETE FROM device_apps WHERE device_id = $1 AND NOT (app_key = ANY($2))")
        .bind(device_id)
        .bind(&keys)
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "INSERT INTO device_apps (device_id, app_key, name, version, publisher, source, first_seen, last_seen)
         SELECT $1, k, n, v, p, s, $7, $7
           FROM UNNEST($2::text[], $3::text[], $4::text[], $5::text[], $6::text[]) AS t(k, n, v, p, s)
         ON CONFLICT (device_id, app_key) DO UPDATE
           SET name = EXCLUDED.name, version = EXCLUDED.version, publisher = EXCLUDED.publisher,
               source = EXCLUDED.source, last_seen = EXCLUDED.last_seen",
    )
    .bind(device_id)
    .bind(&keys)
    .bind(&names)
    .bind(&versions)
    .bind(&publishers)
    .bind(&sources)
    .bind(seen)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

pub async fn current(pool: &PgPool, device_id: Uuid) -> sqlx::Result<Vec<SectionRow>> {
    sqlx::query_as("SELECT section, data, sha256, observed_at, updated_at FROM device_inventory WHERE device_id = $1 ORDER BY section")
        .bind(device_id)
        .fetch_all(pool)
        .await
}

pub async fn apps(pool: &PgPool, device_id: Uuid) -> sqlx::Result<Vec<DeviceApp>> {
    sqlx::query_as(
        "SELECT app_key, name, version, publisher, source, first_seen, last_seen
           FROM device_apps WHERE device_id = $1 ORDER BY lower(name), app_key",
    )
    .bind(device_id)
    .fetch_all(pool)
    .await
}

/// Newest first. `before` is the id cursor from the previous page.
pub async fn changes(
    pool: &PgPool,
    device_id: Uuid,
    section: Option<&str>,
    before: Option<i64>,
    limit: i64,
) -> sqlx::Result<Vec<InventoryChange>> {
    sqlx::query_as(
        "SELECT id, section, item, change, old_value, new_value, observed_at, received_at
           FROM inventory_changes
          WHERE device_id = $1
            AND ($2::text IS NULL OR section = $2)
            AND ($3::bigint IS NULL OR id < $3)
          ORDER BY id DESC
          LIMIT $4",
    )
    .bind(device_id)
    .bind(section)
    .bind(before)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// One installed app across the fleet: how many devices have it, and in which versions.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct InstalledApp {
    pub platform: String,
    pub app_key: String,
    pub name: String,
    pub publisher: Option<String>,
    pub source: Option<String>,
    pub devices: i64,
    /// `[{"version": "1.2", "devices": 3}, …]`, most devices first.
    pub versions: serde_json::Value,
}

/// Installed apps collated across the tenant's live devices (retired ones left out), optionally
/// limited to some device groups, a platform, a name search, or without OS packages.
pub async fn installed_apps(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    platform: Option<&str>,
    q: Option<&str>,
    include_os: bool,
    limit: i64,
) -> sqlx::Result<Vec<InstalledApp>> {
    sqlx::query_as(
        "WITH a AS (
            SELECT d.platform, a.app_key, a.name, a.publisher, a.source, a.version, a.device_id
              FROM device_apps a JOIN devices d ON d.id = a.device_id
             WHERE d.tenant_id = $1 AND d.status <> 'retired'
               AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
               AND ($3::text IS NULL OR d.platform = $3)
               AND ($4::text IS NULL OR a.name ILIKE '%' || $4 || '%' OR a.app_key ILIKE '%' || $4 || '%' OR a.publisher ILIKE '%' || $4 || '%')
               AND ($5 OR a.source IS DISTINCT FROM 'os')
         ), v AS (
            SELECT platform, app_key, coalesce(version, '') AS version, count(DISTINCT device_id) AS n FROM a GROUP BY 1, 2, 3
         )
         SELECT a.platform, a.app_key, max(a.name) AS name, max(a.publisher) AS publisher, max(a.source) AS source,
                count(DISTINCT a.device_id) AS devices,
                (SELECT jsonb_agg(jsonb_build_object('version', v.version, 'devices', v.n) ORDER BY v.n DESC, v.version DESC)
                   FROM v WHERE v.platform = a.platform AND v.app_key = a.app_key) AS versions
           FROM a GROUP BY a.platform, a.app_key
          ORDER BY a.platform, devices DESC, name
          LIMIT $6",
    )
    .bind(tenant_id)
    .bind(groups)
    .bind(platform)
    .bind(q)
    .bind(include_os)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// Devices that have an app installed, with the version each has.
pub async fn devices_with_app(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    app_key: &str,
) -> sqlx::Result<Vec<serde_json::Value>> {
    let rows: Vec<(Uuid, Option<String>, String, Option<String>)> = sqlx::query_as(
        "SELECT d.id, d.hostname, d.platform, a.version FROM device_apps a JOIN devices d ON d.id = a.device_id
          WHERE d.tenant_id = $1 AND d.status <> 'retired' AND a.app_key = $2
            AND ($3::uuid[] IS NULL OR d.device_group_id = ANY($3))
          ORDER BY d.hostname LIMIT 1000",
    )
    .bind(tenant_id)
    .bind(app_key)
    .bind(groups)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, host, platform, version)| serde_json::json!({"device_id": id, "hostname": host, "platform": platform, "version": version}))
        .collect())
}
