// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Device inventory: current copy per section, current app list, and the
//! append-only change log (PLAN.md, Device inventory and change history).

use chrono::{DateTime, Utc};
use mdm_core::{
    api::{InventoryReport, InventoryReportResponse},
    inventory::{
        diff_apps, diff_containers, diff_section, diff_tools, hash_value, is_known_section,
        normalize_section, parse_apps, same_disks, AppEntry, APPS_SECTION,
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
    /// How it got onto the device: mdm, repository, store, other; `None` = not reported.
    pub origin: Option<String>,
    /// What the MDM installed it for: the catalog app and the feed it is tracked from.
    pub catalog_app_id: Option<Uuid>,
    pub catalog_app_name: Option<String>,
    pub feed_name: Option<String>,
    /// The icon this device reported for it, once the server has it
    /// (`GET /api/v1/installed-apps/icon`).
    pub icon: Option<String>,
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
    let envelopes: Vec<serde_json::Value> = sqlx::query_scalar(&format!(
        "SELECT v.envelope FROM devices d
           JOIN group_policy_assignments a ON a.tenant_id = d.tenant_id AND (a.group_id = d.device_group_id
                OR a.group_id IN (SELECT x.group_id FROM ({}) x WHERE x.device_id = $2))
           JOIN policy_versions v ON v.tenant_id = a.tenant_id AND v.policy_id = a.policy_id AND v.version = a.version
          WHERE d.tenant_id = $1 AND d.id = $2",
        crate::user_groups::device_groups_sql()
    ))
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
        } else if name == mdm_core::driver_store::SECTION {
            let new_d = mdm_core::driver_store::parse(&value).map_err(anyhow::Error::msg)?;
            let old_d = match prev {
                Some(p) => {
                    Some(mdm_core::driver_store::parse(&p.data).map_err(anyhow::Error::msg)?)
                }
                None => None,
            };
            mdm_core::inventory::diff_driver_store(old_d.as_ref(), &new_d)
        } else if name == mdm_core::services::SECTION {
            let new_s = mdm_core::services::parse(&value).map_err(anyhow::Error::msg)?;
            let old_s = match prev {
                Some(p) => Some(mdm_core::services::parse(&p.data).map_err(anyhow::Error::msg)?),
                None => None,
            };
            mdm_core::inventory::diff_services(old_s.as_ref(), &new_s)
        } else if name == mdm_core::systemd_units::SECTION {
            let new_s = mdm_core::systemd_units::parse(&value).map_err(anyhow::Error::msg)?;
            let old_s = match prev {
                Some(p) => {
                    Some(mdm_core::systemd_units::parse(&p.data).map_err(anyhow::Error::msg)?)
                }
                None => None,
            };
            mdm_core::inventory::diff_units(old_s.as_ref(), &new_s)
        } else if name == mdm_core::containers::SECTION {
            let new_c = mdm_core::containers::parse(&value).map_err(anyhow::Error::msg)?;
            let old_c = match prev {
                Some(p) => Some(mdm_core::containers::parse(&p.data).map_err(anyhow::Error::msg)?),
                None => None,
            };
            diff_containers(old_c.as_ref(), &new_c)
        } else if name == mdm_core::games::SECTION {
            let new_g = mdm_core::games::parse(&value).map_err(anyhow::Error::msg)?;
            let old_g = match prev {
                Some(p) => Some(mdm_core::games::parse(&p.data).map_err(anyhow::Error::msg)?),
                None => None,
            };
            mdm_core::inventory::diff_games(old_g.as_ref(), &new_g)
        } else if name == mdm_core::ports::SECTION {
            let new_p = mdm_core::ports::parse(&value).map_err(anyhow::Error::msg)?;
            let old_p = match prev {
                Some(p) => Some(mdm_core::ports::parse(&p.data).map_err(anyhow::Error::msg)?),
                None => None,
            };
            crate::ports::sync(
                &mut *conn,
                tenant_id,
                device_id,
                &new_p,
                prev.is_none(),
                observed_at,
            )
            .await?;
            mdm_core::inventory::diff_ports(old_p.as_ref(), &new_p)
        } else if name == mdm_core::provenance::SECTION {
            // The app list's own changes say what was installed; accounts and download hosts
            // don't belong in a history without their retention.
            Vec::new()
        } else {
            diff_section(name, prev.map(|p| &p.data), &value)
        };
        let mut changes = changes;
        if name == HARDWARE_SECTION {
            let mut parts =
                sync_hardware(&mut *conn, tenant_id, device_id, &value, observed_at).await?;
            // The total of the same disks only moves where a file system counts what is in use.
            if same_disks(name, prev.map(|p| &p.data), &value) {
                parts.retain(|c| c.kind.as_str() != "changed" || c.item != "disk:total:");
            }
            changes.extend(parts);
        }
        // The section's full value, for the as-of view (§44.3).
        sqlx::query(
            "INSERT INTO inventory_section_versions
               (tenant_id, device_id, section, data, sha256, observed_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(tenant_id)
        .bind(device_id)
        .bind(name)
        .bind(&value)
        .bind(&sha)
        .bind(observed_at)
        .execute(&mut *conn)
        .await?;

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
        // Filled in by mdm-device (crate::reported_icons::wanted).
        icons_wanted: vec![],
    })
}

/// The inventory section hardware components are read from.
pub const HARDWARE_SECTION: &str = "hardware";

/// Make `device_hardware` match the components in a new `hardware` section and return the
/// change-log rows for them (`item` = `<kind>:<identity>`; §44.1).
async fn sync_hardware(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    hw: &Value,
    seen: DateTime<Utc>,
) -> sqlx::Result<Vec<mdm_core::inventory::Change>> {
    use mdm_core::inventory::{Change, ChangeKind};
    let new = mdm_core::hardware::components(hw);
    let old: Vec<HardwareComponent> = sqlx::query_as(&format!(
        "SELECT {HW_COLS} FROM device_hardware WHERE device_id = $1 AND removed_at IS NULL"
    ))
    .bind(device_id)
    .fetch_all(&mut *conn)
    .await?;
    let item = |c: &mdm_core::hardware::Component| serde_json::json!({"kind": c.kind, "slot": c.slot, "model": c.model, "serial": c.serial, "capacity": c.capacity});
    let old_item = |c: &HardwareComponent| serde_json::json!({"kind": c.kind, "slot": c.slot, "model": c.model, "serial": c.serial, "capacity": c.capacity});
    let mut out = Vec::new();
    for c in &new {
        let id = c.identity();
        match old.iter().find(|o| o.identity == id) {
            Some(o) => {
                let changed = o.slot != c.slot || o.model != c.model || o.capacity != c.capacity;
                sqlx::query(
                    "UPDATE device_hardware SET slot = $2, model = $3, serial = $4, capacity = $5, last_seen = $6
                      WHERE id = $1",
                )
                .bind(o.id)
                .bind(&c.slot)
                .bind(&c.model)
                .bind(&c.serial)
                .bind(c.capacity)
                .bind(seen)
                .execute(&mut *conn)
                .await?;
                if changed {
                    out.push(Change {
                        item: id,
                        kind: ChangeKind::Changed,
                        old: Some(old_item(o)),
                        new: Some(item(c)),
                    });
                }
            }
            None => {
                sqlx::query(
                    "INSERT INTO device_hardware
                       (tenant_id, device_id, kind, identity, slot, model, serial, capacity, first_seen, last_seen)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)",
                )
                .bind(tenant_id)
                .bind(device_id)
                .bind(&c.kind)
                .bind(&id)
                .bind(&c.slot)
                .bind(&c.model)
                .bind(&c.serial)
                .bind(c.capacity)
                .bind(seen)
                .execute(&mut *conn)
                .await?;
                out.push(Change {
                    item: id,
                    kind: ChangeKind::Added,
                    old: None,
                    new: Some(item(c)),
                });
            }
        }
    }
    for o in old
        .iter()
        .filter(|o| !new.iter().any(|c| c.identity() == o.identity))
    {
        sqlx::query("UPDATE device_hardware SET removed_at = $2 WHERE id = $1")
            .bind(o.id)
            .bind(seen)
            .execute(&mut *conn)
            .await?;
        out.push(Change {
            item: o.identity.clone(),
            kind: ChangeKind::Removed,
            old: Some(old_item(o)),
            new: None,
        });
    }
    Ok(out)
}

const HW_COLS: &str =
    "id, kind, identity, slot, model, serial, capacity, first_seen, last_seen, removed_at";

/// One hardware component of a device (`device_hardware`).
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct HardwareComponent {
    pub id: i64,
    pub kind: String,
    pub identity: String,
    pub slot: Option<String>,
    pub model: Option<String>,
    pub serial: Option<String>,
    pub capacity: Option<i64>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub removed_at: Option<DateTime<Utc>>,
}

/// A device's components: present ones, and with `removed` also those that left, newest first.
pub async fn hardware(
    pool: &PgPool,
    device_id: Uuid,
    removed: bool,
) -> sqlx::Result<Vec<HardwareComponent>> {
    sqlx::query_as(&format!(
        "SELECT {HW_COLS} FROM device_hardware
          WHERE device_id = $1 AND ($2 OR removed_at IS NULL)
          ORDER BY removed_at IS NOT NULL, kind, identity, first_seen DESC"
    ))
    .bind(device_id)
    .bind(removed)
    .fetch_all(pool)
    .await
}

/// One section as it was at `as_of` (§44.3).
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct SectionVersion {
    pub section: String,
    pub data: Value,
    pub sha256: String,
    pub observed_at: DateTime<Utc>,
    pub received_at: DateTime<Utc>,
}

/// The device's inventory as the server held it at `as_of`: for each section, the newest
/// value received at or before then (server time; device clocks can be wrong). Sections the
/// device hadn't sent by then are absent. Empty when nothing had been received.
pub async fn as_of(
    pool: &PgPool,
    device_id: Uuid,
    as_of: DateTime<Utc>,
) -> sqlx::Result<Vec<SectionVersion>> {
    sqlx::query_as(
        "SELECT DISTINCT ON (section) section, data, sha256, observed_at, received_at
           FROM inventory_section_versions
          WHERE device_id = $1 AND received_at <= $2
          ORDER BY section, received_at DESC, id DESC",
    )
    .bind(device_id)
    .bind(as_of)
    .fetch_all(pool)
    .await
}

/// Drop section versions received before `cutoff`, except the newest one of each section
/// before it (so the as-of view at the cutoff stays exact). Returns how many went.
pub async fn prune_versions(
    pool: &PgPool,
    tenant_id: Uuid,
    cutoff: DateTime<Utc>,
) -> sqlx::Result<u64> {
    let r = sqlx::query(
        "DELETE FROM inventory_section_versions v
          WHERE v.tenant_id = $1 AND v.received_at < $2
            AND EXISTS (SELECT 1 FROM inventory_section_versions n
                         WHERE n.device_id = v.device_id AND n.section = v.section
                           AND n.received_at < $2
                           AND (n.received_at, n.id) > (v.received_at, v.id))",
    )
    .bind(tenant_id)
    .bind(cutoff)
    .execute(pool)
    .await?;
    Ok(r.rows_affected())
}

/// One row of a device's timeline (§44.4), newest first.
#[derive(Debug, Clone, Serialize)]
pub struct TimelineRow {
    pub at: DateTime<Utc>,
    /// `apps`, `hardware`, `security`, `inventory` or `management`.
    pub kind: String,
    /// What the console translates: `inventory.changed` or `audit.<action>`.
    pub title_key: String,
    pub params: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
}

/// Timeline kinds the console can filter by.
pub const TIMELINE_KINDS: &[&str] = &["apps", "hardware", "security", "inventory", "management"];

/// Most changes listed in one inventory row; `count` says how many there were.
const TIMELINE_ITEMS: i64 = 20;

/// A device's timeline before `before` (exclusive), newest first: inventory changes grouped by
/// section and received time (one report's change to one section is one row), and audit rows
/// whose target is the device. A page never ends between rows of the same time, so it may hold
/// a few more than `limit`.
pub async fn timeline(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
    before: Option<DateTime<Utc>>,
    limit: i64,
    kinds: &[String],
) -> sqlx::Result<Vec<TimelineRow>> {
    let mut rows = timeline_rows(pool, tenant_id, device_id, before, limit + 50, kinds).await?;
    let limit = limit.max(1) as usize;
    if rows.len() > limit {
        let last = rows[limit - 1].at;
        let end = rows.iter().rposition(|r| r.at == last).unwrap_or(limit - 1) + 1;
        rows.truncate(end);
    }
    Ok(rows)
}

/// One numbered page of [`timeline`]: the `limit` rows after the first `offset`, and how many
/// rows there are in all.
pub async fn timeline_page(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
    before: Option<DateTime<Utc>>,
    offset: i64,
    limit: i64,
    kinds: &[String],
) -> sqlx::Result<(Vec<TimelineRow>, i64)> {
    let total = timeline_count(pool, tenant_id, device_id, before, kinds).await?;
    if offset >= total {
        return Ok((Vec::new(), total));
    }
    // The page can come from any of the sources, so each is read up to the page's end.
    let rows = timeline_rows(pool, tenant_id, device_id, before, offset + limit, kinds).await?;
    let page = rows
        .into_iter()
        .skip(offset as usize)
        .take(limit as usize)
        .collect();
    Ok((page, total))
}

/// The `kind` of a row of `inventory_changes` in the timeline.
const CHANGE_KIND: &str = "CASE WHEN section = 'apps' THEN 'apps'
                                WHEN section = 'hardware' THEN 'hardware'
                                WHEN section IN ('security', 'security_tools', 'agent_protection',
                                                 'disk_encryption') THEN 'security'
                                ELSE 'inventory' END";

/// Report events the timeline shows: download pauses (contract §45.4) and install prompts (§56.4).
const TIMELINE_EVENTS: [&str; 5] = [
    mdm_core::downloads::EVENT_PAUSE_STARTED,
    mdm_core::downloads::EVENT_PAUSE_ENDED,
    mdm_core::install_prompts::EVENT_SHOWN,
    mdm_core::install_prompts::EVENT_ANSWERED,
    mdm_core::install_prompts::EVENT_DEADLINE,
];

/// Finds the reports with such an event through the index on `device_reports.events`.
fn timeline_event_filters() -> Vec<Value> {
    TIMELINE_EVENTS
        .iter()
        .map(|t| serde_json::json!([{"type": t}]))
        .collect()
}

/// How many rows [`timeline_rows`] finds without a limit.
async fn timeline_count(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
    before: Option<DateTime<Utc>>,
    kinds: &[String],
) -> sqlx::Result<i64> {
    let mut total: i64 = sqlx::query_scalar(&format!(
        "SELECT count(*) FROM (
           SELECT DISTINCT section, received_at FROM inventory_changes
            WHERE device_id = $1 AND ($2::timestamptz IS NULL OR received_at < $2)
              AND {CHANGE_KIND} = ANY($3)) c"
    ))
    .bind(device_id)
    .bind(before)
    .bind(kinds)
    .fetch_one(pool)
    .await?;
    if kinds.iter().any(|k| k == "management") {
        total += sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM audit_log
              WHERE tenant_id = $1 AND target = $2 AND ($3::timestamptz IS NULL OR at < $3)",
        )
        .bind(tenant_id)
        .bind(format!("device:{device_id}"))
        .bind(before)
        .fetch_one(pool)
        .await?;
        total += sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM device_reports r, jsonb_array_elements(r.events) e
              WHERE r.tenant_id = $1 AND r.device_id = $2
                AND r.events @> ANY($3)
                AND e->>'type' = ANY($4)
                AND ($5::timestamptz IS NULL OR (e->>'at')::timestamptz < $5)",
        )
        .bind(tenant_id)
        .bind(device_id)
        .bind(timeline_event_filters())
        .bind(TIMELINE_EVENTS)
        .bind(before)
        .fetch_one(pool)
        .await?;
    }
    Ok(total)
}

/// The newest timeline rows, at least `fetch` of them where there are that many.
async fn timeline_rows(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
    before: Option<DateTime<Utc>>,
    fetch: i64,
    kinds: &[String],
) -> sqlx::Result<Vec<TimelineRow>> {
    let inv: Vec<(String, DateTime<Utc>, String, i64, Value)> = sqlx::query_as(&format!(
        "SELECT section, received_at, kind, count(*),
                to_jsonb((array_agg(jsonb_build_object('item', item, 'change', change,
                                                      'old', old_value, 'new', new_value)
                                    ORDER BY item))[1:$5])
           FROM (SELECT *, {CHANGE_KIND} AS kind
                   FROM inventory_changes
                  WHERE device_id = $1 AND ($2::timestamptz IS NULL OR received_at < $2)) c
          WHERE kind = ANY($3)
          GROUP BY section, received_at, kind
          ORDER BY received_at DESC, section
          LIMIT $4"
    ))
    .bind(device_id)
    .bind(before)
    .bind(kinds)
    .bind(fetch)
    .bind(TIMELINE_ITEMS as i32)
    .fetch_all(pool)
    .await?;
    let mut rows: Vec<TimelineRow> = inv
        .into_iter()
        .map(|(section, at, kind, n, items)| TimelineRow {
            at,
            kind,
            title_key: "inventory.changed".into(),
            params: serde_json::json!({"section": section, "count": n, "changes": items}),
            actor: None,
        })
        .collect();
    if kinds.iter().any(|k| k == "management") {
        let audit: Vec<(DateTime<Utc>, String, String, Value)> = sqlx::query_as(
            "SELECT at, action, actor, detail FROM audit_log
              WHERE tenant_id = $1 AND target = $2 AND ($3::timestamptz IS NULL OR at < $3)
              ORDER BY at DESC, id DESC LIMIT $4",
        )
        .bind(tenant_id)
        .bind(format!("device:{device_id}"))
        .bind(before)
        .bind(fetch)
        .fetch_all(pool)
        .await?;
        rows.extend(
            audit
                .into_iter()
                .map(|(at, action, actor, detail)| TimelineRow {
                    at,
                    kind: "management".into(),
                    title_key: format!("audit.{action}"),
                    params: detail,
                    actor: Some(actor),
                }),
        );
    }
    if kinds.iter().any(|k| k == "management") {
        // What the person did on the device ([`TIMELINE_EVENTS`]), from the report events; no
        // other report event is shown here.
        let events: Vec<(DateTime<Utc>, String, Value)> = sqlx::query_as(
            "SELECT (e->>'at')::timestamptz AS at, e->>'type', coalesce(e->'data', 'null'::jsonb)
               FROM device_reports r, jsonb_array_elements(r.events) e
              WHERE r.tenant_id = $1 AND r.device_id = $2
                AND r.events @> ANY($3)
                AND e->>'type' = ANY($4)
                AND ($5::timestamptz IS NULL OR (e->>'at')::timestamptz < $5)
              ORDER BY 1 DESC, r.id DESC, 2 LIMIT $6",
        )
        .bind(tenant_id)
        .bind(device_id)
        .bind(timeline_event_filters())
        .bind(TIMELINE_EVENTS)
        .bind(before)
        .bind(fetch)
        .fetch_all(pool)
        .await?;
        rows.extend(events.into_iter().map(|(at, ty, data)| TimelineRow {
            at,
            kind: "management".into(),
            title_key: format!("event.{ty}"),
            params: data,
            actor: None,
        }));
    }
    rows.sort_by_key(|r| std::cmp::Reverse(r.at));
    Ok(rows)
}

type FleetRow = (
    i64,
    Uuid,
    Option<String>,
    String,
    String,
    Option<Value>,
    Option<Value>,
    DateTime<Utc>,
    DateTime<Utc>,
);

/// Fleet question (§44.4): changes to one section (and optionally one item) between two
/// received times, newest first, with the device's name. Scoped callers pass their groups.
#[allow(clippy::too_many_arguments)]
pub async fn fleet_changes(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    section: &str,
    item: Option<&str>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
    group_id: Option<Uuid>,
    before: Option<i64>,
    limit: i64,
) -> sqlx::Result<Vec<Value>> {
    let rows: Vec<FleetRow> = sqlx::query_as(
        "SELECT c.id, c.device_id, d.hostname, c.item, c.change, c.old_value, c.new_value,
                    c.observed_at, c.received_at
               FROM inventory_changes c JOIN devices d ON d.id = c.device_id
              WHERE c.tenant_id = $1 AND c.section = $2
                AND ($3::text IS NULL OR c.item = $3)
                AND ($4::timestamptz IS NULL OR c.received_at >= $4)
                AND ($5::timestamptz IS NULL OR c.received_at < $5)
                AND ($6::uuid IS NULL OR d.device_group_id = $6)
                AND ($7::uuid[] IS NULL OR d.device_group_id = ANY($7))
                AND ($8::bigint IS NULL OR c.id < $8)
              ORDER BY c.id DESC LIMIT $9",
    )
    .bind(tenant_id)
    .bind(section)
    .bind(item)
    .bind(from)
    .bind(to)
    .bind(group_id)
    .bind(groups)
    .bind(before)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(id, dev, host, item, change, old, new, observed, received)| {
                serde_json::json!({"id": id, "device_id": dev, "hostname": host, "item": item,
                "change": change, "old_value": old, "new_value": new,
                "observed_at": observed, "received_at": received})
            },
        )
        .collect())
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
    let origins: Vec<Option<&str>> = apps
        .iter()
        .map(|a| a.origin.as_ref().map(|o| o.channel.as_str()))
        .collect();
    let catalog: Vec<Option<Uuid>> = apps
        .iter()
        .map(|a| a.origin.as_ref().and_then(|o| o.app_id))
        .collect();
    let icons: Vec<Option<&str>> = apps.iter().map(|a| a.icon.as_deref()).collect();

    sqlx::query("DELETE FROM device_apps WHERE device_id = $1 AND NOT (app_key = ANY($2))")
        .bind(device_id)
        .bind(&keys)
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "INSERT INTO device_apps (device_id, app_key, name, version, publisher, source, first_seen, last_seen,
                                  origin, catalog_app_id, icon)
         SELECT $1, k, n, v, p, s, $7, $7, o, c, i
           FROM UNNEST($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $8::text[], $9::uuid[],
                       $10::text[])
                AS t(k, n, v, p, s, o, c, i)
         ON CONFLICT (device_id, app_key) DO UPDATE
           SET name = EXCLUDED.name, version = EXCLUDED.version, publisher = EXCLUDED.publisher,
               source = EXCLUDED.source, last_seen = EXCLUDED.last_seen,
               origin = EXCLUDED.origin, catalog_app_id = EXCLUDED.catalog_app_id,
               icon = EXCLUDED.icon",
    )
    .bind(device_id)
    .bind(&keys)
    .bind(&names)
    .bind(&versions)
    .bind(&publishers)
    .bind(&sources)
    .bind(seen)
    .bind(&origins)
    .bind(&catalog)
    .bind(&icons)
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

/// The apps of a device; `icons`: with the icons it reported (setting `inventory.app_icons`).
pub async fn apps(pool: &PgPool, device_id: Uuid, icons: bool) -> sqlx::Result<Vec<DeviceApp>> {
    sqlx::query_as(
        "SELECT a.app_key, a.name, a.version, a.publisher, a.source, a.first_seen, a.last_seen,
                a.origin, c.id AS catalog_app_id, c.name AS catalog_app_name,
                (SELECT f.name FROM app_sources s JOIN app_feeds f ON f.id = s.feed_id
                  WHERE s.app_id = c.id ORDER BY s.created_at LIMIT 1) AS feed_name,
                (SELECT r.icon FROM reported_icons r
                  WHERE $2 AND r.tenant_id = d.tenant_id AND r.icon = a.icon AND r.state = 'ready') AS icon
           FROM device_apps a JOIN devices d ON d.id = a.device_id
           LEFT JOIN apps c ON c.id = a.catalog_app_id AND c.tenant_id = d.tenant_id
          WHERE a.device_id = $1 ORDER BY lower(a.name), a.app_key",
    )
    .bind(device_id)
    .bind(icons)
    .fetch_all(pool)
    .await
}

/// Versions of a catalog app the MDM installed, with how many devices report each.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Installs {
    pub version: Option<String>,
    pub devices: i64,
}

/// What devices (of these groups; `None` = all) report as installed by the MDM for a catalog app.
pub async fn installs_of(
    pool: &PgPool,
    tenant_id: Uuid,
    app_id: Uuid,
    groups: Option<&[Uuid]>,
) -> sqlx::Result<Vec<Installs>> {
    sqlx::query_as(
        "SELECT a.version, count(DISTINCT a.device_id) AS devices
           FROM device_apps a JOIN devices d ON d.id = a.device_id
          WHERE d.tenant_id = $1 AND d.status <> 'retired' AND a.catalog_app_id = $2
            AND a.origin = 'mdm' AND ($3::uuid[] IS NULL OR d.device_group_id = ANY($3))
          GROUP BY a.version ORDER BY devices DESC, a.version",
    )
    .bind(tenant_id)
    .bind(app_id)
    .bind(groups)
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
    /// The icon most of these devices report for it, of those the server has
    /// (`GET /api/v1/installed-apps/icon`).
    pub icon: Option<String>,
}

/// Installed apps collated across the tenant's live devices (retired ones left out), optionally
/// limited to some device groups, a platform, a name search, or without OS packages.
/// Desktop agents report every app as `os`, so that word alone only counts on Android: a Windows
/// entry is always an app (agents leave system components out), and a Linux or FreeBSD package is
/// one when it is in `known_packages`, or a catalog app or a link names it.
/// `not_in_catalog` keeps only apps no catalog app stands for (none with that identifier or
/// name on the platform) and that aren't linked to a feed package.
#[allow(clippy::too_many_arguments)]
pub async fn installed_apps(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    platform: Option<&str>,
    q: Option<&str>,
    include_os: bool,
    not_in_catalog: bool,
    known_packages: &[String],
    icons: bool,
    limit: i64,
) -> sqlx::Result<Vec<InstalledApp>> {
    sqlx::query_as(
        "WITH a AS (
            SELECT d.platform, a.app_key, a.name, a.publisher, a.source, a.version, a.device_id, r.icon
              FROM device_apps a JOIN devices d ON d.id = a.device_id
              LEFT JOIN reported_icons r
                ON $9 AND r.tenant_id = d.tenant_id AND r.icon = a.icon AND r.state = 'ready'
             WHERE d.tenant_id = $1 AND d.status <> 'retired'
               AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
               AND ($3::text IS NULL OR d.platform = $3)
               AND ($4::text IS NULL OR a.name ILIKE '%' || $4 || '%' OR a.app_key ILIKE '%' || $4 || '%' OR a.publisher ILIKE '%' || $4 || '%')
               AND ($5 OR a.source IS DISTINCT FROM 'os' OR d.platform = 'windows'
                    OR (d.platform IN ('linux', 'freebsd')
                        AND (lower(a.name) = ANY($8)
                             OR EXISTS (SELECT 1 FROM app_inventory_links l
                                         WHERE l.tenant_id = $1 AND l.platform = d.platform AND l.app_key = a.app_key)
                             OR EXISTS (SELECT 1 FROM apps c
                                         WHERE c.tenant_id = $1 AND c.platform = d.platform
                                           AND c.identifier IN (a.app_key, a.name)))))
               AND (NOT $7 OR (
                    NOT EXISTS (SELECT 1 FROM app_inventory_links l
                                 WHERE l.tenant_id = $1 AND l.platform = d.platform AND l.app_key = a.app_key)
                AND NOT EXISTS (SELECT 1 FROM apps c
                                 WHERE c.tenant_id = $1 AND c.platform = d.platform
                                   AND (c.identifier = a.app_key OR lower(c.name) = lower(a.name))
                                   AND NOT EXISTS (SELECT 1 FROM app_sources s
                                                    WHERE s.tenant_id = $1 AND s.app_id = c.id
                                                      AND s.untracked_at IS NOT NULL))))
         ), v AS (
            SELECT platform, app_key, coalesce(version, '') AS version, count(DISTINCT device_id) AS n FROM a GROUP BY 1, 2, 3
         )
         SELECT a.platform, a.app_key, max(a.name) AS name, max(a.publisher) AS publisher, max(a.source) AS source,
                count(DISTINCT a.device_id) AS devices,
                (SELECT jsonb_agg(jsonb_build_object('version', v.version, 'devices', v.n) ORDER BY v.n DESC, v.version DESC)
                   FROM v WHERE v.platform = a.platform AND v.app_key = a.app_key) AS versions,
                mode() WITHIN GROUP (ORDER BY a.icon) AS icon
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
    .bind(not_in_catalog)
    .bind(known_packages)
    .bind(icons)
    .fetch_all(pool)
    .await
}

/// What kind of uninstaller devices report for these Windows programs (`mdm_core::uninstall`), and
/// how many devices each; `None`: an agent that doesn't report it.
pub async fn uninstaller_kinds(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    app_keys: &[String],
) -> sqlx::Result<Vec<(Option<String>, i64)>> {
    sqlx::query_as(
        "SELECT e->>'uninstall', count(DISTINCT d.id)
           FROM device_inventory i JOIN devices d ON d.id = i.device_id
          CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(i.data) = 'array' THEN i.data ELSE '[]'::jsonb END) e
          WHERE d.tenant_id = $1 AND d.status <> 'retired' AND d.platform = 'windows' AND i.section = 'apps'
            AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
            AND e->>'app_key' = ANY($3)
          GROUP BY 1",
    )
    .bind(tenant_id)
    .bind(groups)
    .bind(app_keys)
    .fetch_all(pool)
    .await
}

/// What devices report about one app: its name and publisher, and the version most of them have.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct InstalledIdentity {
    pub platform: String,
    pub app_key: String,
    pub name: String,
    pub publisher: Option<String>,
    pub version: Option<String>,
}

/// The identities of these (platform, app key) pairs on live devices; unknown ones are left out.
pub async fn installed_identities(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    apps: &[(String, String)],
) -> sqlx::Result<Vec<InstalledIdentity>> {
    let (platforms, keys): (Vec<&str>, Vec<&str>) =
        apps.iter().map(|(p, k)| (p.as_str(), k.as_str())).unzip();
    sqlx::query_as(
        "SELECT d.platform, a.app_key, max(a.name) AS name, max(a.publisher) AS publisher,
                mode() WITHIN GROUP (ORDER BY a.version) AS version
           FROM device_apps a JOIN devices d ON d.id = a.device_id
          WHERE d.tenant_id = $1 AND d.status <> 'retired'
            AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
            AND (d.platform, a.app_key) IN (SELECT * FROM UNNEST($3::text[], $4::text[]))
          GROUP BY d.platform, a.app_key
          ORDER BY d.platform, a.app_key",
    )
    .bind(tenant_id)
    .bind(groups)
    .bind(platforms)
    .bind(keys)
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
