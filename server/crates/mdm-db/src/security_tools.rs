// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Fleet views of the security tools inventory (PLAN.md, Device inventory and change history:
//! security tools). `device_security_tools` is filled by `inventory::apply_report`.
//!
//! Devices whose agent doesn't send the `security_tools` section (older agents, the last agent
//! for an older OS) are counted as "not reporting", never as unprotected (owner rule,
//! AGENTS.md rule 5).

use chrono::{DateTime, Utc};
use mdm_core::security_tools::SECTION;
use serde::Serialize;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

/// Signatures stale: the product says so, or they are older than the cutoff (`$C`).
/// Mirrors `SecurityTool::signature_state`.
const STALE: &str =
    "(t.sig_up_to_date IS FALSE OR (t.sig_updated_at IS NOT NULL AND t.sig_updated_at < $C))";
const CURRENT: &str = "(t.sig_up_to_date IS NOT FALSE AND ((t.sig_updated_at IS NOT NULL AND t.sig_updated_at >= $C) OR (t.sig_updated_at IS NULL AND t.sig_up_to_date IS TRUE)))";
/// Running and switched on, as far as the device can tell (mirrors `Coverage::of`).
const ACTIVE: &str = "(t.running IS NOT FALSE AND t.enabled IS NOT FALSE)";

fn cutoff(sql: &str, param: &str) -> String {
    sql.replace("$C", param)
}

/// One security product across the fleet.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct FleetSecurityTool {
    pub platform: String,
    pub product_key: String,
    pub name: String,
    pub vendor: Option<String>,
    pub categories: Vec<String>,
    pub devices: i64,
    /// Running and switched on.
    pub active: i64,
    pub signatures_current: i64,
    pub signatures_stale: i64,
    pub oldest_signatures: Option<DateTime<Utc>>,
    pub newest_signatures: Option<DateTime<Utc>>,
    /// `[{"version": "7.1", "devices": 3}, …]`, most devices first.
    pub versions: serde_json::Value,
}

/// Security products collated across the tenant's live devices (retired ones left out).
pub async fn fleet(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    platform: Option<&str>,
    stale_cutoff: DateTime<Utc>,
) -> sqlx::Result<Vec<FleetSecurityTool>> {
    let sql = format!(
        "WITH t AS (
            SELECT d.platform, t.* FROM device_security_tools t JOIN devices d ON d.id = t.device_id
             WHERE d.tenant_id = $1 AND d.status <> 'retired'
               AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
               AND ($3::text IS NULL OR d.platform = $3)
         ), v AS (
            SELECT platform, product_key, coalesce(version, '') AS version, count(*) AS n FROM t GROUP BY 1, 2, 3
         )
         SELECT t.platform, t.product_key, max(t.name) AS name, max(t.vendor) AS vendor,
                coalesce((SELECT array_agg(DISTINCT c ORDER BY c) FROM t t2, unnest(t2.categories) c
                  WHERE t2.platform = t.platform AND t2.product_key = t.product_key), '{{}}') AS categories,
                count(*) AS devices,
                count(*) FILTER (WHERE {ACTIVE}) AS active,
                count(*) FILTER (WHERE {current}) AS signatures_current,
                count(*) FILTER (WHERE {stale}) AS signatures_stale,
                min(t.sig_updated_at) AS oldest_signatures, max(t.sig_updated_at) AS newest_signatures,
                (SELECT jsonb_agg(jsonb_build_object('version', v.version, 'devices', v.n) ORDER BY v.n DESC, v.version DESC)
                   FROM v WHERE v.platform = t.platform AND v.product_key = t.product_key) AS versions
           FROM t GROUP BY t.platform, t.product_key
          ORDER BY t.platform, devices DESC, name",
        current = cutoff(CURRENT, "$4"),
        stale = cutoff(STALE, "$4"),
    );
    sqlx::query_as(&sql)
        .bind(tenant_id)
        .bind(groups)
        .bind(platform)
        .bind(stale_cutoff)
        .fetch_all(pool)
        .await
}

/// Coverage per platform: how many live devices report security tools at all, and how many of
/// those run an active product of each category.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Coverage {
    pub platform: String,
    pub devices: i64,
    /// Devices whose agent sends the `security_tools` section. The rest run an agent that
    /// doesn't (yet) report security tools and are not counted as unprotected.
    pub reporting: i64,
    pub antimalware: i64,
    pub edr: i64,
    pub siem: i64,
    pub nac: i64,
    pub vulnerability: i64,
    /// Reporting devices with at least one product whose signatures are stale.
    pub stale_signatures: i64,
}

/// The product categories coverage counts.
pub const CATEGORIES: &[&str] = &["antimalware", "edr", "siem", "nac", "vulnerability"];

/// A row of `devices` whose agent reports the security tools section.
fn reporting_sql() -> String {
    format!("EXISTS (SELECT 1 FROM device_inventory i WHERE i.device_id = devices.id AND i.section = '{SECTION}')")
}

/// A row of `devices` running an active product of a category (a literal from [`CATEGORIES`]).
fn has_sql(cat: &str) -> String {
    format!("EXISTS (SELECT 1 FROM device_security_tools t WHERE t.device_id = devices.id AND '{cat}' = ANY(t.categories) AND {ACTIVE})")
}

/// A row of `devices` with a product whose signatures are older than the cutoff `param`.
fn stale_sql(param: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM device_security_tools t WHERE t.device_id = devices.id AND {})",
        cutoff(STALE, param)
    )
}

/// What each number of the coverage counts, as a condition on a row of `devices`, so the device
/// list's `?security=` lists exactly those devices: `reporting`, `stale` (against the cutoff
/// `param`), `with_<category>` and `without_<category>` (reporting devices only: no data is not
/// a gap, rule 5).
pub fn device_conditions(param: &str) -> Vec<(String, String)> {
    let mut out = vec![
        ("reporting".to_string(), reporting_sql()),
        ("stale".to_string(), stale_sql(param)),
    ];
    for cat in CATEGORIES {
        out.push((format!("with_{cat}"), has_sql(cat)));
        out.push((
            format!("without_{cat}"),
            format!("({} AND NOT {})", reporting_sql(), has_sql(cat)),
        ));
    }
    out
}

/// Every value of the device list's `?security=`.
pub fn device_states() -> Vec<String> {
    device_conditions("$0")
        .into_iter()
        .map(|(k, _)| k)
        .collect()
}

/// The device list's `?security=` as a condition on `devices`, the value bound as `param` and the
/// signature cutoff as `cutoff_param`.
pub fn device_filter_sql(param: &str, cutoff_param: &str) -> String {
    let any = device_conditions(cutoff_param)
        .iter()
        .map(|(k, c)| format!("({param} = '{k}' AND {c})"))
        .collect::<Vec<_>>()
        .join(" OR ");
    format!("({param}::text IS NULL OR (devices.status <> 'retired' AND ({any})))")
}

pub async fn coverage(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    stale_cutoff: DateTime<Utc>,
) -> sqlx::Result<Vec<Coverage>> {
    let has = |cat: &str| format!("count(*) FILTER (WHERE {}) AS {cat}", has_sql(cat));
    let sql = format!(
        "SELECT devices.platform, count(*) AS devices,
                count(*) FILTER (WHERE {reporting}) AS reporting,
                {am}, {edr}, {siem}, {nac}, {vuln},
                count(*) FILTER (WHERE {stale}) AS stale_signatures
           FROM devices
          WHERE devices.tenant_id = $1 AND devices.status <> 'retired'
            AND ($2::uuid[] IS NULL OR devices.device_group_id = ANY($2))
          GROUP BY devices.platform ORDER BY devices.platform",
        reporting = reporting_sql(),
        am = has("antimalware"),
        edr = has("edr"),
        siem = has("siem"),
        nac = has("nac"),
        vuln = has("vulnerability"),
        stale = stale_sql("$3"),
    );
    sqlx::query_as(&sql)
        .bind(tenant_id)
        .bind(groups)
        .bind(stale_cutoff)
        .fetch_all(pool)
        .await
}

/// One device's copy of a product.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct DeviceTool {
    pub device_id: Uuid,
    pub hostname: Option<String>,
    pub platform: String,
    pub version: Option<String>,
    pub running: Option<bool>,
    pub enabled: Option<bool>,
    pub sig_version: Option<String>,
    pub sig_updated_at: Option<DateTime<Utc>>,
    pub sig_up_to_date: Option<bool>,
    pub stale: bool,
    pub last_seen: DateTime<Utc>,
}

/// Devices that have one product, stale ones first.
pub async fn devices_with(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    product_key: &str,
    stale_cutoff: DateTime<Utc>,
) -> sqlx::Result<Vec<DeviceTool>> {
    let sql = format!(
        "SELECT d.id AS device_id, d.hostname, d.platform, t.version, t.running, t.enabled,
                t.sig_version, t.sig_updated_at, t.sig_up_to_date, {stale} AS stale, t.last_seen
           FROM device_security_tools t JOIN devices d ON d.id = t.device_id
          WHERE d.tenant_id = $1 AND d.status <> 'retired' AND t.product_key = $2
            AND ($3::uuid[] IS NULL OR d.device_group_id = ANY($3))
          ORDER BY 10 DESC, d.hostname LIMIT 1000",
        stale = cutoff(STALE, "$4"),
    );
    sqlx::query_as(&sql)
        .bind(tenant_id)
        .bind(product_key)
        .bind(groups)
        .bind(stale_cutoff)
        .fetch_all(pool)
        .await
}

/// A device in a gap list.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct GapDevice {
    pub device_id: Uuid,
    pub hostname: Option<String>,
    pub platform: String,
}

/// Devices that report security tools but run no active product of a category. Devices whose
/// agent doesn't report the section are left out: no data is not a gap.
pub async fn gaps(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    category: &str,
) -> sqlx::Result<Vec<GapDevice>> {
    let sql = format!(
        "SELECT d.id AS device_id, d.hostname, d.platform FROM devices d
          WHERE d.tenant_id = $1 AND d.status <> 'retired'
            AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
            AND EXISTS (SELECT 1 FROM device_inventory i WHERE i.device_id = d.id AND i.section = '{SECTION}')
            AND NOT EXISTS (SELECT 1 FROM device_security_tools t WHERE t.device_id = d.id AND $3 = ANY(t.categories) AND {ACTIVE})
          ORDER BY d.hostname LIMIT 1000"
    );
    sqlx::query_as(&sql)
        .bind(tenant_id)
        .bind(groups)
        .bind(category)
        .fetch_all(pool)
        .await
}
