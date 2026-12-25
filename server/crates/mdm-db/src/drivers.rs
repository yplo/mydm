// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Driver updates from the MDM's cache (PLAN.md, "Driver updates from Windows Update"): the
//! fleet's hardware IDs to look up (`driver_lookups`), candidate drivers found in the Microsoft
//! Update Catalog with their cached file once approved (`driver_updates`), and the managed policy
//! per device group that carries a group's approved drivers (`driver_managed_policies`), and the
//! drivers devices never get (`driver_blocks`).
//!
//! Linux and FreeBSD driver packages are in [`crate::driver_packages`]; everything here is
//! Windows' (docs/design/driver-updates-on-every-platform.md).
//!
//! Devices that don't report `pnp_devices` (older agents, Android) are simply not counted:
//! "not reported", never "missing drivers" (AGENTS.md rule 5).

use chrono::{DateTime, NaiveDate, Utc};
use mdm_core::drivers::{is_lookup_id, norm_id, PnpDevice, PnpDevices, SECTION};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use std::collections::BTreeMap;
use uuid::Uuid;

/// `found_for` of a driver an admin added by hand (others: the hardware ID that found it).
pub const MANUAL: &str = "manual";

/// A driver in the catalog list.
#[derive(Debug, Clone, Serialize, FromRow, PartialEq)]
pub struct DriverUpdate {
    pub update_id: String,
    pub title: String,
    pub driver_class: Option<String>,
    pub provider: Option<String>,
    pub company: Option<String>,
    pub manufacturer: Option<String>,
    pub version: Option<String>,
    pub version_date: Option<NaiveDate>,
    pub last_modified: Option<NaiveDate>,
    pub architectures: Vec<String>,
    pub products: Vec<String>,
    pub hardware_ids: Vec<String>,
    pub restart_behavior: Option<String>,
    pub user_input: Option<bool>,
    pub size: Option<i64>,
    pub found_for: String,
    pub found_at: DateTime<Utc>,
    pub checked_at: DateTime<Utc>,
    pub file_sha256: Option<String>,
    pub file_size: Option<i64>,
    pub fetched_at: Option<DateTime<Utc>>,
    pub fetch_error: Option<String>,
    /// Who signed the kept file and when (server-side check), or why the check failed.
    pub signer: Option<String>,
    pub signed_at: Option<DateTime<Utc>>,
    pub signature_checked_at: Option<DateTime<Utc>>,
    pub signature_error: Option<String>,
}

const COLS: &str = "update_id, title, driver_class, provider, company, manufacturer, version, version_date, last_modified,
    architectures, products, hardware_ids, restart_behavior, user_input, size, found_for, found_at, checked_at,
    file_sha256, file_size, fetched_at, fetch_error, signer, signed_at, signature_checked_at, signature_error";

/// What staging found in the catalog for one update ID.
#[derive(Debug, Clone, Default)]
pub struct Candidate {
    pub update_id: String,
    pub title: String,
    pub driver_class: Option<String>,
    pub provider: Option<String>,
    pub company: Option<String>,
    pub manufacturer: Option<String>,
    pub version: Option<String>,
    pub version_date: Option<NaiveDate>,
    pub last_modified: Option<NaiveDate>,
    pub architectures: Vec<String>,
    pub products: Vec<String>,
    pub hardware_ids: Vec<String>,
    pub restart_behavior: Option<String>,
    pub user_input: Option<bool>,
    pub size: Option<i64>,
}

/// A device's reported hardware, for matching.
#[derive(Debug, Clone)]
pub struct DeviceHardware {
    pub device_id: Uuid,
    pub device_group_id: Option<Uuid>,
    pub manufacturer: Option<String>,
    pub arch: Option<String>,
    pub devices: Vec<PnpDevice>,
}

/// The hardware ID staging searches for one device: its most specific lookup-worthy ID without the
/// revision (`PCI\VEN_8086&DEV_15BB&SUBSYS_00008086&REV_10` → `…&SUBSYS_00008086`).
pub fn search_id(d: &PnpDevice) -> Option<String> {
    let id = d.hardware_ids.iter().find(|h| is_lookup_id(h))?;
    let id = norm_id(id);
    Some(match id.find("&REV_") {
        Some(p) => id[..p].to_string(),
        None => id,
    })
}

/// Every non-retired Windows device's `pnp_devices` section (and its maker and architecture from
/// `hardware`), optionally only in `groups`.
pub async fn fleet_hardware(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
) -> sqlx::Result<Vec<DeviceHardware>> {
    let rows: Vec<(Uuid, Option<Uuid>, Value, Option<Value>)> = sqlx::query_as(&format!(
        "SELECT d.id, d.device_group_id, i.data,
                (SELECT h.data FROM device_inventory h WHERE h.device_id = d.id AND h.section = 'hardware')
           FROM devices d JOIN device_inventory i ON i.device_id = d.id AND i.section = '{SECTION}'
          WHERE d.tenant_id = $1 AND d.status <> 'retired' AND d.platform = 'windows'
            AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))"
    ))
    .bind(tenant_id)
    .bind(groups)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(device_id, group, data, hw)| {
            let p: PnpDevices = serde_json::from_value(data).ok()?;
            let s = |k: &str| hw.as_ref().and_then(|h| h[k].as_str()).map(str::to_string);
            Some(DeviceHardware {
                device_id,
                device_group_id: group,
                manufacturer: s("manufacturer"),
                arch: s("arch"),
                devices: p.devices,
            })
        })
        .collect())
}

/// The names of `devices` (the driver page's list); a device that never sent one is left out.
pub async fn device_names(
    pool: &PgPool,
    tenant_id: Uuid,
    devices: &[Uuid],
) -> sqlx::Result<BTreeMap<Uuid, String>> {
    let rows: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT id, hostname FROM devices
          WHERE tenant_id = $1 AND id = ANY($2) AND hostname IS NOT NULL",
    )
    .bind(tenant_id)
    .bind(devices)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().collect())
}

/// The hardware IDs to search, with how many devices report each.
pub fn lookup_ids(fleet: &[DeviceHardware]) -> BTreeMap<String, usize> {
    let mut ids = BTreeMap::new();
    for h in fleet {
        let mut mine: Vec<String> = h.devices.iter().filter_map(search_id).collect();
        mine.sort();
        mine.dedup();
        for id in mine {
            *ids.entry(id).or_insert(0) += 1;
        }
    }
    ids
}

/// Add hardware IDs not seen before (existing rows keep their check times).
pub async fn add_lookups(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    ids: &[String],
) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "INSERT INTO driver_lookups (tenant_id, hardware_id)
         SELECT $1, unnest($2::text[]) ON CONFLICT DO NOTHING",
    )
    .bind(tenant_id)
    .bind(ids)
    .execute(conn)
    .await?
    .rows_affected())
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Lookup {
    pub hardware_id: String,
    pub first_seen: DateTime<Utc>,
    pub checked_at: Option<DateTime<Utc>>,
    pub found: i32,
    pub error: Option<String>,
}

/// Lookups never checked, or checked before `before`, oldest first; only IDs in `current` (still
/// reported by some device).
pub async fn due_lookups(
    pool: &PgPool,
    tenant_id: Uuid,
    before: DateTime<Utc>,
    current: &[String],
    limit: i64,
) -> sqlx::Result<Vec<Lookup>> {
    sqlx::query_as(
        "SELECT hardware_id, first_seen, checked_at, found, error FROM driver_lookups
          WHERE tenant_id = $1 AND (checked_at IS NULL OR checked_at < $2) AND hardware_id = ANY($3)
          ORDER BY checked_at NULLS FIRST, hardware_id LIMIT $4",
    )
    .bind(tenant_id)
    .bind(before)
    .bind(current)
    .bind(limit)
    .fetch_all(pool)
    .await
}

pub async fn lookups(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Lookup>> {
    sqlx::query_as(
        "SELECT hardware_id, first_seen, checked_at, found, error FROM driver_lookups
          WHERE tenant_id = $1 ORDER BY hardware_id",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Record a lookup's result.
pub async fn checked(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    hardware_id: &str,
    found: i32,
    error: Option<&str>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE driver_lookups SET checked_at = now(), found = $3, error = $4
          WHERE tenant_id = $1 AND hardware_id = $2",
    )
    .bind(tenant_id)
    .bind(hardware_id)
    .bind(found)
    .bind(error.map(|e| e.chars().take(500).collect::<String>()))
    .execute(conn)
    .await?;
    Ok(())
}

/// A lookup failed for a reason outside this hardware ID (catalog changed or unreachable): keep
/// it due, note why.
pub async fn lookup_failed(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    hardware_id: &str,
    error: &str,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE driver_lookups SET error = $3 WHERE tenant_id = $1 AND hardware_id = $2")
        .bind(tenant_id)
        .bind(hardware_id)
        .bind(error.chars().take(500).collect::<String>())
        .execute(conn)
        .await?;
    Ok(())
}

/// Whether the catalog details of this update ID are held already (they never change, so staging
/// reads each detail page once).
pub async fn known(pool: &PgPool, tenant_id: Uuid, update_id: &str) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM driver_updates WHERE tenant_id = $1 AND update_id = $2)",
    )
    .bind(tenant_id)
    .bind(update_id)
    .fetch_one(pool)
    .await
}

/// Store or refresh a candidate (its cached file, if any, is kept).
pub async fn upsert(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    c: &Candidate,
    found_for: &str,
) -> sqlx::Result<()> {
    let hwids: Vec<String> = c
        .hardware_ids
        .iter()
        .map(|h| norm_id(h))
        .take(2000)
        .collect();
    sqlx::query(
        "INSERT INTO driver_updates (tenant_id, update_id, title, driver_class, provider, company, manufacturer,
             version, version_date, last_modified, architectures, products, hardware_ids, restart_behavior,
             user_input, size, found_for)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
         ON CONFLICT (tenant_id, update_id) DO UPDATE SET
             title = EXCLUDED.title, driver_class = EXCLUDED.driver_class, provider = EXCLUDED.provider,
             company = EXCLUDED.company, manufacturer = EXCLUDED.manufacturer, version = EXCLUDED.version,
             version_date = EXCLUDED.version_date, last_modified = EXCLUDED.last_modified,
             architectures = EXCLUDED.architectures, products = EXCLUDED.products,
             hardware_ids = EXCLUDED.hardware_ids, restart_behavior = EXCLUDED.restart_behavior,
             user_input = EXCLUDED.user_input, size = COALESCE(EXCLUDED.size, driver_updates.size),
             checked_at = now()",
    )
    .bind(tenant_id)
    .bind(&c.update_id)
    .bind(c.title.chars().take(500).collect::<String>())
    .bind(&c.driver_class)
    .bind(&c.provider)
    .bind(&c.company)
    .bind(&c.manufacturer)
    .bind(&c.version)
    .bind(c.version_date)
    .bind(c.last_modified)
    .bind(&c.architectures)
    .bind(&c.products)
    .bind(&hwids)
    .bind(&c.restart_behavior)
    .bind(c.user_input)
    .bind(c.size)
    .bind(found_for)
    .execute(conn)
    .await?;
    Ok(())
}

/// Remove a driver added by hand. False when it isn't one, or has an active approval.
pub async fn remove_manual(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    update_id: &str,
) -> sqlx::Result<bool> {
    let r = sqlx::query(
        "DELETE FROM driver_updates u
          WHERE u.tenant_id = $1 AND u.update_id = $2 AND u.found_for = $3
            AND NOT EXISTS (SELECT 1 FROM update_approvals a WHERE a.tenant_id = u.tenant_id
                             AND a.item_kind = 'driver' AND a.item_id = u.update_id
                             AND a.revoked_at IS NULL)",
    )
    .bind(tenant_id)
    .bind(update_id)
    .bind(MANUAL)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

pub async fn list(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<DriverUpdate>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM driver_updates WHERE tenant_id = $1 ORDER BY driver_class, provider, title"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn get(
    pool: &PgPool,
    tenant_id: Uuid,
    update_id: &str,
) -> sqlx::Result<Option<DriverUpdate>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM driver_updates WHERE tenant_id = $1 AND update_id = $2"
    ))
    .bind(tenant_id)
    .bind(update_id)
    .fetch_optional(pool)
    .await
}

/// Drivers with an active `install` or `optional` approval (any group) and no cached file yet:
/// staging's fetch list.
pub async fn to_fetch(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<DriverUpdate>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM driver_updates u
          WHERE u.tenant_id = $1 AND u.file_sha256 IS NULL
            AND EXISTS (SELECT 1 FROM update_approvals a WHERE a.tenant_id = u.tenant_id
                         AND a.item_kind = 'driver' AND a.item_id = u.update_id
                         AND a.action IN ('install', 'optional') AND a.revoked_at IS NULL)
          ORDER BY u.update_id"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Bytes of cached driver files that are still approved for some group (the cap counts these).
pub async fn cache_bytes(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<i64> {
    let v: Option<i64> = sqlx::query_scalar(
        "SELECT sum(u.file_size)::bigint FROM driver_updates u
          WHERE u.tenant_id = $1 AND u.file_sha256 IS NOT NULL
            AND EXISTS (SELECT 1 FROM update_approvals a WHERE a.tenant_id = u.tenant_id
                         AND a.item_kind = 'driver' AND a.item_id = u.update_id AND a.revoked_at IS NULL)",
    )
    .bind(tenant_id)
    .fetch_one(pool)
    .await?;
    Ok(v.unwrap_or(0))
}

/// The fetched file.
pub async fn set_file(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    update_id: &str,
    url: &str,
    sha1: Option<&str>,
    sha256: &str,
    size: i64,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE driver_updates SET file_url = $3, file_sha1 = $4, file_sha256 = $5, file_size = $6,
                fetched_at = now(), fetch_error = NULL
          WHERE tenant_id = $1 AND update_id = $2",
    )
    .bind(tenant_id)
    .bind(update_id)
    .bind(url)
    .bind(sha1)
    .bind(sha256)
    .bind(size)
    .execute(conn)
    .await?;
    Ok(())
}

/// A kept driver file no group needs any more: no active `install` or `optional` approval, and
/// fetched before `before` (the cleanup's grace period). Drivers added by hand keep their file until
/// an admin removes them: it can't be downloaded again.
#[derive(Debug, Clone, Serialize, FromRow, PartialEq)]
pub struct Unneeded {
    pub update_id: String,
    pub title: String,
    pub file_sha256: String,
    pub file_size: Option<i64>,
}

pub async fn unneeded_files(
    pool: &PgPool,
    tenant_id: Uuid,
    before: DateTime<Utc>,
) -> sqlx::Result<Vec<Unneeded>> {
    sqlx::query_as(
        "SELECT update_id, title, file_sha256, file_size FROM driver_updates u
          WHERE u.tenant_id = $1 AND u.file_sha256 IS NOT NULL AND u.fetched_at < $2
            AND u.found_for <> 'manual'
            AND NOT EXISTS (SELECT 1 FROM update_approvals a WHERE a.tenant_id = u.tenant_id
                             AND a.item_kind = 'driver' AND a.item_id = u.update_id
                             AND a.action IN ('install', 'optional') AND a.revoked_at IS NULL)
          ORDER BY update_id",
    )
    .bind(tenant_id)
    .bind(before)
    .fetch_all(pool)
    .await
}

/// Forget a driver's kept file (the details stay; approving it again downloads it again).
/// Returns false when it was approved again meanwhile.
pub async fn release_file(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    update_id: &str,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE driver_updates u SET file_url = NULL, file_sha1 = NULL, file_sha256 = NULL,
                file_size = NULL, fetched_at = NULL, fetch_error = NULL, signer = NULL,
                signed_at = NULL, signature_checked_at = NULL, signature_error = NULL
          WHERE u.tenant_id = $1 AND u.update_id = $2
            AND NOT EXISTS (SELECT 1 FROM update_approvals a WHERE a.tenant_id = u.tenant_id
                             AND a.item_kind = 'driver' AND a.item_id = u.update_id
                             AND a.action IN ('install', 'optional') AND a.revoked_at IS NULL)",
    )
    .bind(tenant_id)
    .bind(update_id)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// The server's signature check of a kept file: `Ok((signer, signed at))` or the reason it
/// failed.
pub async fn set_signature(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    update_id: &str,
    result: std::result::Result<(&str, Option<DateTime<Utc>>), &str>,
) -> sqlx::Result<()> {
    let (signer, at, err) = match result {
        Ok((s, at)) => (Some(s), at, None),
        Err(e) => (None, None, Some(e.chars().take(500).collect::<String>())),
    };
    sqlx::query(
        "UPDATE driver_updates SET signer = $3, signed_at = $4, signature_error = $5,
                signature_checked_at = now()
          WHERE tenant_id = $1 AND update_id = $2",
    )
    .bind(tenant_id)
    .bind(update_id)
    .bind(signer)
    .bind(at)
    .bind(err)
    .execute(conn)
    .await?;
    Ok(())
}

/// Kept files the server hasn't checked yet (drivers kept before the check existed).
pub async fn unchecked_files(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<DriverUpdate>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM driver_updates
          WHERE tenant_id = $1 AND file_sha256 IS NOT NULL AND signature_checked_at IS NULL
          ORDER BY update_id"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Why the file couldn't be fetched (shown in the console; staging retries the next round).
pub async fn set_fetch_error(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    update_id: &str,
    error: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE driver_updates SET fetch_error = $3 WHERE tenant_id = $1 AND update_id = $2",
    )
    .bind(tenant_id)
    .bind(update_id)
    .bind(error.chars().take(500).collect::<String>())
    .execute(conn)
    .await?;
    Ok(())
}

/// How many devices a driver is an update for: devices with a device it fits whose driver is
/// older, missing or failing ([`mdm_core::drivers::is_update_for`]).
pub fn devices_needing(fleet: &[DeviceHardware], d: &DriverUpdate) -> Vec<Uuid> {
    let Some(version) = d.version.as_deref() else {
        return vec![];
    };
    fleet
        .iter()
        .filter(|h| arch_fits(h.arch.as_deref(), &d.architectures))
        .filter(|h| h.devices.iter().any(|x| is_update(x, d, version)))
        .map(|h| h.device_id)
        .collect()
}

/// How many devices would get the driver if the one in use hadn't come from somewhere other than
/// Windows ([`mdm_core::drivers::keeps_own_driver`]), and get it for no other hardware either.
pub fn devices_with_own_driver(fleet: &[DeviceHardware], d: &DriverUpdate) -> usize {
    let Some(version) = d.version.as_deref() else {
        return 0;
    };
    let date = d.version_date.map(|v| v.to_string());
    let keeps = |x: &PnpDevice| {
        mdm_core::drivers::keeps_own_driver(x, &d.hardware_ids, version, date.as_deref())
    };
    fleet
        .iter()
        .filter(|h| arch_fits(h.arch.as_deref(), &d.architectures))
        .filter(|h| h.devices.iter().any(keeps))
        .filter(|h| !h.devices.iter().any(|x| is_update(x, d, version)))
        .count()
}

/// Whether the driver is an update for one device of a PC.
pub fn is_update(x: &PnpDevice, d: &DriverUpdate, version: &str) -> bool {
    let date = d.version_date.map(|v| v.to_string());
    mdm_core::drivers::is_update_for(x, &d.hardware_ids, version, date.as_deref())
}

/// The catalog's architecture name for a device's (`x86_64` → `AMD64`).
pub fn catalog_arch(arch: &str) -> &'static str {
    match arch.to_ascii_lowercase().as_str() {
        "x86_64" | "amd64" | "x64" => "AMD64",
        "aarch64" | "arm64" => "ARM64",
        "x86" | "i386" | "i686" => "X86",
        _ => "",
    }
}

/// A driver for other processors doesn't count (unknown on either side: it may fit).
pub fn arch_fits(device: Option<&str>, driver: &[String]) -> bool {
    let want = device.map(catalog_arch).unwrap_or_default();
    want.is_empty() || driver.is_empty() || driver.iter().any(|a| a.eq_ignore_ascii_case(want))
}

// ---- whether the catalog's pages can still be read ----

/// The catalog's state for the console: when its pages were last read as expected, and when (and
/// why) they last weren't. `changed` is true while the latest outcome is a changed page.
#[derive(Debug, Clone, Serialize, FromRow, Default, PartialEq)]
pub struct CatalogStatus {
    pub ok_at: Option<DateTime<Utc>>,
    pub changed_at: Option<DateTime<Utc>>,
    pub changed_error: Option<String>,
}

impl CatalogStatus {
    pub fn changed(&self) -> bool {
        match (self.changed_at, self.ok_at) {
            (Some(c), Some(o)) => c > o,
            (Some(_), None) => true,
            _ => false,
        }
    }
}

pub async fn catalog_status(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<CatalogStatus> {
    Ok(sqlx::query_as(
        "SELECT ok_at, changed_at, changed_error FROM driver_catalog_status WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_optional(pool)
    .await?
    .unwrap_or_default())
}

/// A catalog page was read as expected.
pub async fn catalog_ok(conn: &mut PgConnection, tenant_id: Uuid) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO driver_catalog_status (tenant_id, ok_at) VALUES ($1, now())
         ON CONFLICT (tenant_id) DO UPDATE SET ok_at = now()",
    )
    .bind(tenant_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// A catalog page didn't look as expected.
pub async fn catalog_changed(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    error: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO driver_catalog_status (tenant_id, changed_at, changed_error) VALUES ($1, now(), $2)
         ON CONFLICT (tenant_id) DO UPDATE SET changed_at = now(), changed_error = EXCLUDED.changed_error",
    )
    .bind(tenant_id)
    .bind(error.chars().take(500).collect::<String>())
    .execute(conn)
    .await?;
    Ok(())
}

// ---- blocked drivers ----

/// Drivers no device of the group gets (every group without one), whatever is approved: one
/// catalog entry, a class and/or provider, or every driver when none of these is set.
#[derive(Debug, Clone, Serialize, FromRow, PartialEq)]
pub struct Block {
    pub id: Uuid,
    pub device_group_id: Option<Uuid>,
    pub driver_class: Option<String>,
    pub provider: Option<String>,
    pub update_id: Option<String>,
    /// `windows`, `linux` or `freebsd`: a block holds on its own platform only
    /// (docs/design/driver-updates-on-every-platform.md).
    pub platform: String,
    /// Linux and FreeBSD: the driver package devices never get (and hold where it is installed).
    pub package: Option<String>,
    /// That catalog entry's name.
    pub title: Option<String>,
    pub reason: Option<String>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

impl Block {
    /// Whether it holds for devices of `group` (`None`: for every group).
    pub fn applies_to(&self, group: Option<Uuid>) -> bool {
        self.device_group_id.is_none() || self.device_group_id == group
    }

    /// Whether it names this driver. A driver whose class or provider the catalog doesn't say is
    /// only covered by a block of every driver or of itself.
    pub fn covers(&self, d: &DriverUpdate) -> bool {
        // Catalog drivers are Windows drivers.
        if self.platform != "windows" {
            return false;
        }
        if let Some(id) = &self.update_id {
            return id == &d.update_id;
        }
        let class = self.driver_class.as_deref().is_none_or(|c| {
            d.driver_class
                .as_deref()
                .is_some_and(|x| mdm_core::drivers::same_class(c, x))
        });
        let provider = self.provider.as_deref().is_none_or(|p| {
            d.provider
                .as_deref()
                .is_some_and(|x| x.trim().to_lowercase() == p.trim().to_lowercase())
        });
        class && provider
    }
}

/// Whether devices of `group` don't get the driver.
pub fn blocked(blocks: &[Block], d: &DriverUpdate, group: Option<Uuid>) -> bool {
    blocks.iter().any(|b| b.applies_to(group) && b.covers(d))
}

const BLOCK_COLS: &str =
    "id, device_group_id, driver_class, provider, update_id, platform, package, reason, created_by, created_at,
    (SELECT u.title FROM driver_updates u WHERE u.tenant_id = driver_blocks.tenant_id
        AND u.update_id = driver_blocks.update_id) AS title";

pub async fn blocks(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Block>> {
    sqlx::query_as(&format!(
        "SELECT {BLOCK_COLS} FROM driver_blocks WHERE tenant_id = $1 ORDER BY created_at, id"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// What a new block covers.
#[derive(Debug, Clone, Default)]
pub struct NewBlock<'a> {
    pub device_group_id: Option<Uuid>,
    pub driver_class: Option<&'a str>,
    pub provider: Option<&'a str>,
    pub update_id: Option<&'a str>,
    pub reason: Option<&'a str>,
    /// Absent: `windows`.
    pub platform: Option<&'a str>,
    pub package: Option<&'a str>,
}

/// `None` when the same block exists already.
pub async fn add_block(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    b: &NewBlock<'_>,
    actor: &str,
) -> sqlx::Result<Option<Block>> {
    sqlx::query_as(&format!(
        "INSERT INTO driver_blocks (tenant_id, device_group_id, driver_class, provider, update_id, reason, created_by, platform, package)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT DO NOTHING RETURNING {BLOCK_COLS}"
    ))
    .bind(tenant_id)
    .bind(b.device_group_id)
    .bind(b.driver_class)
    .bind(b.provider)
    .bind(b.update_id)
    .bind(b.reason)
    .bind(actor)
    .bind(b.platform.unwrap_or("windows"))
    .bind(b.package)
    .fetch_optional(conn)
    .await
}

pub async fn remove_block(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<bool> {
    let r = sqlx::query("DELETE FROM driver_blocks WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_id)
        .bind(id)
        .execute(conn)
        .await?;
    Ok(r.rows_affected() == 1)
}

// ---- the managed policy per group ----

#[derive(Debug, Clone, FromRow)]
pub struct Managed {
    pub device_group_id: Uuid,
    pub policy_id: Uuid,
    pub value: Option<Value>,
    /// It exists only because drivers are blocked; no driver was ever delivered through it.
    pub for_block: bool,
}

pub async fn managed_policy(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    group_id: Uuid,
) -> sqlx::Result<Option<Managed>> {
    sqlx::query_as(
        "SELECT device_group_id, policy_id, value, for_block FROM driver_managed_policies
          WHERE tenant_id = $1 AND device_group_id = $2",
    )
    .bind(tenant_id)
    .bind(group_id)
    .fetch_optional(conn)
    .await
}

pub async fn is_managed_policy(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    policy_id: Uuid,
) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM driver_managed_policies WHERE tenant_id = $1 AND policy_id = $2)",
    )
    .bind(tenant_id)
    .bind(policy_id)
    .fetch_one(conn)
    .await
}

pub async fn store_managed_policy(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    group_id: Uuid,
    policy_id: Uuid,
    value: &Value,
    for_block: bool,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO driver_managed_policies (tenant_id, device_group_id, policy_id, value, for_block)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (tenant_id, device_group_id) DO UPDATE SET policy_id = EXCLUDED.policy_id,
             value = EXCLUDED.value, for_block = EXCLUDED.for_block",
    )
    .bind(tenant_id)
    .bind(group_id)
    .bind(policy_id)
    .bind(value)
    .bind(for_block)
    .execute(conn)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(ids: &[&str]) -> PnpDevice {
        PnpDevice {
            instance_id: ids[0].into(),
            hardware_ids: ids.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn search_ids_drop_revision_and_software() {
        assert_eq!(
            search_id(&dev(&[
                "PCI\\VEN_8086&DEV_15BB&SUBSYS_00008086&REV_10",
                "PCI\\VEN_8086&DEV_15BB"
            ]))
            .as_deref(),
            Some("PCI\\VEN_8086&DEV_15BB&SUBSYS_00008086")
        );
        assert_eq!(search_id(&dev(&["SWD\\X", "ROOT\\Y"])), None);
        let fleet = vec![
            DeviceHardware {
                device_id: Uuid::from_u128(1),
                device_group_id: None,
                manufacturer: None,
                arch: None,
                devices: vec![
                    dev(&["USB\\VID_1&PID_2&REV_0100"]),
                    dev(&["USB\\VID_1&PID_2&REV_0200"]),
                ],
            },
            DeviceHardware {
                device_id: Uuid::from_u128(2),
                device_group_id: None,
                manufacturer: None,
                arch: None,
                devices: vec![dev(&["usb\\vid_1&pid_2"])],
            },
        ];
        let ids = lookup_ids(&fleet);
        assert_eq!(ids.get("USB\\VID_1&PID_2"), Some(&2));
        assert_eq!(ids.len(), 1);
    }
}
