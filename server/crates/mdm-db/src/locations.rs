// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Device locations and location sites (docs/contracts/v1.md §42): reports are insert-only and
//! idempotent per (device, at, trigger); each is matched to a site by BSSID, then SSID, then the
//! device's reported subnets, offline, and the site's coordinates stand in when it has none.

use chrono::{DateTime, Utc};
use mdm_core::location::{normalise_bssid, Location};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Site {
    pub id: Uuid,
    pub name: String,
    pub building: Option<String>,
    pub floor: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    pub bssids: Vec<String>,
    pub ssids: Vec<String>,
    /// As text (`10.1.0.0/16`).
    pub subnets: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

const SITE_COLS: &str = "id, name, building, floor, lat, lon, bssids, ssids, subnets::text[] AS subnets, created_at, updated_at";

/// A site as an admin writes it.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SiteInput {
    pub name: String,
    #[serde(default)]
    pub building: Option<String>,
    #[serde(default)]
    pub floor: Option<String>,
    #[serde(default)]
    pub lat: Option<f64>,
    #[serde(default)]
    pub lon: Option<f64>,
    #[serde(default)]
    pub bssids: Vec<String>,
    #[serde(default)]
    pub ssids: Vec<String>,
    #[serde(default)]
    pub subnets: Vec<String>,
}

impl SiteInput {
    /// Check and normalise (BSSIDs lower case, subnets parsed as CIDR by the database).
    pub fn check(&mut self) -> Result<(), String> {
        self.name = self.name.trim().to_string();
        if self.name.is_empty() || self.name.chars().count() > 200 {
            return Err("`name` must be 1-200 characters".into());
        }
        for (f, v) in [("building", &self.building), ("floor", &self.floor)] {
            if v.as_deref().is_some_and(|s| s.chars().count() > 200) {
                return Err(format!("`{f}` is at most 200 characters"));
            }
        }
        match (self.lat, self.lon) {
            (Some(a), Some(o)) if (-90.0..=90.0).contains(&a) && (-180.0..=180.0).contains(&o) => {}
            (None, None) => {}
            _ => return Err("`lat` (-90..90) and `lon` (-180..180) come together".into()),
        }
        if self.bssids.len() + self.ssids.len() + self.subnets.len() > 1000 {
            return Err("at most 1000 BSSIDs, SSIDs and subnets per site".into());
        }
        let mut b = Vec::with_capacity(self.bssids.len());
        for x in &self.bssids {
            b.push(normalise_bssid(x).ok_or_else(|| format!("`{x}` is not a BSSID"))?);
        }
        self.bssids = b;
        self.ssids = self
            .ssids
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if self.ssids.iter().any(|s| s.len() > 64) {
            return Err("an SSID is at most 32 characters".into());
        }
        for s in &self.subnets {
            if s.parse::<ipnet_like::Cidr>().is_err() {
                return Err(format!("`{s}` is not a subnet (e.g. 10.1.0.0/16)"));
            }
        }
        Ok(())
    }
}

/// Minimal CIDR check without another dependency: address `/` prefix length.
mod ipnet_like {
    use std::net::IpAddr;
    use std::str::FromStr;
    pub struct Cidr;
    impl FromStr for Cidr {
        type Err = ();
        fn from_str(s: &str) -> Result<Self, ()> {
            let (a, p) = s.trim().split_once('/').ok_or(())?;
            let ip: IpAddr = a.parse().map_err(|_| ())?;
            let p: u8 = p.parse().map_err(|_| ())?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            if p > max {
                return Err(());
            }
            Ok(Cidr)
        }
    }
}

pub async fn sites(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Site>> {
    sqlx::query_as(&format!(
        "SELECT {SITE_COLS} FROM location_sites WHERE tenant_id = $1 ORDER BY lower(name)"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn create_site(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    s: &SiteInput,
) -> sqlx::Result<Site> {
    sqlx::query_as(&format!(
        "INSERT INTO location_sites (id, tenant_id, name, building, floor, lat, lon, bssids, ssids, subnets)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::text[]::cidr[])
         RETURNING {SITE_COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(&s.name)
    .bind(&s.building)
    .bind(&s.floor)
    .bind(s.lat)
    .bind(s.lon)
    .bind(&s.bssids)
    .bind(&s.ssids)
    .bind(&s.subnets)
    .fetch_one(conn)
    .await
}

pub async fn update_site(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    s: &SiteInput,
) -> sqlx::Result<Option<Site>> {
    sqlx::query_as(&format!(
        "UPDATE location_sites SET name = $3, building = $4, floor = $5, lat = $6, lon = $7,
                bssids = $8, ssids = $9, subnets = $10::text[]::cidr[], updated_at = now()
          WHERE tenant_id = $1 AND id = $2
          RETURNING {SITE_COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(&s.name)
    .bind(&s.building)
    .bind(&s.floor)
    .bind(s.lat)
    .bind(s.lon)
    .bind(&s.bssids)
    .bind(&s.ssids)
    .bind(&s.subnets)
    .fetch_optional(conn)
    .await
}

pub async fn get_site(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<Site>> {
    sqlx::query_as(&format!(
        "SELECT {SITE_COLS} FROM location_sites WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(conn)
    .await
}

pub async fn delete_site(conn: &mut PgConnection, tenant_id: Uuid, id: Uuid) -> sqlx::Result<bool> {
    Ok(
        sqlx::query("DELETE FROM location_sites WHERE tenant_id = $1 AND id = $2")
            .bind(tenant_id)
            .bind(id)
            .execute(conn)
            .await?
            .rows_affected()
            > 0,
    )
}

/// The site a report belongs to: its connected BSSID, then any visible BSSID, then its SSID,
/// then the device's reported subnets (network inventory section).
async fn match_site(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    l: &Location,
) -> sqlx::Result<Option<(Uuid, Option<f64>, Option<f64>)>> {
    let wifi = l.wifi.clone().unwrap_or_default();
    let mut bssids: Vec<String> = wifi
        .bssid
        .iter()
        .filter_map(|b| normalise_bssid(b))
        .collect();
    bssids.extend(wifi.visible.iter().filter_map(|b| normalise_bssid(b)));
    for b in &bssids {
        let hit: Option<(Uuid, Option<f64>, Option<f64>)> = sqlx::query_as(
            "SELECT id, lat, lon FROM location_sites WHERE tenant_id = $1 AND $2 = ANY(bssids) ORDER BY id LIMIT 1",
        )
        .bind(tenant_id)
        .bind(b)
        .fetch_optional(&mut *conn)
        .await?;
        if hit.is_some() {
            return Ok(hit);
        }
    }
    if let Some(ssid) = wifi
        .ssid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let hit = sqlx::query_as(
            "SELECT id, lat, lon FROM location_sites WHERE tenant_id = $1 AND $2 = ANY(ssids) ORDER BY id LIMIT 1",
        )
        .bind(tenant_id)
        .bind(ssid)
        .fetch_optional(&mut *conn)
        .await?;
        if hit.is_some() {
            return Ok(hit);
        }
    }
    // Subnets: the addresses in the device's last network inventory. Only strings that look like
    // an IP address (with an optional prefix) are cast, so a strange value can't fail the report.
    sqlx::query_as(
        "SELECT s.id, s.lat, s.lon
           FROM location_sites s,
                device_inventory i,
                jsonb_array_elements(CASE WHEN jsonb_typeof(i.data->'interfaces') = 'array'
                                          THEN i.data->'interfaces' ELSE '[]'::jsonb END) itf,
                jsonb_array_elements_text(CASE WHEN jsonb_typeof(itf->'addresses') = 'array'
                                               THEN itf->'addresses' ELSE '[]'::jsonb END) a
          WHERE s.tenant_id = $1 AND i.device_id = $2 AND i.section = 'network'
            AND cardinality(s.subnets) > 0
            AND split_part(a, '/', 1) ~ '^([0-9]{1,3}\\.){3}[0-9]{1,3}$'
            AND split_part(a, '/', 1)::inet <<= ANY(s.subnets)
          ORDER BY s.id LIMIT 1",
    )
    .bind(tenant_id)
    .bind(device_id)
    .fetch_optional(&mut *conn)
    .await
}

/// Store reports (already checked); returns how many were new.
pub async fn insert(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    reports: &[Location],
) -> sqlx::Result<usize> {
    let mut n = 0;
    for l in reports {
        let site = match_site(conn, tenant_id, device_id, l).await?;
        let (lat, lon, source) = match (l.lat, l.lon, &site) {
            (Some(a), Some(o), _) => (Some(a), Some(o), l.source.clone()),
            (_, _, Some((_, Some(a), Some(o)))) => (Some(*a), Some(*o), Some("site".into())),
            _ => (None, None, l.source.clone()),
        };
        let wifi = l.wifi.clone().unwrap_or_default();
        n += sqlx::query(
            "INSERT INTO device_locations
               (tenant_id, device_id, at, trigger, lat, lon, accuracy_m, altitude_m, source, bssid, ssid, site_id, battery_percent, command_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
             ON CONFLICT (device_id, at, trigger) DO NOTHING",
        )
        .bind(tenant_id)
        .bind(device_id)
        .bind(l.at)
        .bind(&l.trigger)
        .bind(lat)
        .bind(lon)
        .bind(l.accuracy_m)
        .bind(l.altitude_m)
        .bind(source)
        .bind(wifi.bssid.as_deref().and_then(normalise_bssid))
        .bind(wifi.ssid)
        .bind(site.map(|s| s.0))
        .bind(l.battery_percent)
        .bind(l.command_id)
        .execute(&mut *conn)
        .await?
        .rows_affected() as usize;
    }
    Ok(n)
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Row {
    pub device_id: Uuid,
    pub at: DateTime<Utc>,
    pub received_at: DateTime<Utc>,
    pub trigger: String,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    pub accuracy_m: Option<f64>,
    pub altitude_m: Option<f64>,
    pub source: Option<String>,
    pub bssid: Option<String>,
    pub ssid: Option<String>,
    pub site_id: Option<Uuid>,
    pub site_name: Option<String>,
    pub battery_percent: Option<i32>,
    #[sqlx(default)]
    pub hostname: Option<String>,
}

const ROW_COLS: &str = "l.device_id, l.at, l.received_at, l.trigger, l.lat, l.lon, l.accuracy_m, l.altitude_m, l.source, l.bssid, l.ssid, l.site_id, s.name AS site_name, l.battery_percent";

/// One device's reports, newest first.
pub async fn for_device(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
    limit: i64,
) -> sqlx::Result<Vec<Row>> {
    sqlx::query_as(&format!(
        "SELECT {ROW_COLS} FROM device_locations l LEFT JOIN location_sites s ON s.id = l.site_id
          WHERE l.tenant_id = $1 AND l.device_id = $2
            AND ($3::timestamptz IS NULL OR l.at >= $3) AND ($4::timestamptz IS NULL OR l.at < $4)
          ORDER BY l.at DESC LIMIT $5"
    ))
    .bind(tenant_id)
    .bind(device_id)
    .bind(from)
    .bind(to)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// The newest report of each device (optionally of one group), for the Locations page.
pub async fn latest(
    pool: &PgPool,
    tenant_id: Uuid,
    group_id: Option<Uuid>,
    groups: Option<&[Uuid]>,
) -> sqlx::Result<Vec<Row>> {
    sqlx::query_as(&format!(
        "SELECT DISTINCT ON (l.device_id) {ROW_COLS}, d.hostname
           FROM device_locations l
           JOIN devices d ON d.id = l.device_id
           LEFT JOIN location_sites s ON s.id = l.site_id
          WHERE l.tenant_id = $1 AND d.status <> 'retired'
            AND ($2::uuid IS NULL OR d.device_group_id = $2)
            AND ($3::uuid[] IS NULL OR d.device_group_id = ANY($3))
          ORDER BY l.device_id, l.at DESC"
    ))
    .bind(tenant_id)
    .bind(group_id)
    .bind(groups)
    .fetch_all(pool)
    .await
}

/// Delete reports received before `cutoff` (the nightly cleanup, `location.retention_days`).
pub async fn prune(pool: &PgPool, tenant_id: Uuid, cutoff: DateTime<Utc>) -> sqlx::Result<u64> {
    Ok(
        sqlx::query("DELETE FROM device_locations WHERE tenant_id = $1 AND received_at < $2")
            .bind(tenant_id)
            .bind(cutoff)
            .execute(pool)
            .await?
            .rows_affected(),
    )
}

/// Whether the device is in lost mode as far as the server knows: its newest `start_lost_mode`
/// or `stop_lost_mode` command is a start that wasn't refused, failed or reported unsupported.
pub async fn in_lost_mode(conn: &mut PgConnection, device_id: Uuid) -> sqlx::Result<bool> {
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT type, status FROM device_commands
          WHERE device_id = $1 AND type IN ('start_lost_mode', 'stop_lost_mode')
          ORDER BY issued_at DESC, id DESC LIMIT 1",
    )
    .bind(device_id)
    .fetch_optional(conn)
    .await?;
    Ok(matches!(row, Some((t, s)) if t == "start_lost_mode"
        && !matches!(s.as_str(), "failed" | "rejected" | "unsupported" | "expired")))
}
