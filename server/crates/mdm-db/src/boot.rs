// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Network boot installs and recovery: boot images, profiles, hosts, pairings, enrolment codes
//! and install sessions (PLAN.md, Network boot installs and recovery (PXE)).
//!
//! Secrets that appear at boot (session and pairing URL keys, enrolment codes) are stored only as
//! scheme-prefixed hashes, looked up with every hashing scheme.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

// ---- images ------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Image {
    pub id: Uuid,
    pub name: String,
    pub os_family: String,
    pub version: Option<String>,
    pub sha256: String,
    pub size: i64,
    pub kernel_path: Option<String>,
    pub initrd_path: Option<String>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub retired_at: Option<DateTime<Utc>>,
    /// `x86_64`, `aarch64` or `i686`; `None` when not recorded (any machine may boot it).
    pub arch: Option<String>,
}

const IMAGE_COLS: &str = "id, name, os_family, version, sha256, size, kernel_path, initrd_path, created_by, created_at, retired_at, arch";

pub struct NewImage<'a> {
    pub name: &'a str,
    pub os_family: &'a str,
    pub version: Option<&'a str>,
    pub sha256: &'a str,
    pub size: i64,
    pub kernel_path: Option<&'a str>,
    pub initrd_path: Option<&'a str>,
    pub created_by: &'a str,
    pub arch: Option<&'a str>,
}

pub async fn insert_image(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    i: &NewImage<'_>,
) -> sqlx::Result<Image> {
    sqlx::query_as(&format!(
        "INSERT INTO boot_images (id, tenant_id, name, os_family, version, sha256, size, kernel_path, initrd_path, created_by, arch)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING {IMAGE_COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(i.name)
    .bind(i.os_family)
    .bind(i.version)
    .bind(i.sha256)
    .bind(i.size)
    .bind(i.kernel_path)
    .bind(i.initrd_path)
    .bind(i.created_by)
    .bind(i.arch)
    .fetch_one(conn)
    .await
}

/// Set or clear an image's architecture (an admin's correction, or one read from the ISO later).
pub async fn set_image_arch(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    arch: Option<&str>,
) -> sqlx::Result<Option<Image>> {
    sqlx::query_as(&format!(
        "UPDATE boot_images SET arch = $3 WHERE tenant_id = $1 AND id = $2 RETURNING {IMAGE_COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(arch)
    .fetch_optional(conn)
    .await
}

pub async fn images(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Image>> {
    sqlx::query_as(&format!(
        "SELECT {IMAGE_COLS} FROM boot_images WHERE tenant_id = $1 ORDER BY created_at DESC"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn image(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<Option<Image>> {
    sqlx::query_as(&format!(
        "SELECT {IMAGE_COLS} FROM boot_images WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(pool)
    .await
}

pub async fn retire_image(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE boot_images SET retired_at = COALESCE(retired_at, now()) WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

// ---- profiles ----------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Profile {
    pub id: Uuid,
    pub name: String,
    pub image_id: Uuid,
    pub device_group_id: Option<Uuid>,
    pub format: String,
    pub settings: serde_json::Value,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub retired_at: Option<DateTime<Utc>>,
}

const PROFILE_COLS: &str = "id, name, image_id, device_group_id, format, settings, created_by, created_at, updated_at, retired_at";

pub async fn insert_profile(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    name: &str,
    image_id: Uuid,
    device_group_id: Option<Uuid>,
    settings: &serde_json::Value,
    created_by: &str,
) -> sqlx::Result<Profile> {
    sqlx::query_as(&format!(
        "INSERT INTO boot_profiles (id, tenant_id, name, image_id, device_group_id, settings, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING {PROFILE_COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(name)
    .bind(image_id)
    .bind(device_group_id)
    .bind(settings)
    .bind(created_by)
    .fetch_one(conn)
    .await
}

pub async fn update_profile(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    name: &str,
    image_id: Uuid,
    device_group_id: Option<Uuid>,
    settings: &serde_json::Value,
) -> sqlx::Result<Option<Profile>> {
    sqlx::query_as(&format!(
        "UPDATE boot_profiles SET name = $3, image_id = $4, device_group_id = $5, settings = $6, updated_at = now()
         WHERE tenant_id = $1 AND id = $2 AND retired_at IS NULL RETURNING {PROFILE_COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(name)
    .bind(image_id)
    .bind(device_group_id)
    .bind(settings)
    .fetch_optional(conn)
    .await
}

pub async fn retire_profile(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE boot_profiles SET retired_at = COALESCE(retired_at, now()) WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

pub async fn profiles(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Profile>> {
    sqlx::query_as(&format!(
        "SELECT {PROFILE_COLS} FROM boot_profiles WHERE tenant_id = $1 ORDER BY name"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn profile(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<Option<Profile>> {
    sqlx::query_as(&format!(
        "SELECT {PROFILE_COLS} FROM boot_profiles WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(pool)
    .await
}

// ---- hosts -------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Host {
    pub id: Uuid,
    pub smbios_uuid: Option<String>,
    pub serial: Option<String>,
    pub macs: Vec<String>,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub asset_tag: Option<String>,
    pub arch: Option<String>,
    pub platform: Option<String>,
    pub registered: bool,
    pub profile_id: Option<Uuid>,
    pub hostname: Option<String>,
    pub device_id: Option<Uuid>,
    pub reinstall_profile_id: Option<Uuid>,
    pub reinstall_until: Option<DateTime<Utc>>,
    pub reinstall_by: Option<String>,
    pub last_boot_at: Option<DateTime<Utc>>,
    pub last_ip: Option<String>,
    pub created_at: DateTime<Utc>,
    /// IP configuration reported at the last network boot (`network_facts`), if any.
    pub network: Option<serde_json::Value>,
}

const HOST_COLS: &str = "id, smbios_uuid, serial, macs, manufacturer, product, asset_tag, arch, platform, registered, profile_id, hostname, device_id, reinstall_profile_id, reinstall_until, reinstall_by, last_boot_at, last_ip, created_at, network";

/// What the boot loader reported about the machine (iPXE settings), already normalised.
#[derive(Debug, Clone, Default)]
pub struct Facts {
    pub smbios_uuid: Option<String>,
    pub serial: Option<String>,
    pub mac: Option<String>,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub asset_tag: Option<String>,
    pub arch: Option<String>,
    pub platform: Option<String>,
    /// IPv4/IPv6 configuration (`network_facts`); None when the loader sent none.
    pub network: Option<serde_json::Value>,
}

fn clean(v: Option<&String>, max: usize) -> Option<String> {
    let v = v?.trim();
    if v.is_empty() || v.len() > max || v.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(v.to_string())
}

/// Normalise what iPXE reported (or an admin typed). Placeholder serials and the all-zero/all-F
/// UUIDs are dropped so they never match another machine.
pub fn facts(q: &std::collections::HashMap<String, String>) -> Facts {
    let mac = clean(q.get("mac"), 17)
        .map(|m| m.to_ascii_lowercase().replace('-', ":"))
        .filter(|m| {
            m.len() == 17
                && m.split(':').count() == 6
                && m.chars().all(|c| c.is_ascii_hexdigit() || c == ':')
        });
    let uuid = clean(q.get("uuid"), 36)
        .map(|u| u.to_ascii_lowercase())
        // Some makers give every board the same UUID; such a one would mix machines up.
        .filter(|u| mdm_core::firmware::meaningful_uuid(u));
    let meaningful = |s: &String| crate::devices::meaningful_serial(s);
    let real = |s: &String| !mdm_core::firmware::is_placeholder(s);
    Facts {
        smbios_uuid: uuid,
        serial: clean(q.get("serial"), 128).filter(meaningful),
        mac,
        manufacturer: clean(q.get("manufacturer"), 128).filter(real),
        product: clean(q.get("product"), 128).filter(real),
        asset_tag: clean(q.get("asset"), 128).filter(meaningful),
        // Stored by the agent packages' names (iPXE says i386 and arm64).
        arch: clean(q.get("arch"), 16).map(|a| match a.as_str() {
            "i386" | "i686" | "x86" => "i686".into(),
            "arm64" | "aarch64" => "aarch64".into(),
            "amd64" | "x86_64" => "x86_64".into(),
            _ => a,
        }),
        platform: clean(q.get("platform"), 16),
        network: network_facts(q),
    }
}

/// One address as iPXE printed it, or None when unset, malformed or unspecified (0.0.0.0, ::).
fn addr(q: &std::collections::HashMap<String, String>, key: &str) -> Option<String> {
    let v: std::net::IpAddr = clean(q.get(key), 64)?.parse().ok()?;
    (!v.is_unspecified()).then(|| v.to_string())
}

/// The IP configuration iPXE reported (query keys `ip`, `mask`, `gw`, `dns`, `dhcp`, `ip6`, `len6`,
/// `gw6`, `dhcp6`, `slaac`, `dns6`, `domain`), as `{"ipv4": {...}, "ipv6": {...}, "dns": {"ipv4": [..], "ipv6": [..]},
/// "domain": ...}`. Every value is
/// parsed, so nothing but addresses, a prefix length and a DNS name is stored.
pub fn network_facts(q: &std::collections::HashMap<String, String>) -> Option<serde_json::Value> {
    use serde_json::{json, Map, Value};
    let mut out = Map::new();
    if let Some(ip) = addr(q, "ip") {
        let mut v4 = Map::new();
        // DHCP when the DHCP-supplied address is the one in use; otherwise set by hand (static).
        let source = if addr(q, "dhcp").as_deref() == Some(ip.as_str()) {
            "dhcp"
        } else {
            "static"
        };
        v4.insert("address".into(), json!(ip));
        if let Some(m) = addr(q, "mask") {
            v4.insert("netmask".into(), json!(m));
        }
        if let Some(g) = addr(q, "gw") {
            v4.insert("gateway".into(), json!(g));
        }
        v4.insert("source".into(), json!(source));
        out.insert("ipv4".into(), Value::Object(v4));
    }
    if let Some(ip6) = addr(q, "ip6") {
        let mut v6 = Map::new();
        v6.insert("address".into(), json!(ip6));
        if let Some(len) = clean(q.get("len6"), 3)
            .and_then(|l| l.parse::<u8>().ok())
            .filter(|l| *l <= 128)
        {
            v6.insert("prefix".into(), json!(len));
        }
        if let Some(g) = addr(q, "gw6") {
            v6.insert("gateway".into(), json!(g));
        }
        // How the address in use was configured: link-local (fe80::/10), or the iPXE settings
        // block that holds it (DHCPv6, SLAAC via NDP), otherwise set by hand (static).
        let link_local = ip6
            .parse::<std::net::Ipv6Addr>()
            .is_ok_and(|a| (a.segments()[0] & 0xffc0) == 0xfe80);
        let source = if link_local {
            "link-local"
        } else if addr(q, "dhcp6").as_deref() == Some(ip6.as_str()) {
            "dhcpv6"
        } else if addr(q, "slaac").as_deref() == Some(ip6.as_str()) {
            "slaac"
        } else {
            "static"
        };
        v6.insert("source".into(), json!(source));
        out.insert("ipv6".into(), Value::Object(v6));
    }
    // DNS servers per family: iPXE keeps the first of each (`dns`, `dns6`).
    let mut dns = Map::new();
    for (key, family) in [("dns", "ipv4"), ("dns6", "ipv6")] {
        if let Some(a) = addr(q, key) {
            dns.insert(family.into(), json!([a]));
        }
    }
    if !dns.is_empty() {
        out.insert("dns".into(), Value::Object(dns));
    }
    if let Some(d) = clean(q.get("domain"), 253).filter(|d| {
        d.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    }) {
        out.insert("domain".into(), json!(d));
    }
    (!out.is_empty()).then_some(Value::Object(out))
}

/// The host this hardware is: SMBIOS UUID first, then serial, then MAC.
pub async fn find_host(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    f: &Facts,
) -> sqlx::Result<Option<Host>> {
    // A registered entry for any of the machine's identifiers comes first: deleting hardware
    // that has install history only unregisters it, and that leftover (same MAC, maybe the same
    // UUID or serial) must not shadow a new registration of the machine (lab, 5 Dec 2026).
    let registered = sqlx::query_as(&format!(
        "SELECT {HOST_COLS} FROM boot_hosts WHERE tenant_id = $1 AND registered
           AND (($2::text IS NOT NULL AND smbios_uuid = $2)
             OR ($3::text IS NOT NULL AND serial = $3)
             OR ($4::text IS NOT NULL AND $4 = ANY(macs)))
         ORDER BY (smbios_uuid IS NOT DISTINCT FROM $2) DESC, (serial IS NOT DISTINCT FROM $3) DESC,
                  created_at
         LIMIT 1"
    ))
    .bind(tenant_id)
    .bind(&f.smbios_uuid)
    .bind(&f.serial)
    .bind(&f.mac)
    .fetch_optional(&mut *conn)
    .await?;
    if registered.is_some() {
        return Ok(registered);
    }
    if let Some(u) = &f.smbios_uuid {
        let h = sqlx::query_as(&format!(
            "SELECT {HOST_COLS} FROM boot_hosts WHERE tenant_id = $1 AND smbios_uuid = $2 ORDER BY created_at LIMIT 1"
        ))
        .bind(tenant_id)
        .bind(u)
        .fetch_optional(&mut *conn)
        .await?;
        if h.is_some() {
            return Ok(h);
        }
    }
    if let Some(s) = &f.serial {
        let h = sqlx::query_as(&format!(
            "SELECT {HOST_COLS} FROM boot_hosts WHERE tenant_id = $1 AND serial = $2 ORDER BY created_at LIMIT 1"
        ))
        .bind(tenant_id)
        .bind(s)
        .fetch_optional(&mut *conn)
        .await?;
        if h.is_some() {
            return Ok(h);
        }
    }
    if let Some(m) = &f.mac {
        return sqlx::query_as(&format!(
            "SELECT {HOST_COLS} FROM boot_hosts WHERE tenant_id = $1 AND $2 = ANY(macs) ORDER BY created_at LIMIT 1"
        ))
        .bind(tenant_id)
        .bind(m)
        .fetch_optional(&mut *conn)
        .await;
    }
    Ok(None)
}

/// What the server knows already about a machine that is to be registered ([`known_machine`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Known {
    /// A device that isn't retired runs on it.
    Enrolled,
    /// It is registered.
    Registered,
}

/// Whether any of these identifiers belongs to an enrolled device (through its own serial number
/// or the machine it was installed on) or to a registered machine. A machine that only booted
/// once, without either, is `None`.
pub async fn known_machine(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    smbios_uuid: Option<&str>,
    serial: Option<&str>,
    macs: &[String],
) -> sqlx::Result<Option<Known>> {
    let (enrolled, registered): (bool, bool) = sqlx::query_as(
        "WITH h AS (
             SELECT registered, device_id FROM boot_hosts
              WHERE tenant_id = $1 AND (smbios_uuid = $2 OR serial = $3 OR macs && $4))
         SELECT EXISTS (SELECT 1 FROM devices d
                         WHERE d.tenant_id = $1 AND d.status <> 'retired'
                           AND (d.serial = $3 OR d.id IN (SELECT device_id FROM h))),
                EXISTS (SELECT 1 FROM h WHERE registered)",
    )
    .bind(tenant_id)
    .bind(smbios_uuid)
    .bind(serial)
    .bind(macs)
    .fetch_one(conn)
    .await?;
    Ok(match (enrolled, registered) {
        (true, _) => Some(Known::Enrolled),
        (_, true) => Some(Known::Registered),
        _ => None,
    })
}

/// Record a boot: fill in facts the host didn't have yet (never overwrite a registered identity
/// with a different one) and remember when and from where it booted.
pub async fn touch_host(
    conn: &mut PgConnection,
    id: Uuid,
    f: &Facts,
    ip: &str,
) -> sqlx::Result<Host> {
    sqlx::query_as(&format!(
        "UPDATE boot_hosts SET
            smbios_uuid = COALESCE(smbios_uuid, $2),
            serial = COALESCE(serial, $3),
            macs = CASE WHEN $4::text IS NULL OR $4 = ANY(macs) THEN macs ELSE array_append(macs, $4) END,
            manufacturer = COALESCE($5, manufacturer),
            product = COALESCE($6, product),
            asset_tag = COALESCE($7, asset_tag),
            arch = COALESCE($8, arch),
            platform = COALESCE($9, platform),
            last_boot_at = now(), last_ip = $10, network = COALESCE($11, network)
         WHERE id = $1 RETURNING {HOST_COLS}"
    ))
    .bind(id)
    .bind(&f.smbios_uuid)
    .bind(&f.serial)
    .bind(&f.mac)
    .bind(&f.manufacturer)
    .bind(&f.product)
    .bind(&f.asset_tag)
    .bind(&f.arch)
    .bind(&f.platform)
    .bind(ip)
    .bind(&f.network)
    .fetch_one(conn)
    .await
}

/// A host for hardware never seen before.
pub async fn insert_seen_host(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    f: &Facts,
    ip: &str,
) -> sqlx::Result<Host> {
    sqlx::query_as(&format!(
        "INSERT INTO boot_hosts (id, tenant_id, smbios_uuid, serial, macs, manufacturer, product, asset_tag, arch, platform, last_boot_at, last_ip, network)
         VALUES ($1, $2, $3, $4, COALESCE(ARRAY_REMOVE(ARRAY[$5::text], NULL), '{{}}'), $6, $7, $8, $9, $10, now(), $11, $12)
         RETURNING {HOST_COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(&f.smbios_uuid)
    .bind(&f.serial)
    .bind(&f.mac)
    .bind(&f.manufacturer)
    .bind(&f.product)
    .bind(&f.asset_tag)
    .bind(&f.arch)
    .bind(&f.platform)
    .bind(ip)
    .bind(&f.network)
    .fetch_one(conn)
    .await
}

/// Hardware registered in advance by an admin.
#[allow(clippy::too_many_arguments)]
pub async fn register_host(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    smbios_uuid: Option<&str>,
    serial: Option<&str>,
    macs: &[String],
    profile_id: Option<Uuid>,
    hostname: Option<&str>,
    device_id: Option<Uuid>,
) -> sqlx::Result<Host> {
    sqlx::query_as(&format!(
        "INSERT INTO boot_hosts (id, tenant_id, smbios_uuid, serial, macs, registered, profile_id, hostname, device_id)
         VALUES ($1, $2, $3, $4, $5, true, $6, $7, $8) RETURNING {HOST_COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(smbios_uuid)
    .bind(serial)
    .bind(macs)
    .bind(profile_id)
    .bind(hostname)
    .bind(device_id)
    .fetch_one(conn)
    .await
}

pub async fn update_host(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    registered: bool,
    profile_id: Option<Uuid>,
    hostname: Option<&str>,
) -> sqlx::Result<Option<Host>> {
    sqlx::query_as(&format!(
        "UPDATE boot_hosts SET registered = $3, profile_id = $4, hostname = $5
         WHERE tenant_id = $1 AND id = $2 RETURNING {HOST_COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(registered)
    .bind(profile_id)
    .bind(hostname)
    .fetch_optional(conn)
    .await
}

pub async fn delete_host(conn: &mut PgConnection, tenant_id: Uuid, id: Uuid) -> sqlx::Result<bool> {
    // Hosts with sessions or pairings keep their history: they are only unregistered.
    let used: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM boot_sessions WHERE host_id = $1) OR EXISTS (SELECT 1 FROM boot_pairings WHERE host_id = $1)",
    )
    .bind(id)
    .fetch_one(&mut *conn)
    .await?;
    let q = if used {
        "UPDATE boot_hosts SET registered = false, profile_id = NULL, reinstall_profile_id = NULL, reinstall_until = NULL WHERE tenant_id = $1 AND id = $2"
    } else {
        "DELETE FROM boot_hosts WHERE tenant_id = $1 AND id = $2"
    };
    Ok(sqlx::query(q)
        .bind(tenant_id)
        .bind(id)
        .execute(conn)
        .await?
        .rows_affected()
        > 0)
}

pub async fn hosts(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Host>> {
    sqlx::query_as(&format!(
        "SELECT {HOST_COLS} FROM boot_hosts WHERE tenant_id = $1 ORDER BY COALESCE(last_boot_at, created_at) DESC LIMIT 1000"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn host(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<Option<Host>> {
    sqlx::query_as(&format!(
        "SELECT {HOST_COLS} FROM boot_hosts WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(pool)
    .await
}

pub async fn host_for_device(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<Option<Host>> {
    sqlx::query_as(&format!(
        "SELECT {HOST_COLS} FROM boot_hosts WHERE tenant_id = $1 AND device_id = $2 ORDER BY created_at LIMIT 1"
    ))
    .bind(tenant_id)
    .bind(device_id)
    .fetch_optional(conn)
    .await
}

/// The active Windows, Linux or FreeBSD device a machine is, for the hardware list.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct HostDevice {
    pub id: Uuid,
    pub hostname: Option<String>,
    pub platform: String,
    pub device_group_id: Option<Uuid>,
}

/// The active device of each machine: the one linked to it (installed from the network), else one
/// that enrolled by itself and reports the machine's serial number (last seen first).
const HOST_DEVICES: &str = "SELECT DISTINCT ON (m.host_id) m.host_id, m.id, m.hostname, m.platform, m.device_group_id FROM (
      SELECT h.id AS host_id, d.id, d.hostname, d.platform, d.device_group_id, d.last_seen, 0 AS rank
        FROM boot_hosts h JOIN devices d ON d.id = h.device_id
       WHERE h.tenant_id = $1 AND d.tenant_id = $1 AND d.status <> 'retired' AND ($2::uuid IS NULL OR h.id = $2)
      UNION ALL
      SELECT h.id, d.id, d.hostname, d.platform, d.device_group_id, d.last_seen, 1
        FROM boot_hosts h JOIN devices d ON btrim(d.serial) = h.serial AND d.serial_source IS NULL
       WHERE h.tenant_id = $1 AND d.tenant_id = $1 AND d.status <> 'retired' AND d.platform <> 'android'
         AND ($2::uuid IS NULL OR h.id = $2)
    ) m ORDER BY m.host_id, m.rank, m.last_seen DESC NULLS LAST, m.id";

#[derive(FromRow)]
struct HostDeviceRow {
    host_id: Uuid,
    #[sqlx(flatten)]
    device: HostDevice,
}

/// The active device of every machine that has one, by host ID.
pub async fn host_devices(
    pool: &PgPool,
    tenant_id: Uuid,
) -> sqlx::Result<std::collections::HashMap<Uuid, HostDevice>> {
    let rows: Vec<HostDeviceRow> = sqlx::query_as(HOST_DEVICES)
        .bind(tenant_id)
        .bind(None::<Uuid>)
        .fetch_all(pool)
        .await?;
    Ok(rows.into_iter().map(|r| (r.host_id, r.device)).collect())
}

/// The active device of one machine (see `host_devices`).
pub async fn host_device(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    host_id: Uuid,
) -> sqlx::Result<Option<HostDevice>> {
    let row: Option<HostDeviceRow> = sqlx::query_as(HOST_DEVICES)
        .bind(tenant_id)
        .bind(host_id)
        .fetch_optional(conn)
        .await?;
    Ok(row.map(|r| r.device))
}

/// The boot profile of each machine's latest network install, by host ID.
pub async fn last_profiles(
    pool: &PgPool,
    tenant_id: Uuid,
) -> sqlx::Result<std::collections::HashMap<Uuid, Uuid>> {
    let rows: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT DISTINCT ON (host_id) host_id, profile_id FROM boot_sessions
          WHERE tenant_id = $1 ORDER BY host_id, created_at DESC",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().collect())
}

/// A machine that booted from the network with this serial number and belongs to no active device.
pub async fn unlinked_host_by_serial(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    serial: &str,
) -> sqlx::Result<Option<Host>> {
    sqlx::query_as(&format!(
        "SELECT {HOST_COLS} FROM boot_hosts h WHERE tenant_id = $1 AND serial = $2
           AND NOT EXISTS (SELECT 1 FROM devices d WHERE d.id = h.device_id AND d.status <> 'retired')
         ORDER BY registered DESC, created_at LIMIT 1"
    ))
    .bind(tenant_id)
    .bind(serial.trim())
    .fetch_optional(conn)
    .await
}

/// Arm (or, with `profile_id` None, disarm) a reinstall: the next boot of this host installs.
pub async fn set_reinstall(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    profile_id: Option<Uuid>,
    until: Option<DateTime<Utc>>,
    by: Option<&str>,
) -> sqlx::Result<Option<Host>> {
    sqlx::query_as(&format!(
        "UPDATE boot_hosts SET reinstall_profile_id = $3, reinstall_until = $4, reinstall_by = $5
         WHERE tenant_id = $1 AND id = $2 RETURNING {HOST_COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(profile_id)
    .bind(until)
    .bind(by)
    .fetch_optional(conn)
    .await
}

/// Link a host to the device that enrolled from it.
pub async fn link_device(
    conn: &mut PgConnection,
    host_id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE boot_hosts SET device_id = $2 WHERE id = $1")
        .bind(host_id)
        .bind(device_id)
        .execute(conn)
        .await?;
    Ok(())
}

// ---- pairings ----------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Pairing {
    pub id: Uuid,
    pub host_id: Uuid,
    pub number: String,
    pub kind: String,
    pub client_ip: String,
    pub status: String,
    pub profile_id: Option<Uuid>,
    pub hostname: Option<String>,
    pub decided_by: Option<String>,
    pub decided_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

const PAIRING_COLS: &str = "id, host_id, number, kind, client_ip, status, profile_id, hostname, decided_by, decided_at, created_at, expires_at";

#[allow(clippy::too_many_arguments)]
pub async fn insert_pairing(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    host_id: Uuid,
    key_hash: &str,
    number: &str,
    kind: &str,
    client_ip: &str,
    expires_at: DateTime<Utc>,
) -> sqlx::Result<Pairing> {
    // A machine has at most one waiting pairing: a new one replaces the old.
    sqlx::query(
        "UPDATE boot_pairings SET status = 'expired' WHERE host_id = $1 AND status = 'waiting'",
    )
    .bind(host_id)
    .execute(&mut *conn)
    .await?;
    sqlx::query_as(&format!(
        "INSERT INTO boot_pairings (id, tenant_id, host_id, key_hash, number, kind, client_ip, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING {PAIRING_COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(host_id)
    .bind(key_hash)
    .bind(number)
    .bind(kind)
    .bind(client_ip)
    .bind(expires_at)
    .fetch_one(conn)
    .await
}

/// Waiting pairings in the last `expires_at` window (expired ones are marked on the way).
pub async fn pairings(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Pairing>> {
    sqlx::query(
        "UPDATE boot_pairings SET status = 'expired' WHERE tenant_id = $1 AND status = 'waiting' AND expires_at < now()",
    )
    .bind(tenant_id)
    .execute(pool)
    .await?;
    sqlx::query_as(&format!(
        "SELECT {PAIRING_COLS} FROM boot_pairings WHERE tenant_id = $1 AND created_at > now() - interval '1 day'
         ORDER BY created_at DESC LIMIT 200"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn pairing_by_key(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    key_hashes: &[String],
) -> sqlx::Result<Option<Pairing>> {
    sqlx::query_as(&format!(
        "SELECT {PAIRING_COLS} FROM boot_pairings WHERE tenant_id = $1 AND key_hash = ANY($2)"
    ))
    .bind(tenant_id)
    .bind(key_hashes)
    .fetch_optional(conn)
    .await
}

/// Approve or reject a waiting pairing. `None` if it isn't waiting (any more).
pub async fn decide_pairing(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    approve: bool,
    profile_id: Option<Uuid>,
    hostname: Option<&str>,
    by: &str,
) -> sqlx::Result<Option<Pairing>> {
    sqlx::query_as(&format!(
        "UPDATE boot_pairings SET status = $3, profile_id = $4, hostname = $5, decided_by = $6, decided_at = now()
         WHERE tenant_id = $1 AND id = $2 AND status = 'waiting' AND expires_at > now() RETURNING {PAIRING_COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(if approve { "approved" } else { "rejected" })
    .bind(profile_id)
    .bind(hostname)
    .bind(by)
    .fetch_optional(conn)
    .await
}

pub async fn mark_pairing_used(conn: &mut PgConnection, id: Uuid) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE boot_pairings SET status = 'used' WHERE id = $1 AND status = 'approved'",
    )
    .bind(id)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

// ---- enrolment codes ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Code {
    pub id: Uuid,
    pub description: Option<String>,
    pub profile_id: Uuid,
    pub max_uses: i32,
    pub use_count: i32,
    pub expires_at: DateTime<Utc>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

const CODE_COLS: &str =
    "id, description, profile_id, max_uses, use_count, expires_at, created_by, created_at, revoked_at";

#[allow(clippy::too_many_arguments)]
pub async fn insert_code(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    code_hash: &str,
    description: Option<&str>,
    profile_id: Uuid,
    max_uses: i32,
    expires_at: DateTime<Utc>,
    created_by: &str,
) -> sqlx::Result<Code> {
    sqlx::query_as(&format!(
        "INSERT INTO boot_codes (id, tenant_id, code_hash, description, profile_id, max_uses, expires_at, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING {CODE_COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(code_hash)
    .bind(description)
    .bind(profile_id)
    .bind(max_uses)
    .bind(expires_at)
    .bind(created_by)
    .fetch_one(conn)
    .await
}

pub async fn codes(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Code>> {
    sqlx::query_as(&format!(
        "SELECT {CODE_COLS} FROM boot_codes WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 200"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn revoke_code(conn: &mut PgConnection, tenant_id: Uuid, id: Uuid) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE boot_codes SET revoked_at = COALESCE(revoked_at, now()) WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// Use one entry from a code. `None` when unknown, expired, revoked or used up.
pub async fn consume_code(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    code_hashes: &[String],
) -> sqlx::Result<Option<Code>> {
    sqlx::query_as(&format!(
        "UPDATE boot_codes SET use_count = use_count + 1
          WHERE tenant_id = $1 AND code_hash = ANY($2) AND revoked_at IS NULL AND expires_at > now() AND use_count < max_uses
          RETURNING {CODE_COLS}"
    ))
    .bind(tenant_id)
    .bind(code_hashes)
    .fetch_optional(conn)
    .await
}

// ---- sessions ----------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Session {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub host_id: Uuid,
    pub profile_id: Uuid,
    pub image_id: Uuid,
    pub image_sha256: String,
    pub kind: String,
    pub started_via: String,
    pub approved_by: Option<String>,
    pub client_ip: String,
    /// The installer's own address, when it differs from the boot loader's (claimed once).
    pub installer_ip: Option<String>,
    pub hostname: Option<String>,
    pub device_group_id: Option<Uuid>,
    pub replaces_device_id: Option<Uuid>,
    pub enrollment_token_id: Option<Uuid>,
    pub device_id: Option<Uuid>,
    pub status: String,
    pub fetches: i32,
    pub last_message: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

const SESSION_COLS: &str = "id, tenant_id, host_id, profile_id, image_id, image_sha256, kind, started_via, approved_by, client_ip, installer_ip, hostname, device_group_id, replaces_device_id, enrollment_token_id, device_id, status, fetches, last_message, created_at, expires_at, finished_at";

pub struct NewSession<'a> {
    pub host_id: Uuid,
    pub profile_id: Uuid,
    pub image_id: Uuid,
    pub image_sha256: &'a str,
    pub kind: &'a str,
    pub started_via: &'a str,
    pub approved_by: Option<&'a str>,
    pub key_hash: &'a str,
    pub client_ip: &'a str,
    pub hostname: Option<&'a str>,
    pub device_group_id: Option<Uuid>,
    pub replaces_device_id: Option<Uuid>,
    pub expires_at: DateTime<Utc>,
}

pub async fn insert_session(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    s: &NewSession<'_>,
) -> sqlx::Result<Session> {
    // One open install per host: a new one cancels the old.
    sqlx::query(
        "UPDATE boot_sessions SET status = 'cancelled', finished_at = now(), last_message = 'replaced by a new boot'
         WHERE host_id = $1 AND status IN ('approved', 'installing')",
    )
    .bind(s.host_id)
    .execute(&mut *conn)
    .await?;
    sqlx::query_as(&format!(
        "INSERT INTO boot_sessions (id, tenant_id, host_id, profile_id, image_id, image_sha256, kind, started_via, approved_by,
             key_hash, client_ip, hostname, device_group_id, replaces_device_id, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) RETURNING {SESSION_COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(s.host_id)
    .bind(s.profile_id)
    .bind(s.image_id)
    .bind(s.image_sha256)
    .bind(s.kind)
    .bind(s.started_via)
    .bind(s.approved_by)
    .bind(s.key_hash)
    .bind(s.client_ip)
    .bind(s.hostname)
    .bind(s.device_group_id)
    .bind(s.replaces_device_id)
    .bind(s.expires_at)
    .fetch_one(conn)
    .await
}

/// An open session by its URL key (any hashing scheme), counting the fetch. Expired sessions
/// are marked and not returned.
/// The session of an install in its first boot (status `first_boot`, not finished or expired),
/// counting the fetch: the routes a Windows 7, 8 or 8.1 first boot uses (`prereq`, `ping`) after
/// the install routes closed.
pub async fn first_boot_session(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    key_hashes: &[String],
) -> sqlx::Result<Option<Session>> {
    sqlx::query_as(&format!(
        "UPDATE boot_sessions SET fetches = fetches + 1
          WHERE tenant_id = $1 AND key_hash = ANY($2) AND status = 'first_boot'
            AND finished_at IS NULL AND expires_at > now()
          RETURNING {SESSION_COLS}"
    ))
    .bind(tenant_id)
    .bind(key_hashes)
    .fetch_optional(conn)
    .await
}

pub async fn open_session(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    key_hashes: &[String],
) -> sqlx::Result<Option<Session>> {
    sqlx::query(
        "UPDATE boot_sessions SET status = 'expired', finished_at = now()
         WHERE tenant_id = $1 AND key_hash = ANY($2) AND expires_at < now() AND status IN ('approved', 'installing')",
    )
    .bind(tenant_id)
    .bind(key_hashes)
    .execute(&mut *conn)
    .await?;
    sqlx::query_as(&format!(
        "UPDATE boot_sessions SET fetches = fetches + 1
          WHERE tenant_id = $1 AND key_hash = ANY($2) AND status IN ('approved', 'installing')
          RETURNING {SESSION_COLS}"
    ))
    .bind(tenant_id)
    .bind(key_hashes)
    .fetch_optional(conn)
    .await
}

pub async fn set_session_status(
    conn: &mut PgConnection,
    id: Uuid,
    status: &str,
    message: Option<&str>,
) -> sqlx::Result<()> {
    let finished = matches!(status, "compliant" | "failed" | "expired" | "cancelled");
    sqlx::query(
        "UPDATE boot_sessions SET status = $2, last_message = COALESCE($3, last_message),
             finished_at = CASE WHEN $4 THEN now() ELSE finished_at END
         WHERE id = $1",
    )
    .bind(id)
    .bind(status)
    .bind(message)
    .bind(finished)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn set_session_token(
    conn: &mut PgConnection,
    id: Uuid,
    token_id: Uuid,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE boot_sessions SET enrollment_token_id = $2 WHERE id = $1")
        .bind(id)
        .bind(token_id)
        .execute(conn)
        .await?;
    Ok(())
}

/// The device that enrolled with the session's token.
pub async fn session_enrolled(
    conn: &mut PgConnection,
    id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<Option<Session>> {
    sqlx::query_as(&format!(
        "UPDATE boot_sessions SET device_id = $2, status = 'enrolled', last_message = 'agent enrolled'
         WHERE id = $1 RETURNING {SESSION_COLS}"
    ))
    .bind(id)
    .bind(device_id)
    .fetch_optional(conn)
    .await
}

pub async fn add_event(
    conn: &mut PgConnection,
    session_id: Uuid,
    kind: &str,
    message: Option<&str>,
    data: Option<&serde_json::Value>,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO boot_session_events (session_id, kind, message, data) VALUES ($1, $2, $3, $4)",
    )
    .bind(session_id)
    .bind(kind)
    .bind(message)
    .bind(data)
    .execute(conn)
    .await?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Event {
    pub id: i64,
    pub at: DateTime<Utc>,
    pub kind: String,
    pub message: Option<String>,
    pub data: Option<serde_json::Value>,
}

pub async fn events(pool: &PgPool, session_id: Uuid) -> sqlx::Result<Vec<Event>> {
    sqlx::query_as(
        "SELECT id, at, kind, message, data FROM boot_session_events WHERE session_id = $1 ORDER BY id LIMIT 2000",
    )
    .bind(session_id)
    .fetch_all(pool)
    .await
}

pub async fn sessions(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Session>> {
    sqlx::query(
        "UPDATE boot_sessions SET status = 'expired', finished_at = now()
         WHERE tenant_id = $1 AND expires_at < now() AND status IN ('approved', 'installing')",
    )
    .bind(tenant_id)
    .execute(pool)
    .await?;
    sqlx::query_as(&format!(
        "SELECT {SESSION_COLS} FROM boot_sessions WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 200"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn session(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<Option<Session>> {
    sqlx::query_as(&format!(
        "SELECT {SESSION_COLS} FROM boot_sessions WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// After a device's first clean compliance report: close its enrolled install.
pub async fn device_compliant(conn: &mut PgConnection, device_id: Uuid) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE boot_sessions SET status = 'compliant', finished_at = now(), last_message = 'first compliance report: compliant'
         WHERE device_id = $1 AND status = 'enrolled'",
    )
    .bind(device_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// Bind a session to the installer's address: allowed once, for the first address other than the
/// boot loader's that fetches its answer file. `true` when `ip` is (now) the installer's address.
pub async fn claim_installer_ip(conn: &mut PgConnection, id: Uuid, ip: &str) -> sqlx::Result<bool> {
    let row: Option<Option<String>> = sqlx::query_scalar(
        "UPDATE boot_sessions SET installer_ip = COALESCE(installer_ip, $2) WHERE id = $1 RETURNING installer_ip",
    )
    .bind(id)
    .bind(ip)
    .fetch_optional(conn)
    .await?;
    Ok(row.flatten().as_deref() == Some(ip))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn q(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn network_facts_from_ipxe() {
        let n = network_facts(&q(&[
            ("ip", "192.168.243.133"),
            ("mask", "255.255.255.0"),
            ("gw", "192.168.243.2"),
            ("dhcp", "192.168.243.133"),
            ("ip6", "fd00::1:2"),
            ("len6", "64"),
            ("gw6", "fe80::1"),
            ("dns", "192.168.243.2"),
            ("dns6", "fd00::53"),
            ("domain", "lab.example"),
        ]))
        .unwrap();
        assert_eq!(n["ipv4"]["source"], "dhcp");
        assert_eq!(n["ipv4"]["netmask"], "255.255.255.0");
        assert_eq!(n["ipv6"]["address"], "fd00::1:2");
        assert_eq!(n["ipv6"]["prefix"], 64);
        assert_eq!(n["ipv6"]["source"], "static");
        let src = |extra: &[(&str, &str)]| {
            let mut p = vec![("ip6", "2001:db8::5")];
            p.extend_from_slice(extra);
            network_facts(&q(&p)).unwrap()["ipv6"]["source"].clone()
        };
        assert_eq!(src(&[("dhcp6", "2001:db8::5")]), "dhcpv6");
        assert_eq!(src(&[("slaac", "2001:db8::5")]), "slaac");
        assert_eq!(src(&[("slaac", "2001:db8::6")]), "static");
        let ll = network_facts(&q(&[("ip6", "fe80::250:56ff:fe3a:1001")])).unwrap();
        assert_eq!(ll["ipv6"]["source"], "link-local");
        assert_eq!(n["dns"]["ipv4"][0], "192.168.243.2");
        assert_eq!(n["dns"]["ipv6"][0], "fd00::53");
        // Static: the address in use isn't the DHCP one.
        let s = network_facts(&q(&[("ip", "10.0.0.5"), ("dhcp", "")])).unwrap();
        assert_eq!(s["ipv4"]["source"], "static");
        // Unset settings expand to "" in iPXE; junk is dropped, never stored.
        assert!(network_facts(&q(&[("ip", ""), ("ip6", "::"), ("dns", "x;rm")])).is_none());
        let j = network_facts(&q(&[
            ("ip6", "fd00::9"),
            ("len6", "999"),
            ("domain", "a b"),
        ]))
        .unwrap();
        assert!(j["ipv6"].get("prefix").is_none());
        assert!(j.get("domain").is_none());
    }
}
