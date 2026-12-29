// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Driver packages for Linux and FreeBSD (docs/design/driver-updates-on-every-platform.md): the
//! hardware feed packages declare (`driver_package_hardware`, written by staging), packages linked
//! to a hardware ID by hand (`driver_package_links`), and the fleet's reported hardware per
//! platform.
//!
//! The owner's rules (21 Dec 2026): a hardware ID belongs to the platform that reported it, and a
//! driver is offered only where a device of that platform reports hardware it fits. So nothing
//! here ever reads another platform's devices, and a package is an offer only while some
//! enrolled device of its own style and release reports matching hardware ([`offers_in_use`]).

use crate::drivers::DeviceHardware;
use mdm_core::drivers::{is_package_update_for, PackageStyle, PnpDevice, PnpDevices, SECTION};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// The platform a package style installs on.
pub fn platform_of_style(style: &str) -> Option<&'static str> {
    match style {
        "deb" | "rpm" => Some("linux"),
        "pkg" => Some("freebsd"),
        _ => None,
    }
}

pub fn package_style(style: &str) -> Option<PackageStyle> {
    match style {
        "deb" => Some(PackageStyle::Deb),
        "rpm" => Some(PackageStyle::Rpm),
        "pkg" => Some(PackageStyle::Pkg),
        _ => None,
    }
}

/// What one package of a feed declares.
#[derive(Debug, Clone)]
pub struct Declared {
    pub package_id: String,
    pub version: String,
    pub patterns: Vec<String>,
}

/// Replace a feed's declarations with those of a newly read index (in the transaction that
/// replaces its package list).
pub async fn replace_hardware(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    feed_id: Uuid,
    style: &str,
    release: Option<&str>,
    rows: &[Declared],
) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM driver_package_hardware WHERE tenant_id = $1 AND feed_id = $2")
        .bind(tenant_id)
        .bind(feed_id)
        .execute(&mut *conn)
        .await?;
    for r in rows.iter().filter(|r| !r.patterns.is_empty()) {
        sqlx::query(
            "INSERT INTO driver_package_hardware (tenant_id, feed_id, package_id, version, patterns, style, release)
             VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
        )
        .bind(tenant_id)
        .bind(feed_id)
        .bind(&r.package_id)
        .bind(&r.version)
        .bind(&r.patterns)
        .bind(style)
        .bind(release)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// A driver package that may serve hardware of one platform: declared by its feed, or linked by
/// hand (then `patterns` are the linked hardware IDs and `version` the feed's newest).
#[derive(Debug, Clone, Serialize, FromRow, PartialEq)]
pub struct Offer {
    pub feed_id: Uuid,
    pub feed_name: String,
    pub package_id: String,
    pub version: String,
    pub style: String,
    pub release: Option<String>,
    pub patterns: Vec<String>,
    /// Linked by hand rather than declared by the package.
    pub linked: bool,
}

/// Every offer for `platform`, declared and linked. A linked package whose feed no longer lists
/// it has no version and is left out.
pub async fn offers(pool: &PgPool, tenant_id: Uuid, platform: &str) -> sqlx::Result<Vec<Offer>> {
    let styles: Vec<&str> = match platform {
        "linux" => vec!["deb", "rpm"],
        "freebsd" => vec!["pkg"],
        _ => return Ok(vec![]),
    };
    sqlx::query_as(
        "SELECT h.feed_id, f.name AS feed_name, h.package_id, h.version, h.style, h.release,
                h.patterns, false AS linked
           FROM driver_package_hardware h JOIN app_feeds f ON f.id = h.feed_id AND f.tenant_id = h.tenant_id
          WHERE h.tenant_id = $1 AND h.style = ANY($2) AND f.enabled
         UNION ALL
         SELECT l.feed_id, f.name, l.package_id, p.version, l.style, l.release,
                array_agg(l.hardware_id ORDER BY l.hardware_id), true
           FROM driver_package_links l
           JOIN app_feeds f ON f.id = l.feed_id AND f.tenant_id = l.tenant_id
           JOIN feed_packages p ON p.tenant_id = l.tenant_id AND p.feed_id = l.feed_id
                AND p.package_id = l.package_id
          WHERE l.tenant_id = $1 AND l.platform = $3 AND f.enabled
          GROUP BY l.feed_id, f.name, l.package_id, p.version, l.style, l.release
         ORDER BY package_id, feed_name",
    )
    .bind(tenant_id)
    .bind(&styles)
    .bind(platform)
    .fetch_all(pool)
    .await
}

/// A device of the platform with what it reported, and the release its packages are for.
#[derive(Debug, Clone)]
pub struct FleetDevice {
    pub hardware: DeviceHardware,
    /// `deb`, `rpm` or `pkg`, from the platform and the release.
    pub style: Option<String>,
    pub release: Option<String>,
}

/// Every non-retired device of `platform` that reports `pnp_devices` (optionally only in
/// `groups`). Never another platform's devices.
pub async fn fleet(
    pool: &PgPool,
    tenant_id: Uuid,
    platform: &str,
    groups: Option<&[Uuid]>,
) -> sqlx::Result<Vec<FleetDevice>> {
    if !matches!(platform, "linux" | "freebsd") {
        return Ok(vec![]);
    }
    #[allow(clippy::type_complexity)]
    let rows: Vec<(Uuid, Option<Uuid>, Value, Option<Value>, Option<Value>)> =
        sqlx::query_as(&format!(
            "SELECT d.id, d.device_group_id, i.data,
                (SELECT h.data FROM device_inventory h WHERE h.device_id = d.id AND h.section = 'hardware'),
                (SELECT o.data FROM device_inventory o WHERE o.device_id = d.id AND o.section = 'os')
           FROM devices d JOIN device_inventory i ON i.device_id = d.id AND i.section = '{SECTION}'
          WHERE d.tenant_id = $1 AND d.status <> 'retired' AND d.platform = $2
            AND ($3::uuid[] IS NULL OR d.device_group_id = ANY($3))"
        ))
        .bind(tenant_id)
        .bind(platform)
        .bind(groups)
        .fetch_all(pool)
        .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(device_id, group, data, hw, os)| {
            let p: PnpDevices = serde_json::from_value(data).ok()?;
            let s = |k: &str| hw.as_ref().and_then(|h| h[k].as_str()).map(str::to_string);
            let (style, release) = release_of(platform, os.as_ref());
            Some(FleetDevice {
                hardware: DeviceHardware {
                    device_id,
                    device_group_id: group,
                    manufacturer: s("manufacturer"),
                    arch: s("arch"),
                    devices: p.devices,
                },
                style,
                release,
            })
        })
        .collect())
}

/// A device's package style and release from its `os` section, as package sets read it.
fn release_of(platform: &str, os: Option<&Value>) -> (Option<String>, Option<String>) {
    if platform == "freebsd" {
        return (Some("pkg".into()), None);
    }
    let Some(os) = os else {
        return (None, None);
    };
    let told = os["releases"]
        .as_array()
        .and_then(|a| a.last()?.as_str().map(str::to_string));
    let release = told.or_else(|| {
        mdm_core::linux_pkg::release_of(os["distribution"].as_str()?, os["os_version"].as_str()?)
    });
    let style = release.as_deref().map(|r| {
        match mdm_core::linux_pkg::style_of_release(r) {
            mdm_core::linux_pkg::Style::Deb => "deb",
            mdm_core::linux_pkg::Style::Rpm => "rpm",
            mdm_core::linux_pkg::Style::Apk => "apk",
        }
        .to_string()
    });
    (style, release)
}

/// Whether a device may take the offer at all: the same package style, and the offer's release
/// unless the feed doesn't say which it is for.
pub fn suits(offer: &Offer, d: &FleetDevice) -> bool {
    d.style.as_deref() == Some(offer.style.as_str())
        && (offer.release.is_none() || offer.release == d.release)
}

/// The version of the offer's package a reported device uses, when its driver comes from it.
fn installed<'a>(offer: &Offer, x: &'a PnpDevice) -> Option<&'a str> {
    let d = x.driver.as_ref()?;
    (d.package.as_deref() == Some(offer.package_id.as_str()))
        .then_some(d.version.as_deref())
        .flatten()
}

/// The devices of the fleet the offer is an update for.
pub fn devices_needing(fleet: &[FleetDevice], offer: &Offer) -> Vec<Uuid> {
    let Some(style) = package_style(&offer.style) else {
        return vec![];
    };
    fleet
        .iter()
        .filter(|d| suits(offer, d))
        .filter(|d| {
            d.hardware.devices.iter().any(|x| {
                is_package_update_for(
                    x,
                    &offer.patterns,
                    style,
                    &offer.version,
                    installed(offer, x),
                )
            })
        })
        .map(|d| d.hardware.device_id)
        .collect()
}

/// How many devices have the hardware at all, whatever they run: the rule "only where it is in
/// use" (an offer no device fits is not shown).
pub fn devices_with_hardware(fleet: &[FleetDevice], offer: &Offer) -> usize {
    fleet
        .iter()
        .filter(|d| suits(offer, d))
        .filter(|d| {
            d.hardware
                .devices
                .iter()
                .any(|x| mdm_core::drivers::match_rank(x, &offer.patterns).is_some())
        })
        .count()
}

/// The offers some device of the fleet has hardware for.
pub fn offers_in_use(fleet: &[FleetDevice], offers: Vec<Offer>) -> Vec<Offer> {
    offers
        .into_iter()
        .filter(|o| devices_with_hardware(fleet, o) > 0)
        .collect()
}

/// Devices that keep a working driver from elsewhere which the offer would otherwise update.
pub fn devices_with_own_driver(fleet: &[FleetDevice], offer: &Offer) -> usize {
    let Some(style) = package_style(&offer.style) else {
        return 0;
    };
    fleet
        .iter()
        .filter(|d| suits(offer, d))
        .filter(|d| {
            d.hardware.devices.iter().any(|x| {
                mdm_core::drivers::keeps_own_package_driver(
                    x,
                    &offer.patterns,
                    style,
                    &offer.version,
                    installed(offer, x),
                )
            })
        })
        .count()
}

// ---- approvals ----

/// The approval item ID of a driver package version (`update_approvals.item_kind` = `driver`):
/// `pkg:<feed>:<package>:<version>`, which never looks like a catalog update ID.
pub fn item_id(feed_id: Uuid, package_id: &str, version: &str) -> String {
    format!("pkg:{feed_id}:{package_id}:{version}")
}

/// The parts of [`item_id`]; `None` for a catalog driver's ID.
pub fn parse_item_id(id: &str) -> Option<(Uuid, String, String)> {
    let rest = id.strip_prefix("pkg:")?;
    let (feed, rest) = rest.split_once(':')?;
    let (package, version) = rest.split_once(':')?;
    Some((feed.parse().ok()?, package.to_string(), version.to_string()))
}

/// Whether the package's modules are marked as signed for Secure Boot.
pub async fn signed_for_secure_boot(
    pool: &PgPool,
    tenant_id: Uuid,
    feed_id: Uuid,
    package_id: &str,
) -> sqlx::Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT signed_for_secure_boot FROM driver_package_options
          WHERE tenant_id = $1 AND feed_id = $2 AND package_id = $3",
    )
    .bind(tenant_id)
    .bind(feed_id)
    .bind(package_id)
    .fetch_optional(pool)
    .await?
    .unwrap_or(false))
}

pub async fn set_signed_for_secure_boot(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    feed_id: Uuid,
    package_id: &str,
    signed: bool,
    actor: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO driver_package_options (tenant_id, feed_id, package_id, signed_for_secure_boot, updated_by)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (tenant_id, feed_id, package_id) DO UPDATE
            SET signed_for_secure_boot = EXCLUDED.signed_for_secure_boot,
                updated_by = EXCLUDED.updated_by, updated_at = now()",
    )
    .bind(tenant_id)
    .bind(feed_id)
    .bind(package_id)
    .bind(signed)
    .bind(actor)
    .execute(conn)
    .await?;
    Ok(())
}

/// The converted package of a tracked feed package at `version` (staging's
/// `desktop.applications` value with the content-store file), once staging has it.
pub async fn converted(
    pool: &PgPool,
    tenant_id: Uuid,
    feed_id: Uuid,
    package_id: &str,
    version: &str,
) -> sqlx::Result<Option<(Uuid, Value)>> {
    sqlx::query_as(
        "SELECT s.id, v.setting FROM app_sources s
           JOIN app_upstream_versions v ON v.tenant_id = s.tenant_id AND v.source_id = s.id
          WHERE s.tenant_id = $1 AND s.feed_id = $2 AND s.package_id = $3 AND v.version = $4
            AND v.setting IS NOT NULL AND v.sha256 IS NOT NULL
          ORDER BY s.created_at LIMIT 1",
    )
    .bind(tenant_id)
    .bind(feed_id)
    .bind(package_id)
    .bind(version)
    .fetch_optional(pool)
    .await
}

/// The tracked app of a feed package, if any.
pub async fn tracked_source(
    pool: &PgPool,
    tenant_id: Uuid,
    feed_id: Uuid,
    package_id: &str,
) -> sqlx::Result<Option<Uuid>> {
    sqlx::query_scalar(
        "SELECT id FROM app_sources WHERE tenant_id = $1 AND feed_id = $2 AND package_id = $3
          ORDER BY created_at LIMIT 1",
    )
    .bind(tenant_id)
    .bind(feed_id)
    .bind(package_id)
    .fetch_optional(pool)
    .await
}

// ---- links made by hand ----

#[derive(Debug, Clone, Serialize, FromRow, PartialEq)]
pub struct Link {
    pub id: Uuid,
    pub platform: String,
    pub feed_id: Uuid,
    pub package_id: String,
    pub hardware_id: String,
    pub style: String,
    pub release: Option<String>,
    pub created_by: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

const LINK_COLS: &str =
    "id, platform, feed_id, package_id, hardware_id, style, release, created_by, created_at";

pub async fn links(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Link>> {
    sqlx::query_as(&format!(
        "SELECT {LINK_COLS} FROM driver_package_links WHERE tenant_id = $1 ORDER BY created_at, id"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// What a new link names.
#[derive(Debug, Clone)]
pub struct NewLink<'a> {
    pub platform: &'a str,
    pub feed_id: Uuid,
    pub package_id: &'a str,
    pub hardware_id: &'a str,
    pub style: &'a str,
    pub release: Option<&'a str>,
}

/// `None` when the same link exists already.
pub async fn add_link(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    l: &NewLink<'_>,
    actor: &str,
) -> sqlx::Result<Option<Link>> {
    sqlx::query_as(&format!(
        "INSERT INTO driver_package_links (tenant_id, platform, feed_id, package_id, hardware_id, style, release, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING RETURNING {LINK_COLS}"
    ))
    .bind(tenant_id)
    .bind(l.platform)
    .bind(l.feed_id)
    .bind(l.package_id)
    .bind(l.hardware_id)
    .bind(l.style)
    .bind(l.release)
    .bind(actor)
    .fetch_optional(conn)
    .await
}

pub async fn remove_link(conn: &mut PgConnection, tenant_id: Uuid, id: Uuid) -> sqlx::Result<bool> {
    let r = sqlx::query("DELETE FROM driver_package_links WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_id)
        .bind(id)
        .execute(conn)
        .await?;
    Ok(r.rows_affected() == 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mdm_core::drivers::{DriverInUse, DriverOrigin};

    fn device(style: &str, release: &str, alias: &str, drv: Option<DriverInUse>) -> FleetDevice {
        FleetDevice {
            hardware: DeviceHardware {
                device_id: Uuid::new_v4(),
                device_group_id: None,
                manufacturer: None,
                arch: None,
                devices: vec![PnpDevice {
                    instance_id: "pci/0000:01:00.0".into(),
                    hardware_ids: vec![alias.into()],
                    driver: drv,
                    ..Default::default()
                }],
            },
            style: Some(style.into()),
            release: Some(release.into()),
        }
    }

    fn offer(style: &str, release: Option<&str>) -> Offer {
        Offer {
            feed_id: Uuid::nil(),
            feed_name: "x".into(),
            package_id: "kmod-r8125".into(),
            version: "9.014.01-1.el10_0".into(),
            style: style.into(),
            release: release.map(Into::into),
            patterns: vec!["pci:v000010ECd00008125sv*sd*bc*sc*i*".into()],
            linked: false,
        }
    }

    #[test]
    fn only_where_the_hardware_is_in_use() {
        let nic = "pci:v000010ECd00008125sv00001043sd000087D7bc02sc00i00";
        let other = "pci:v00008086d000015BBsv00008086sd00000000bc02sc00i00";
        let fleet = vec![
            device("rpm", "el10", nic, None),
            device("rpm", "el10", other, None),
            // The same chip on Ubuntu never takes the rpm.
            device("deb", "ubuntu-24.04", nic, None),
            // Nor on Rocky 9 when the feed is for Rocky 10.
            device("rpm", "el9", nic, None),
        ];
        let o = offer("rpm", Some("el10"));
        assert_eq!(devices_with_hardware(&fleet, &o), 1);
        assert_eq!(
            devices_needing(&fleet, &o),
            vec![fleet[0].hardware.device_id]
        );
        // A feed that doesn't say its release goes to every release of its style.
        assert_eq!(devices_with_hardware(&fleet, &offer("rpm", None)), 2);
        assert_eq!(offers_in_use(&fleet, vec![o.clone()]).len(), 1);
        assert!(offers_in_use(&fleet[1..2], vec![o]).is_empty());
    }

    #[test]
    fn installed_and_own_drivers() {
        let nic = "pci:v000010ECd00008125sv00001043sd000087D7bc02sc00i00";
        let ours = DriverInUse {
            module: Some("r8125".into()),
            package: Some("kmod-r8125".into()),
            version: Some("9.014.01-1.el10_0".into()),
            origin: Some(DriverOrigin::Mydm),
            ..Default::default()
        };
        let fleet = vec![device("rpm", "el10", nic, Some(ours.clone()))];
        let o = offer("rpm", Some("el10"));
        assert!(devices_needing(&fleet, &o).is_empty(), "installed already");
        let mut newer = o.clone();
        newer.version = "9.015.00-1.el10_0".into();
        assert_eq!(devices_needing(&fleet, &newer).len(), 1);
        // The maker's own build stays.
        let theirs = DriverInUse {
            package: None,
            origin: Some(DriverOrigin::Other),
            ..ours
        };
        let fleet = vec![device("rpm", "el10", nic, Some(theirs))];
        assert!(devices_needing(&fleet, &newer).is_empty());
        assert_eq!(devices_with_own_driver(&fleet, &newer), 1);
    }

    #[test]
    fn item_ids() {
        let f = Uuid::from_u128(7);
        let id = item_id(f, "kmod-r8125", "1:9.015.00-1.el10_0");
        assert_eq!(
            parse_item_id(&id),
            Some((f, "kmod-r8125".into(), "1:9.015.00-1.el10_0".into()))
        );
        assert_eq!(parse_item_id("11111111-aaaa-4bbb-8ccc-000000000001"), None);
    }

    #[test]
    fn device_releases() {
        let os = serde_json::json!({"distribution": "ubuntu", "os_version": "24.04"});
        let (s, r) = release_of("linux", Some(&os));
        assert_eq!(s.as_deref(), Some("deb"));
        assert!(r.is_some());
        assert_eq!(release_of("freebsd", None).0.as_deref(), Some("pkg"));
        assert_eq!(release_of("linux", None), (None, None));
    }
}
