// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Firmware of Linux devices (docs/design/linux-firmware-updates-fwupd.md): the parts the fleet
//! reports (`firmware_lookups`), the releases of the Linux Vendor Firmware Service for them with
//! their file once approved (`firmware_releases`), and the state of its list
//! (`firmware_catalog_status`). Approvals are in `update_approvals`, item kind [`KIND`].
//!
//! A device that doesn't report the section, or whose fwupd didn't answer, is "not reported",
//! never "up to date" (AGENTS.md rule 5).

use chrono::{DateTime, NaiveDate, Utc};
use mdm_core::fwupd::{Action, Device, Item, Section, SECTION};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use std::collections::BTreeSet;
use uuid::Uuid;

/// `update_approvals.item_kind`.
pub const KIND: &str = "firmware";

/// A firmware release in the console's list.
#[derive(Debug, Clone, Serialize, FromRow, PartialEq)]
pub struct Release {
    pub release_id: String,
    pub component_id: String,
    pub name: String,
    pub vendor: Option<String>,
    pub guids: Vec<String>,
    /// Other parts the PC must have.
    pub needs_guids: Vec<String>,
    pub version: String,
    pub version_format: String,
    pub protocol: Option<String>,
    /// What the maker says: `low`, `medium`, `high` or `critical`.
    pub urgency: Option<String>,
    pub released_at: Option<DateTime<Utc>>,
    pub notes: Option<String>,
    /// CVEs and other issues it fixes.
    pub issues: Vec<String>,
    /// What fwupd asks for before it installs it.
    pub requires: Vec<String>,
    pub url: Option<String>,
    /// The file's SHA-256 as the signed list gives it.
    pub cab_digest: String,
    pub size: i64,
    /// `lvfs`, or `upload` for a file an admin added.
    pub source: String,
    /// Whether the maker's list still has it.
    pub listed: bool,
    pub first_seen: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// The kept file.
    pub file_sha256: Option<String>,
    pub fetched_at: Option<DateTime<Utc>>,
    pub fetch_error: Option<String>,
}

const COLS: &str = "release_id, component_id, name, vendor, guids, needs_guids, version, version_format, protocol, urgency, released_at, notes, issues, requires, url, cab_digest, size, source, listed, first_seen, updated_at, file_sha256, fetched_at, fetch_error";

impl Release {
    /// The release as an entry of the setting.
    pub fn item(&self, action: Action, from_versions: Vec<String>, approval: Option<Uuid>) -> Item {
        Item {
            release_id: self.release_id.clone(),
            name: Some(self.name.clone()),
            vendor: self.vendor.clone(),
            guids: self.guids.clone(),
            needs_guids: self.needs_guids.clone(),
            version: self.version.clone(),
            version_format: self.version_format.clone(),
            from_versions,
            action,
            sha256: self.cab_digest.clone(),
            size: self.size.max(0) as u64,
            approval: approval.map(|a| a.to_string()),
        }
    }
}

/// What a new release holds.
#[derive(Debug, Clone, Default)]
pub struct NewRelease {
    pub release_id: String,
    pub component_id: String,
    pub name: String,
    pub vendor: Option<String>,
    pub guids: Vec<String>,
    /// Other parts the PC must have.
    pub needs_guids: Vec<String>,
    pub version: String,
    pub version_format: String,
    pub protocol: Option<String>,
    pub urgency: Option<String>,
    pub released_at: Option<DateTime<Utc>>,
    pub notes: Option<String>,
    pub issues: Vec<String>,
    pub requires: Vec<String>,
    pub url: Option<String>,
    pub cab_digest: String,
    pub size: i64,
}

/// A device's reported firmware.
#[derive(Debug, Clone)]
pub struct DeviceFirmware {
    pub device_id: Uuid,
    pub hostname: Option<String>,
    pub device_group_id: Option<Uuid>,
    pub devices: Vec<Device>,
}

/// Every non-retired Linux device whose fwupd answered, optionally only in `groups`.
pub async fn fleet(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
) -> sqlx::Result<Vec<DeviceFirmware>> {
    let rows: Vec<(Uuid, Option<String>, Option<Uuid>, Value)> = sqlx::query_as(&format!(
        "SELECT d.id, d.hostname, d.device_group_id, i.data
           FROM devices d JOIN device_inventory i ON i.device_id = d.id AND i.section = '{SECTION}'
          WHERE d.tenant_id = $1 AND d.status <> 'retired' AND d.platform = 'linux'
            AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))"
    ))
    .bind(tenant_id)
    .bind(groups)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(device_id, hostname, device_group_id, data)| {
            let s: Section = serde_json::from_value(data).ok()?;
            s.answered.then_some(DeviceFirmware {
                device_id,
                hostname,
                device_group_id,
                devices: s.devices,
            })
        })
        .collect())
}

/// The GUIDs of parts fwupd can update.
pub fn guids(fleet: &[DeviceFirmware]) -> Vec<String> {
    fleet
        .iter()
        .flat_map(|d| &d.devices)
        .filter(|d| d.updatable)
        .flat_map(|d| &d.guids)
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

pub async fn add_lookups(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    guids: &[String],
) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "INSERT INTO firmware_lookups (tenant_id, guid)
         SELECT $1, g FROM unnest($2::text[]) g ON CONFLICT DO NOTHING",
    )
    .bind(tenant_id)
    .bind(guids)
    .execute(conn)
    .await?
    .rows_affected())
}

pub async fn lookups(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<String>> {
    sqlx::query_scalar("SELECT guid FROM firmware_lookups WHERE tenant_id = $1 ORDER BY guid")
        .bind(tenant_id)
        .fetch_all(pool)
        .await
}

/// Store or refresh a release (its kept file stays). The same ID with another
/// file, which can't happen unless two hashes start alike, changes nothing.
pub async fn upsert(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    r: &NewRelease,
    source: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO firmware_releases (tenant_id, release_id, component_id, name, vendor, guids,
                version, version_format, protocol, urgency, released_at, notes, issues, requires,
                url, cab_digest, size, source, needs_guids)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
         ON CONFLICT (tenant_id, release_id) DO UPDATE SET
            name = EXCLUDED.name, vendor = EXCLUDED.vendor, guids = EXCLUDED.guids,
            needs_guids = EXCLUDED.needs_guids,
            urgency = EXCLUDED.urgency, released_at = EXCLUDED.released_at,
            notes = EXCLUDED.notes, issues = EXCLUDED.issues, requires = EXCLUDED.requires,
            url = coalesce(EXCLUDED.url, firmware_releases.url), listed = true, updated_at = now()
          WHERE firmware_releases.cab_digest = EXCLUDED.cab_digest",
    )
    .bind(tenant_id)
    .bind(&r.release_id)
    .bind(&r.component_id)
    .bind(&r.name)
    .bind(&r.vendor)
    .bind(&r.guids)
    .bind(&r.version)
    .bind(&r.version_format)
    .bind(&r.protocol)
    .bind(&r.urgency)
    .bind(r.released_at)
    .bind(&r.notes)
    .bind(&r.issues)
    .bind(&r.requires)
    .bind(&r.url)
    .bind(&r.cab_digest)
    .bind(r.size)
    .bind(source)
    .bind(&r.needs_guids)
    .execute(conn)
    .await?;
    Ok(())
}

/// After a whole list was read: releases it no longer has. Those nobody approved and whose file
/// isn't kept go; the others are marked.
pub async fn unlist(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    listed: &[String],
) -> sqlx::Result<()> {
    sqlx::query(
        "DELETE FROM firmware_releases r WHERE r.tenant_id = $1 AND r.source = 'lvfs'
            AND NOT (r.release_id = ANY($2)) AND r.file_sha256 IS NULL
            AND NOT EXISTS (SELECT 1 FROM update_approvals a WHERE a.tenant_id = r.tenant_id
                             AND a.item_kind = 'firmware' AND a.item_id = r.release_id)",
    )
    .bind(tenant_id)
    .bind(listed)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE firmware_releases SET listed = false
          WHERE tenant_id = $1 AND source = 'lvfs' AND listed AND NOT (release_id = ANY($2))",
    )
    .bind(tenant_id)
    .bind(listed)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn list(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Release>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM firmware_releases WHERE tenant_id = $1
          ORDER BY name, component_id, released_at DESC NULLS LAST, release_id"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn get(pool: &PgPool, tenant_id: Uuid, id: &str) -> sqlx::Result<Option<Release>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM firmware_releases WHERE tenant_id = $1 AND release_id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// Releases with an active approval and no kept file: staging's fetch list.
pub async fn to_fetch(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Release>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM firmware_releases r WHERE r.tenant_id = $1 AND r.file_sha256 IS NULL
            AND r.url IS NOT NULL
            AND EXISTS (SELECT 1 FROM update_approvals a WHERE a.tenant_id = r.tenant_id
                         AND a.item_kind = 'firmware' AND a.item_id = r.release_id
                         AND a.revoked_at IS NULL)
          ORDER BY r.release_id"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Bytes of kept firmware files still approved for some group; they share the drivers' limit.
pub async fn cache_bytes(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<i64> {
    let v: Option<i64> = sqlx::query_scalar(
        "SELECT sum(r.size)::bigint FROM firmware_releases r
          WHERE r.tenant_id = $1 AND r.file_sha256 IS NOT NULL
            AND EXISTS (SELECT 1 FROM update_approvals a WHERE a.tenant_id = r.tenant_id
                         AND a.item_kind = 'firmware' AND a.item_id = r.release_id
                         AND a.revoked_at IS NULL)",
    )
    .bind(tenant_id)
    .fetch_one(pool)
    .await?;
    Ok(v.unwrap_or(0))
}

pub async fn set_file(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: &str,
    sha256: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE firmware_releases SET file_sha256 = $3, fetched_at = now(), fetch_error = NULL
          WHERE tenant_id = $1 AND release_id = $2 AND cab_digest = $3",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(sha256)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn set_fetch_error(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: &str,
    error: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE firmware_releases SET fetch_error = left($3, 500)
          WHERE tenant_id = $1 AND release_id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(error)
    .execute(conn)
    .await?;
    Ok(())
}

/// A kept file no group needs any more, fetched before the cleanup's grace period. Uploaded files
/// stay: they can't be downloaded again.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Unneeded {
    pub release_id: String,
    pub name: String,
    pub version: String,
    pub file_sha256: String,
    pub size: i64,
}

pub async fn unneeded_files(
    pool: &PgPool,
    tenant_id: Uuid,
    before: DateTime<Utc>,
) -> sqlx::Result<Vec<Unneeded>> {
    sqlx::query_as(
        "SELECT release_id, name, version, file_sha256, size FROM firmware_releases r
          WHERE r.tenant_id = $1 AND r.file_sha256 IS NOT NULL AND r.fetched_at < $2
            AND r.source = 'lvfs'
            AND NOT EXISTS (SELECT 1 FROM update_approvals a WHERE a.tenant_id = r.tenant_id
                             AND a.item_kind = 'firmware' AND a.item_id = r.release_id
                             AND a.revoked_at IS NULL)
          ORDER BY release_id",
    )
    .bind(tenant_id)
    .bind(before)
    .fetch_all(pool)
    .await
}

/// Forget a kept file; `false` when it was approved again meanwhile.
pub async fn release_file(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: &str,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE firmware_releases r SET file_sha256 = NULL, fetched_at = NULL, fetch_error = NULL
          WHERE r.tenant_id = $1 AND r.release_id = $2 AND r.source = 'lvfs'
            AND NOT EXISTS (SELECT 1 FROM update_approvals a WHERE a.tenant_id = r.tenant_id
                             AND a.item_kind = 'firmware' AND a.item_id = r.release_id
                             AND a.revoked_at IS NULL)",
    )
    .bind(tenant_id)
    .bind(id)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// `update_approvals::put` for a `downgrade`, with the versions it goes back from. Returns the new
/// row and the ID of the one it replaces.
pub async fn put_downgrade(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    a: &crate::update_approvals::NewApproval<'_>,
    from_versions: &[String],
    actor: &str,
) -> sqlx::Result<(crate::update_approvals::Approval, Option<Uuid>)> {
    let old = crate::update_approvals::revoke_active(
        conn,
        tenant_id,
        a.item_kind,
        a.item_id,
        a.group_id,
        actor,
    )
    .await?;
    let row = sqlx::query_as(
        "INSERT INTO update_approvals (id, tenant_id, item_kind, item_id, group_id, action, route,
                approved_by, rule, from_versions)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         RETURNING id, item_kind, item_id, group_id, action, route, deadline, approved_by,
                approved_at, rule, revoked_by, revoked_at",
    )
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(a.item_kind)
    .bind(a.item_id)
    .bind(a.group_id)
    .bind(a.action)
    .bind(a.route)
    .bind(actor)
    .bind(a.rule)
    .bind(from_versions)
    .fetch_one(conn)
    .await?;
    Ok((row, old.map(|o| o.id)))
}

/// `from_versions` of approvals, by approval ID.
pub async fn from_versions(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    approvals: &[Uuid],
) -> sqlx::Result<std::collections::HashMap<Uuid, Vec<String>>> {
    let rows: Vec<(Uuid, Vec<String>)> = sqlx::query_as(
        "SELECT id, from_versions FROM update_approvals
          WHERE tenant_id = $1 AND id = ANY($2) AND from_versions IS NOT NULL",
    )
    .bind(tenant_id)
    .bind(approvals)
    .fetch_all(conn)
    .await?;
    Ok(rows.into_iter().collect())
}

/// Two approvals that would send a device back and forth: one goes back from the version the
/// other installs, on the same part.
pub fn opposed(a: &Item, b: &Item) -> bool {
    let back = |x: &Item, y: &Item| {
        x.action == Action::Downgrade
            && y.action != Action::Downgrade
            && x.from_versions
                .iter()
                .any(|v| mdm_core::fwupd::compare(v, &y.version, &x.version_format).is_eq())
    };
    a.guids.iter().any(|g| b.guids.contains(g)) && (back(a, b) || back(b, a))
}

/// What the console shows about the list.
#[derive(Debug, Clone, Default, Serialize, FromRow, PartialEq)]
pub struct CatalogStatus {
    pub checked_at: Option<DateTime<Utc>>,
    /// When it was last read and its signature held.
    pub ok_at: Option<DateTime<Utc>>,
    pub newest_release_at: Option<DateTime<Utc>>,
    /// Device kinds in the whole list.
    pub components: i32,
    pub signer: Option<String>,
    pub error: Option<String>,
}

pub async fn status(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<CatalogStatus> {
    Ok(sqlx::query_as(
        "SELECT checked_at, ok_at, newest_release_at, components, signer, error
           FROM firmware_catalog_status WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_optional(pool)
    .await?
    .unwrap_or_default())
}

pub async fn set_ok(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    now: DateTime<Utc>,
    newest: Option<DateTime<Utc>>,
    components: i32,
    signer: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO firmware_catalog_status (tenant_id, checked_at, ok_at, newest_release_at, components, signer)
         VALUES ($1, $2, $2, $3, $4, $5)
         ON CONFLICT (tenant_id) DO UPDATE SET checked_at = $2, ok_at = $2, newest_release_at = $3,
            components = $4, signer = $5, error = NULL",
    )
    .bind(tenant_id)
    .bind(now)
    .bind(newest)
    .bind(components)
    .bind(signer)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn set_error(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    now: DateTime<Utc>,
    error: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO firmware_catalog_status (tenant_id, checked_at, error)
         VALUES ($1, $2, left($3, 500))
         ON CONFLICT (tenant_id) DO UPDATE SET checked_at = $2, error = left($3, 500)",
    )
    .bind(tenant_id)
    .bind(now)
    .bind(error)
    .execute(conn)
    .await?;
    Ok(())
}

/// Read the list at the next round, whenever it was read last.
pub async fn list_again(conn: &mut PgConnection, tenant_id: Uuid) -> sqlx::Result<()> {
    sqlx::query("UPDATE firmware_catalog_status SET checked_at = NULL WHERE tenant_id = $1")
        .bind(tenant_id)
        .execute(conn)
        .await?;
    Ok(())
}

/// Count one download of `day`; `false` once `max` were made.
pub async fn take_download(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    day: NaiveDate,
    max: i32,
) -> sqlx::Result<bool> {
    let n: i32 = sqlx::query_scalar(
        "INSERT INTO firmware_catalog_status AS s (tenant_id, downloads_day, downloads)
         VALUES ($1, $2, 1)
         ON CONFLICT (tenant_id) DO UPDATE SET downloads_day = $2,
            downloads = CASE WHEN s.downloads_day = $2 THEN s.downloads + 1 ELSE 1 END
         RETURNING downloads",
    )
    .bind(tenant_id)
    .bind(day)
    .fetch_one(conn)
    .await?;
    Ok(n <= max)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(version: &str, action: Action, from: &[&str], guid: &str) -> Item {
        Item {
            release_id: version.into(),
            name: None,
            vendor: None,
            guids: vec![guid.into()],
            needs_guids: vec![],
            version: version.into(),
            version_format: "triplet".into(),
            from_versions: from.iter().map(|s| s.to_string()).collect(),
            action,
            sha256: String::new(),
            size: 1,
            approval: None,
        }
    }

    #[test]
    fn going_back_from_what_another_approval_installs_is_refused() {
        let back = item("1.2.3", Action::Downgrade, &["1.2.4"], "a");
        assert!(opposed(&back, &item("1.2.4", Action::Install, &[], "a")));
        assert!(opposed(&item("1.2.4", Action::Optional, &[], "a"), &back));
        assert!(!opposed(&back, &item("1.2.5", Action::Install, &[], "a")));
        assert!(!opposed(&back, &item("1.2.4", Action::Install, &[], "b")));
    }
}
