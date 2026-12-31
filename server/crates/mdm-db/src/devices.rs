// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Device registry.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Device {
    pub id: Uuid,
    pub platform: String,
    pub status: String,
    /// The name shown: the one an admin chose, else the host name the device reports
    /// (docs/design/device-names.md). A machine name is `reported_hostname`.
    pub hostname: Option<String>,
    /// The host name the device reports.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reported_hostname: Option<String>,
    /// The name an admin chose; absent while the reported one is shown.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_name: Option<String>,
    pub serial: Option<String>,
    /// Where `serial` comes from when the firmware has no system serial number: `baseboard` or
    /// `system_uuid` (contract §44.7); absent for the system serial number.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial_source: Option<String>,
    pub os_version: Option<String>,
    pub agent_version: Option<String>,
    pub device_group_id: Option<Uuid>,
    pub enrollment_token_id: Option<Uuid>,
    pub enrollment_detected: Option<serde_json::Value>,
    pub enrolled_at: DateTime<Utc>,
    pub last_seen: Option<DateTime<Utc>>,
    pub management_mode: Option<String>,
    pub merged_policy_sha256: Option<String>,
    pub compliance: Option<String>,
    pub last_report_at: Option<DateTime<Utc>>,
    pub asset_tag: Option<String>,
    pub asset_tag_source: Option<String>,
    pub imeis: Vec<String>,
    /// The device user this device is assigned to (PLAN.md, Device users); `None` = nobody yet.
    pub primary_user_id: Option<Uuid>,
    /// That user's display name, or username when it has none.
    pub primary_user_name: Option<String>,
    /// Work apps turned off since then, as the phone's personal side said
    /// (docs/design/android-work-profile-follow-ups.md, part 1); absent while on or not told.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub work_off_since: Option<DateTime<Utc>>,
    /// A personal phone silent long enough to show "Work profile likely removed" (part 3).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub work_profile_likely_removed_at: Option<DateTime<Utc>>,
}

const COLS: &str =
    "id, platform, status, hostname, reported_hostname, custom_name, serial, serial_source, os_version, agent_version, device_group_id, enrollment_token_id, enrollment_detected, enrolled_at, last_seen, management_mode, merged_policy_sha256, compliance, last_report_at, asset_tag, asset_tag_source, imeis, primary_user_id, work_off_since, work_profile_likely_removed_at,
     (SELECT COALESCE(NULLIF(u.display_name, ''), u.username) FROM end_users u WHERE u.id = devices.primary_user_id) AS primary_user_name";

pub struct NewDevice<'a> {
    pub tenant_id: Uuid,
    pub platform: &'a str,
    pub hostname: Option<&'a str>,
    pub serial: Option<&'a str>,
    pub serial_source: Option<&'a str>,
    pub os_version: Option<&'a str>,
    pub agent_version: Option<&'a str>,
    pub device_group_id: Option<Uuid>,
    pub enrollment_token_id: Uuid,
    pub credential_hash: &'a str,
    pub enrollment_detected: Option<serde_json::Value>,
}

pub async fn insert(conn: &mut PgConnection, d: &NewDevice<'_>) -> sqlx::Result<Device> {
    sqlx::query_as(&format!(
        "INSERT INTO devices
           (id, tenant_id, platform, status, hostname, serial, os_version, agent_version,
            device_group_id, enrollment_token_id, credential_hash, enrollment_detected, serial_source,
            last_seen, reported_hostname)
         VALUES ($1, $2, $3, 'active', $4, $5, $6, $7, $8, $9, $10, $11, $12, now(), $4)
         RETURNING {COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(d.tenant_id)
    .bind(d.platform)
    .bind(d.hostname)
    .bind(d.serial)
    .bind(d.os_version)
    .bind(d.agent_version)
    .bind(d.device_group_id)
    .bind(d.enrollment_token_id)
    .bind(d.credential_hash)
    .bind(&d.enrollment_detected)
    .bind(d.serial_source)
    .fetch_one(conn)
    .await
}

#[derive(Debug, Default)]
pub struct DeviceFilter<'a> {
    pub platform: Option<&'a str>,
    pub status: Option<&'a str>,
    pub device_group_id: Option<Uuid>,
    /// Cursor: return devices after this id (ids are UUIDv7, so this is enrollment order).
    pub after: Option<Uuid>,
    pub limit: i64,
    /// Rows to skip after the cursor (numbered pages).
    pub offset: i64,
    /// Leave out retired devices (unenrolled, wiped, replaced by a re-enrollment).
    pub hide_retired: bool,
    /// Search: hostname, serial, asset tag or IMEI (case-insensitive substring).
    pub q: Option<&'a str>,
    /// Only devices assigned to this device user.
    pub primary_user_id: Option<Uuid>,
    /// Only devices assigned to nobody.
    pub unassigned: bool,
    /// Only devices whose downloads wait (contract §45.4): held items or a running pause.
    /// Devices that don't report the section never match.
    pub downloads_held: bool,
    /// Only live devices in this state of the home page ([`crate::dashboard::STATE_SQL`]):
    /// `compliant`, `non_compliant`, `pending` or `not_reporting`. Never matches retired ones.
    pub compliance: Option<&'a str>,
    /// Only live devices last seen like this ([`crate::dashboard::seen_sql`]): `recent`,
    /// `not_seen` or `never`, against `not_seen_days`. Never matches retired ones.
    pub seen: Option<&'a str>,
    /// The setting `devices.not_seen_days`, read only with `seen`.
    pub not_seen_days: i32,
    /// Only devices in these groups (the caller's device-group scope); `None`: every device.
    pub groups: Option<&'a [Uuid]>,
    /// Only live Windows, Linux and FreeBSD devices without any compliance profile result
    /// ([`crate::compliance::NO_RESULTS_SQL`]), as the Compliance page counts them.
    pub no_profile_results: bool,
    /// Only live devices counted by this number of the Services tile
    /// ([`crate::services::device_conditions`]): `reporting`, `finding`, `failed`,
    /// `rolled_back` or `pending_reboot`; of Linux with `platform` = `linux`, else of Windows.
    pub services: Option<&'a str>,
    /// Only live devices counted by this number of the security tools coverage
    /// ([`crate::security_tools::device_conditions`]), stale signatures against `stale_cutoff`.
    pub security: Option<&'a str>,
    /// Signatures older than this are stale (the page's `stale_days`), read only with `security`.
    pub stale_cutoff: Option<chrono::DateTime<chrono::Utc>>,
    /// Only live devices asking to come back after their certificate ended
    /// ([`crate::reconnect::WAITING_SQL`]).
    pub reconnect_waiting: bool,
    /// Only live devices whose replacement waits for a second admin
    /// ([`crate::replacements::WAITING_SQL`]).
    pub replacement_waiting: bool,
    /// Only live devices whose last reported merged policy compares like this with
    /// `policy_sha256`: one of [`POLICY_HOLD`], as a group's Effective policy tab counts them.
    pub policy: Option<&'a str>,
    /// The merged policy the devices should hold (`None`: nothing is assigned), read only with
    /// `policy`.
    pub policy_sha256: Option<&'a str>,
    /// Devices that should hold something else than `policy_sha256` (their person's user groups
    /// add policies), and the hash each should hold.
    pub policy_own: (&'a [Uuid], &'a [String]),
    /// Only live devices with this app or product installed, as the page that counts them does.
    pub installed: Installed<'a>,
    /// Only active devices whose agent has this version ([`crate::agent_updates::version_counts`]).
    pub agent_version: Option<&'a str>,
    /// Only live Windows, Linux and FreeBSD devices whose clock is like this
    /// ([`crate::dashboard::clock_sql`]): `off`, `right` or `not_reported`, against
    /// `clock_off_secs`.
    pub clock: Option<&'a str>,
    /// The setting `devices.clock_off_secs`, read only with `clock`.
    pub clock_off_secs: i64,
}

/// An installed app of the device list's filter: what a version with a number of devices on an
/// app's page, in the installed apps or in the security tools opens.
#[derive(Debug, Clone, Copy, Default)]
pub struct Installed<'a> {
    /// The app as devices report it ([`crate::inventory::installed_apps`]).
    pub app_key: Option<&'a str>,
    /// The tracked app that installed apps are linked to.
    pub source_id: Option<Uuid>,
    /// The catalog app, where MyDM installed it ([`crate::inventory::installs_of`]).
    pub app_id: Option<Uuid>,
    /// The security product ([`crate::security_tools::fleet`]).
    pub security_product: Option<&'a str>,
    /// With one of the others: only this version; empty for devices that report none.
    pub version: Option<&'a str>,
}

impl Installed<'_> {
    /// Whether an app or a product is named.
    pub fn is_set(&self) -> bool {
        self.app_key.is_some()
            || self.source_id.is_some()
            || self.app_id.is_some()
            || self.security_product.is_some()
    }
}

/// The name of the app or product a list is filtered by, as devices of these groups (`None`:
/// all) report it, or as the catalog has it. `None` when there is none.
pub async fn installed_name(
    pool: &PgPool,
    tenant_id: Uuid,
    groups: Option<&[Uuid]>,
    platform: Option<&str>,
    f: &Installed<'_>,
) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar(
        "SELECT coalesce(
            (SELECT max(a.name) FROM device_apps a JOIN devices d ON d.id = a.device_id
              WHERE d.tenant_id = $1 AND d.status <> 'retired' AND a.app_key = $4
                AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
                AND ($3::text IS NULL OR d.platform = $3)),
            (SELECT max(t.name) FROM device_security_tools t JOIN devices d ON d.id = t.device_id
              WHERE d.tenant_id = $1 AND d.status <> 'retired' AND t.product_key = $5
                AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
                AND ($3::text IS NULL OR d.platform = $3)),
            (SELECT c.name FROM apps c WHERE c.tenant_id = $1 AND c.id = coalesce($6,
                (SELECT s.app_id FROM app_sources s WHERE s.tenant_id = $1 AND s.id = $7))))",
    )
    .bind(tenant_id)
    .bind(groups)
    .bind(platform)
    .bind(f.app_key)
    .bind(f.security_product)
    .bind(f.app_id)
    .bind(f.source_id)
    .fetch_one(pool)
    .await
}

/// How a device's reported merged policy compares with the one it should hold. A device that
/// never reported one is `not_reported`, never out of sync.
pub const POLICY_HOLD: &[&str] = &["in_sync", "not_yet_applied", "not_reported"];

/// The filter of [`list`] and [`counts`]: `$2`–`$34` bound by [`bind_filter`] (`$5` cursor,
/// `$6` limit and `$12` offset are used by `list` only). The state and last-contact filters are
/// the home page's own expressions, so a list opened from a tile counts what the tile counted.
static FILTER: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    format!(
        "{FILTER_BASE}
            AND ($13::text IS NULL OR (status <> 'retired' AND {} = $13))
            AND ($14::text IS NULL OR (status <> 'retired' AND {} = $14))
            AND ($16::uuid[] IS NULL OR device_group_id = ANY($16))
            AND (NOT $17 OR ({}))
            AND {}
            AND {}
            AND (NOT $21 OR (status <> 'retired' AND EXISTS (
                 SELECT 1 FROM device_reconnects r WHERE r.device_id = devices.id AND {})))
            AND (NOT $22 OR EXISTS (
                 SELECT 1 FROM device_replacements r JOIN devices d ON d.id = r.old_device_id
                  WHERE r.old_device_id = devices.id AND {}))
            AND ($23::text IS NULL OR (status <> 'retired' AND $23 =
                 CASE WHEN merged_policy_sha256 IS NULL THEN 'not_reported'
                      WHEN merged_policy_sha256 = coalesce(
                           (SELECT o.sha FROM unnest($25::uuid[], $26::text[]) o(id, sha)
                             WHERE o.id = devices.id), $24) THEN 'in_sync'
                      ELSE 'not_yet_applied' END))
            AND (($27::text IS NULL AND $28::uuid IS NULL AND $29::uuid IS NULL)
                 OR (status <> 'retired' AND EXISTS (
                     SELECT 1 FROM device_apps a
                      WHERE a.device_id = devices.id
                        AND ($27 IS NULL OR a.app_key = $27)
                        AND ($28 IS NULL OR EXISTS (
                             SELECT 1 FROM app_inventory_links l
                              WHERE l.tenant_id = $1 AND l.source_id = $28
                                AND l.platform = devices.platform AND l.app_key = a.app_key))
                        AND ($29 IS NULL OR (a.catalog_app_id = $29 AND a.origin = 'mdm'))
                        AND ($31::text IS NULL OR coalesce(a.version, '') = $31))))
            AND ($30::text IS NULL OR (status <> 'retired' AND EXISTS (
                 SELECT 1 FROM device_security_tools t
                  WHERE t.device_id = devices.id AND t.product_key = $30
                    AND ($31 IS NULL OR coalesce(t.version, '') = $31))))
            AND ($32::text IS NULL OR (status = 'active' AND agent_version = $32))
            AND ($33::text IS NULL OR (status <> 'retired' AND platform <> 'android' AND {} = $33))",
        crate::dashboard::STATE_SQL,
        crate::dashboard::seen_sql("$15"),
        crate::compliance::NO_RESULTS_SQL,
        crate::services::device_filter_sql("$18", "$2"),
        crate::security_tools::device_filter_sql("$19", "$20"),
        crate::reconnect::WAITING_SQL,
        crate::replacements::WAITING_SQL,
        crate::dashboard::clock_sql("$34"),
    )
});

const FILTER_BASE: &str = "tenant_id = $1
            AND ($2::text IS NULL OR platform = $2)
            AND ($3::text IS NULL OR status = $3)
            AND ($4::uuid IS NULL OR device_group_id = $4)
            AND (NOT $7 OR status <> 'retired')
            AND ($8::text IS NULL OR hostname ILIKE '%' || $8 || '%' OR reported_hostname ILIKE '%' || $8 || '%' OR serial ILIKE '%' || $8 || '%'
                 OR asset_tag ILIKE '%' || $8 || '%' OR EXISTS (SELECT 1 FROM unnest(imeis) i WHERE i LIKE '%' || $8 || '%')
                 OR EXISTS (SELECT 1 FROM end_users u WHERE u.id = devices.primary_user_id
                            AND (u.username ILIKE '%' || $8 || '%' OR u.display_name ILIKE '%' || $8 || '%'
                                 OR u.email ILIKE '%' || $8 || '%')))
            AND ($9::uuid IS NULL OR primary_user_id = $9)
            AND (NOT $10 OR primary_user_id IS NULL)
            AND (NOT $11 OR EXISTS (SELECT 1 FROM device_inventory i
                                     WHERE i.device_id = devices.id AND i.section = 'downloads'
                                       AND (jsonb_array_length(coalesce(i.data->'held', '[]'::jsonb)) > 0
                                            OR (i.data->>'pause_until')::timestamptz > now())))";

fn bind_filter<'q, O>(
    q: sqlx::query::QueryAs<'q, sqlx::Postgres, O, sqlx::postgres::PgArguments>,
    tenant_id: Uuid,
    f: &'q DeviceFilter<'_>,
) -> sqlx::query::QueryAs<'q, sqlx::Postgres, O, sqlx::postgres::PgArguments> {
    q.bind(tenant_id)
        .bind(f.platform)
        .bind(f.status)
        .bind(f.device_group_id)
        .bind(f.after)
        .bind(f.limit)
        .bind(f.hide_retired)
        .bind(f.q)
        .bind(f.primary_user_id)
        .bind(f.unassigned)
        .bind(f.downloads_held)
        .bind(f.offset)
        .bind(f.compliance)
        .bind(f.seen)
        .bind(f.not_seen_days)
        .bind(f.groups)
        .bind(f.no_profile_results)
        .bind(f.services)
        .bind(f.security)
        .bind(f.stale_cutoff)
        .bind(f.reconnect_waiting)
        .bind(f.replacement_waiting)
        .bind(f.policy)
        .bind(f.policy_sha256)
        .bind(f.policy_own.0)
        .bind(f.policy_own.1)
        .bind(f.installed.app_key)
        .bind(f.installed.source_id)
        .bind(f.installed.app_id)
        .bind(f.installed.security_product)
        .bind(f.installed.version)
        .bind(f.agent_version)
        .bind(f.clock)
        .bind(f.clock_off_secs)
}

pub async fn list(
    pool: &PgPool,
    tenant_id: Uuid,
    f: &DeviceFilter<'_>,
) -> sqlx::Result<Vec<Device>> {
    let sql = format!(
        "SELECT {COLS} FROM devices WHERE {} AND ($5::uuid IS NULL OR id > $5) ORDER BY id LIMIT $6 OFFSET $12",
        *FILTER
    );
    bind_filter(sqlx::query_as(&sql), tenant_id, f)
        .fetch_all(pool)
        .await
}

/// How many devices match a filter (cursor and limit ignored), for the console's summary tiles
/// above a paged device list.
#[derive(Debug, Clone, Default, Serialize, FromRow, PartialEq, Eq)]
pub struct DeviceCounts {
    pub total: i64,
    pub compliant: i64,
    pub non_compliant: i64,
    /// Not seen in the last 24 hours (or never).
    pub not_seen_day: i64,
    /// Live devices last seen longer ago than the setting `devices.not_seen_days` (never seen
    /// ones not included): what `seen=not_seen` lists, so the console's tile opens exactly them.
    /// Added 17 Dec 2026; 0 when the caller didn't ask for counts with the setting.
    pub not_seen: i64,
}

pub async fn counts(
    pool: &PgPool,
    tenant_id: Uuid,
    f: &DeviceFilter<'_>,
) -> sqlx::Result<DeviceCounts> {
    let sql = format!(
        "SELECT count(*) AS total,
                count(*) FILTER (WHERE compliance = 'compliant') AS compliant,
                count(*) FILTER (WHERE compliance = 'non_compliant') AS non_compliant,
                count(*) FILTER (WHERE last_seen IS NULL OR last_seen < now() - interval '1 day') AS not_seen_day,
                count(*) FILTER (WHERE status <> 'retired' AND {} = 'not_seen') AS not_seen
           FROM devices
          WHERE {} AND ($5::uuid IS NULL OR TRUE) AND ($6::bigint IS NULL OR TRUE)
                AND ($12::bigint IS NULL OR TRUE)",
        crate::dashboard::seen_sql("$15"),
        *FILTER
    );
    bind_filter(sqlx::query_as(&sql), tenant_id, f)
        .fetch_one(pool)
        .await
}

pub async fn get(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<Option<Device>> {
    sqlx::query_as(&format!(
        "SELECT {COLS} FROM devices WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// Who a device credential belongs to.
#[derive(Debug, Clone, FromRow)]
pub struct DeviceIdentity {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub status: String,
}

/// Find a device by its credential. `hashes` holds the credential hashed
/// under every supported scheme (`secrets::hash_secret_all`). The previous
/// credential also matches until its grace period ends; using the current one
/// ends the grace period at once.
pub async fn find_by_credential(
    pool: &PgPool,
    hashes: &[String],
) -> sqlx::Result<Option<DeviceIdentity>> {
    let found: Option<(Uuid, Uuid, String, bool, bool)> = sqlx::query_as(
        "SELECT id, tenant_id, status,
                credential_hash = ANY($1) AS is_current,
                previous_credential_hash IS NOT NULL AS has_previous
           FROM devices
          WHERE credential_hash = ANY($1)
             OR (previous_credential_hash = ANY($1) AND previous_credential_expires_at > now())",
    )
    .bind(hashes)
    .fetch_optional(pool)
    .await?;
    let Some((id, tenant_id, status, is_current, has_previous)) = found else {
        return Ok(None);
    };
    if is_current && has_previous {
        sqlx::query(
            "UPDATE devices SET previous_credential_hash = NULL, previous_credential_expires_at = NULL WHERE id = $1",
        )
        .bind(id)
        .execute(pool)
        .await?;
    }
    Ok(Some(DeviceIdentity {
        id,
        tenant_id,
        status,
    }))
}

/// Replace a device's credential. The old one stays valid until `grace_until`
/// or until the new one is first used, whichever comes first.
pub async fn rotate_credential(
    conn: &mut PgConnection,
    id: Uuid,
    new_hash: &str,
    grace_until: DateTime<Utc>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE devices
            SET previous_credential_hash = credential_hash,
                previous_credential_expires_at = $3,
                credential_hash = $2,
                credential_rotated_at = now()
          WHERE id = $1",
    )
    .bind(id)
    .bind(new_hash)
    .bind(grace_until)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn touch(conn: &mut PgConnection, id: Uuid) -> sqlx::Result<()> {
    sqlx::query("UPDATE devices SET last_seen = now() WHERE id = $1")
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

/// [`touch`] unless someone else is working on the device's row (a report being applied already
/// shows it is alive).
pub async fn touch_if_free(conn: &mut PgConnection, id: Uuid) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE devices SET last_seen = now()
          WHERE id = (SELECT id FROM devices WHERE id = $1 FOR UPDATE SKIP LOCKED)",
    )
    .bind(id)
    .execute(conn)
    .await?;
    Ok(())
}

/// Lock the device's row until the transaction ends, so its reports apply one after the other.
pub async fn lock(conn: &mut PgConnection, id: Uuid) -> sqlx::Result<()> {
    sqlx::query("SELECT 1 FROM devices WHERE id = $1 FOR UPDATE")
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

/// Update facts the agent reports in inventory; `None` leaves a field as is. A name an admin chose
/// stays the one shown.
pub async fn update_facts(
    conn: &mut PgConnection,
    id: Uuid,
    hostname: Option<&str>,
    os_version: Option<&str>,
    agent_version: Option<&str>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE devices
            SET reported_hostname = COALESCE($2, reported_hostname),
                hostname = COALESCE(custom_name, $2, hostname),
                os_version = COALESCE($3, os_version),
                agent_version = COALESCE($4, agent_version)
          WHERE id = $1",
    )
    .bind(id)
    .bind(hostname)
    .bind(os_version)
    .bind(agent_version)
    .execute(conn)
    .await?;
    Ok(())
}

/// Store the device's offline-unlock secret, sealed under the KEK. The
/// previous secret is kept (PLAN.md: "kept 7 days in case the console used it").
pub async fn set_offline_secret(
    conn: &mut PgConnection,
    id: Uuid,
    sealed: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE devices SET offline_secret_prev_enc = offline_secret_enc, offline_secret_enc = $2,
                offline_secret_rotated_at = now() WHERE id = $1",
    )
    .bind(id)
    .bind(sealed)
    .execute(conn)
    .await?;
    Ok(())
}

/// `(current, previous, rotated_at)` sealed offline secrets of a tenant's device.
pub async fn offline_secret(
    pool: &PgPool,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<(Option<String>, Option<String>, Option<DateTime<Utc>>)>> {
    sqlx::query_as(
        "SELECT offline_secret_enc, offline_secret_prev_enc, offline_secret_rotated_at FROM devices WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// The device's recorded Android management mode (`None` for other platforms and older records).
pub async fn management_mode(conn: &mut PgConnection, id: Uuid) -> sqlx::Result<Option<String>> {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT management_mode FROM devices WHERE id = $1")
            .bind(id)
            .fetch_optional(conn)
            .await?;
    Ok(row.and_then(|r| r.0))
}

pub async fn set_management_mode(
    conn: &mut PgConnection,
    id: Uuid,
    mode: &str,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE devices SET management_mode = $2 WHERE id = $1")
        .bind(id)
        .bind(mode)
        .execute(conn)
        .await?;
    Ok(())
}

/// Whether a reported serial identifies the hardware (not empty or a vendor placeholder).
pub fn meaningful_serial(serial: &str) -> bool {
    serial.trim().len() >= 4 && !mdm_core::firmware::is_placeholder_serial(serial)
}

/// Retire a device (unenrolled, wiped or replaced): it can no longer sign in, and is hidden from
/// device lists that ask for it. Returns whether it was active before.
pub async fn retire(conn: &mut PgConnection, tenant_id: Uuid, id: Uuid) -> sqlx::Result<bool> {
    let was_active = sqlx::query("UPDATE devices SET status = 'retired' WHERE tenant_id = $1 AND id = $2 AND status <> 'retired'")
        .bind(tenant_id)
        .bind(id)
        .execute(&mut *conn)
        .await?
        .rows_affected()
        > 0;
    if was_active {
        crate::removal_requests::device_left(conn, id).await?;
    }
    Ok(was_active)
}

/// Earlier, not yet retired records of the same hardware (same platform, serial and kind of
/// serial: a mainboard's number is never compared with a system serial number), for retiring when
/// it enrolls again.
pub async fn earlier_records(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    platform: &str,
    serial: &str,
    serial_source: Option<&str>,
    new_id: Uuid,
) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar(
        "SELECT id FROM devices WHERE tenant_id = $1 AND platform = $2 AND serial = $3
            AND serial_source IS NOT DISTINCT FROM $4 AND id <> $5 AND status <> 'retired'",
    )
    .bind(tenant_id)
    .bind(platform)
    .bind(serial)
    .bind(serial_source)
    .bind(new_id)
    .fetch_all(conn)
    .await
}

/// Whether a reported serial replaces the one on record: when that one is missing or a
/// placeholder, or comes from a lesser source (a firmware update filled in the system serial).
fn better_serial(held: (Option<&str>, Option<&str>), new: (&str, Option<&str>)) -> bool {
    use mdm_core::firmware::source_rank;
    match held.0.filter(|s| meaningful_serial(s)) {
        None => meaningful_serial(new.0),
        Some(_) => meaningful_serial(new.0) && source_rank(new.1) < source_rank(held.1),
    }
}

/// Identity facts reported by the device: serial with its source (a usable one on record is kept),
/// IMEIs, and the asset tag read from the hardware unless an admin has set one.
pub async fn update_identity(
    conn: &mut PgConnection,
    id: Uuid,
    serial: Option<(&str, Option<&str>)>,
    imeis: Option<&[String]>,
    asset_tag: Option<&str>,
) -> sqlx::Result<()> {
    if let Some(new) = serial {
        let held: Option<(Option<String>, Option<String>)> =
            sqlx::query_as("SELECT serial, serial_source FROM devices WHERE id = $1 FOR UPDATE")
                .bind(id)
                .fetch_optional(&mut *conn)
                .await?;
        if held.is_some_and(|(s, from)| better_serial((s.as_deref(), from.as_deref()), new)) {
            sqlx::query("UPDATE devices SET serial = $2, serial_source = $3 WHERE id = $1")
                .bind(id)
                .bind(new.0)
                .bind(new.1)
                .execute(&mut *conn)
                .await?;
        }
    }
    sqlx::query(
        "UPDATE devices SET
             imeis = COALESCE($2, imeis),
             asset_tag = CASE WHEN asset_tag_source IS DISTINCT FROM 'admin' AND $3::text IS NOT NULL THEN $3 ELSE asset_tag END,
             asset_tag_source = CASE WHEN asset_tag_source IS DISTINCT FROM 'admin' AND $3::text IS NOT NULL THEN 'device' ELSE asset_tag_source END
         WHERE id = $1",
    )
    .bind(id)
    .bind(imeis)
    .bind(asset_tag)
    .execute(conn)
    .await?;
    Ok(())
}

/// An admin sets (or clears, with an empty string) the asset tag; it then wins over the device's.
pub async fn set_asset_tag(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    tag: &str,
) -> sqlx::Result<Option<Device>> {
    let tag = tag.trim();
    sqlx::query_as(&format!(
        "UPDATE devices SET asset_tag = NULLIF($3, ''), asset_tag_source = CASE WHEN $3 = '' THEN NULL ELSE 'admin' END
          WHERE tenant_id = $1 AND id = $2 RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(tag)
    .fetch_optional(conn)
    .await
}

/// An admin names the device (`Some`), or lets the reported host name show again (`None`).
pub async fn set_name(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    name: Option<&str>,
) -> sqlx::Result<Option<Device>> {
    // A record without `reported_hostname` (made by an older release after a roll back) still has
    // the reported name in `hostname` until it gets a name of its own.
    sqlx::query_as(&format!(
        "UPDATE devices SET custom_name = $3::text,
                reported_hostname = COALESCE(reported_hostname, CASE WHEN custom_name IS NULL THEN hostname END),
                hostname = COALESCE($3::text, reported_hostname, CASE WHEN custom_name IS NULL THEN hostname END)
          WHERE tenant_id = $1 AND id = $2 RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(name)
    .fetch_optional(conn)
    .await
}

/// A record that takes an older one's place (re-enrollment, reinstall, replacement) keeps the name
/// an admin chose for it. Returns that name when there was one.
pub async fn inherit_name(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    new_id: Uuid,
    old_id: Uuid,
) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar(
        "UPDATE devices d SET custom_name = o.custom_name, hostname = o.custom_name
           FROM devices o
          WHERE d.tenant_id = $1 AND d.id = $2 AND o.tenant_id = $1 AND o.id = $3
            AND o.custom_name IS NOT NULL
          RETURNING d.custom_name",
    )
    .bind(tenant_id)
    .bind(new_id)
    .bind(old_id)
    .fetch_optional(conn)
    .await
}

/// Whether another computer in use reports this host name (its first label, any case).
pub async fn host_name_taken(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    name: &str,
) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM devices
          WHERE tenant_id = $1 AND id <> $2 AND status <> 'retired' AND platform <> 'android'
            AND lower(split_part(COALESCE(reported_hostname, hostname), '.', 1)) = lower($3))",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(name)
    .fetch_one(conn)
    .await
}

/// An admin assigns the device to a device user, or to nobody (`None`). The user must belong to
/// the tenant. Returns `None` when the device doesn't exist.
pub async fn set_primary_user(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    user_id: Option<Uuid>,
) -> sqlx::Result<Option<Device>> {
    // Silent sign-on (contract §41): the person it is taken from loses it there, the person it
    // goes to gets it back.
    sqlx::query(
        "UPDATE device_user_accounts a SET sso_revoked_at = CASE
                WHEN a.end_user_id IS NOT DISTINCT FROM $3 THEN NULL ELSE now() END
           FROM devices d
          WHERE d.tenant_id = $1 AND d.id = $2 AND a.device_id = d.id
            AND d.primary_user_id IS DISTINCT FROM $3
            AND (a.end_user_id IS NOT DISTINCT FROM $3 OR a.end_user_id = d.primary_user_id)",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(user_id)
    .execute(&mut *conn)
    .await?;
    sqlx::query_as(&format!(
        "UPDATE devices SET primary_user_id = $3 WHERE tenant_id = $1 AND id = $2 RETURNING {COLS}"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(user_id)
    .fetch_optional(conn)
    .await
}

/// An admin's replacement (contract §43.3): the new record takes the replaced device's user even
/// when it has one already, which it gets from its own hardware's earlier record when a spare
/// PC is reused. Returns the user it took over, when that changed anything.
pub async fn take_primary_user(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    new_id: Uuid,
    old_id: Uuid,
) -> sqlx::Result<Option<Uuid>> {
    sqlx::query_scalar(
        "UPDATE devices d SET primary_user_id = o.primary_user_id
           FROM devices o
          WHERE d.tenant_id = $1 AND d.id = $2
            AND d.primary_user_id IS DISTINCT FROM o.primary_user_id
            AND o.tenant_id = $1 AND o.id = $3 AND o.primary_user_id IS NOT NULL
          RETURNING d.primary_user_id",
    )
    .bind(tenant_id)
    .bind(new_id)
    .bind(old_id)
    .fetch_optional(conn)
    .await
}

/// A record that replaces an older one of the same hardware (re-enrollment, reinstall) keeps the
/// older one's device user, unless it has one already. Returns the user it took over.
pub async fn inherit_primary_user(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    new_id: Uuid,
    old_id: Uuid,
) -> sqlx::Result<Option<Uuid>> {
    sqlx::query_scalar(
        "UPDATE devices d SET primary_user_id = o.primary_user_id
           FROM devices o
          WHERE d.tenant_id = $1 AND d.id = $2 AND d.primary_user_id IS NULL
            AND o.tenant_id = $1 AND o.id = $3 AND o.primary_user_id IS NOT NULL
          RETURNING d.primary_user_id",
    )
    .bind(tenant_id)
    .bind(new_id)
    .bind(old_id)
    .fetch_optional(conn)
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A placeholder on record gives way; a usable serial stays until a better source is reported.
    #[test]
    fn serials_only_get_better() {
        use mdm_core::firmware::{BASEBOARD, SYSTEM_UUID};
        let board = ("K7BSC784042A1040988", Some(BASEBOARD));
        assert!(better_serial((None, None), board));
        assert!(better_serial((Some("Default string"), None), board));
        assert!(!better_serial((Some("PF3ABC12"), None), board));
        assert!(better_serial(
            (
                Some("b7686c80-7088-11ee-8cdc-9a61a00c4700"),
                Some(SYSTEM_UUID)
            ),
            board
        ));
        assert!(better_serial((Some(board.0), board.1), ("PF3ABC12", None)));
        assert!(!better_serial(
            (Some(board.0), board.1),
            ("K7BSC000000000000", Some(BASEBOARD))
        ));
        assert!(!better_serial((None, None), ("Default string", None)));
    }
}
