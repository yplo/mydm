// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Content-store index, app catalog and agent releases (PLAN.md "Offline content",
//! "App lifecycle and internal app store").

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Blob {
    pub sha256: String,
    pub size: i64,
    pub media_type: String,
    pub filename: Option<String>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

/// Register a stored blob for a tenant (idempotent).
pub async fn register_blob(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    sha256: &str,
    size: i64,
    media_type: &str,
    filename: Option<&str>,
    actor: &str,
) -> sqlx::Result<Blob> {
    sqlx::query_as(
        "INSERT INTO content_blobs (tenant_id, sha256, size, media_type, filename, created_by)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (tenant_id, sha256) DO UPDATE SET sha256 = EXCLUDED.sha256
         RETURNING sha256, size, media_type, filename, created_by, created_at",
    )
    .bind(tenant_id)
    .bind(sha256)
    .bind(size)
    .bind(media_type)
    .bind(filename)
    .bind(actor)
    .fetch_one(conn)
    .await
}

pub async fn blob(pool: &PgPool, tenant_id: Uuid, sha256: &str) -> sqlx::Result<Option<Blob>> {
    sqlx::query_as(
        "SELECT sha256, size, media_type, filename, created_by, created_at FROM content_blobs WHERE tenant_id = $1 AND sha256 = $2",
    )
    .bind(tenant_id)
    .bind(sha256)
    .fetch_optional(pool)
    .await
}

/// The newest files kept under a name (a package's file name in its repository).
pub async fn blobs_named(
    pool: &PgPool,
    tenant_id: Uuid,
    filename: &str,
) -> sqlx::Result<Vec<Blob>> {
    sqlx::query_as(
        "SELECT sha256, size, media_type, filename, created_by, created_at FROM content_blobs
          WHERE tenant_id = $1 AND filename = $2 ORDER BY created_at DESC LIMIT 5",
    )
    .bind(tenant_id)
    .bind(filename)
    .fetch_all(pool)
    .await
}

pub async fn blobs(pool: &PgPool, tenant_id: Uuid, limit: i64) -> sqlx::Result<Vec<Blob>> {
    sqlx::query_as(
        "SELECT sha256, size, media_type, filename, created_by, created_at FROM content_blobs
          WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT $2",
    )
    .bind(tenant_id)
    .bind(limit)
    .fetch_all(pool)
    .await
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct App {
    pub id: Uuid,
    pub platform: String,
    pub identifier: String,
    pub name: String,
    pub description: Option<String>,
    /// While the app has no `description`: one of the same app elsewhere, which the store shows too.
    pub borrowed_description: Option<String>,
    /// Which app or package `borrowed_description` is from ("VLC media player · F-Droid").
    pub borrowed_from: Option<String>,
    pub created_at: DateTime<Utc>,
    pub latest_version_code: Option<i64>,
    /// Content-store blob of the icon, served at `GET /api/v1/apps/{id}/icon`.
    pub icon_sha256: Option<String>,
    /// The bundled icon it shows in place of its own small or missing one (`schema/app-logos`).
    pub substitute_icon: Option<String>,
    /// Where the store files the app (free text, at most 60 characters).
    pub category: Option<String>,
    /// Shown under the name in the store (at most 100 characters).
    pub publisher: Option<String>,
    /// Who last edited the details by hand; feed refreshes leave them alone after that.
    pub details_edited_by: Option<String>,
    pub details_edited_at: Option<DateTime<Utc>>,
    /// The group an admin put the app in; `None` = worked out (`mdm-api` `app_family`).
    #[serde(skip)]
    pub family: Option<String>,
    /// The app came from a feed and is no longer tracked since.
    pub untracked_at: Option<DateTime<Utc>>,
}

const APP_COLS: &str = concat!(
    "a.id, a.platform, a.identifier, a.name, a.description, a.created_at,
    CASE WHEN a.description IS NULL THEN a.borrowed_description END AS borrowed_description,
    CASE WHEN a.description IS NULL THEN a.borrowed_from END AS borrowed_from, ",
    crate::package_icons::app_icon_sql!(),
    " AS icon_sha256, a.substitute_icon,
    a.category, a.publisher, a.details_edited_by, a.details_edited_at, a.family,
    (SELECT s.untracked_at FROM app_sources s WHERE s.tenant_id = a.tenant_id AND s.app_id = a.id) AS untracked_at,
    (SELECT MAX(version_code) FROM app_versions v WHERE v.tenant_id = a.tenant_id AND v.app_id = a.id) AS latest_version_code"
);

/// Show an app without a description this one, taken from `from`; `None`: none was found.
pub async fn set_borrowed_description(
    pool: &PgPool,
    tenant_id: Uuid,
    id: Uuid,
    found: Option<(&str, &str)>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE apps SET borrowed_description = $3, borrowed_from = $4 WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(found.map(|f| f.0))
    .bind(found.map(|f| f.1))
    .execute(pool)
    .await?;
    Ok(())
}

/// Put an app in a group of the same app on other platforms, or back to automatic (`None`).
pub async fn set_family(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    family: Option<&str>,
) -> sqlx::Result<bool> {
    let r = sqlx::query("UPDATE apps SET family = $3 WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_id)
        .bind(id)
        .bind(family)
        .execute(conn)
        .await?;
    Ok(r.rows_affected() == 1)
}

/// The app with this identifier, created if new. An existing app whose name is still only its
/// identifier (the placeholder when nothing better was known) takes the new name; a real name is
/// never overwritten.
pub async fn upsert_app(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    platform: &str,
    identifier: &str,
    name: &str,
    actor: &str,
) -> sqlx::Result<App> {
    sqlx::query(
        "INSERT INTO apps (id, tenant_id, platform, identifier, name, created_by) VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (tenant_id, platform, identifier) DO UPDATE SET name = EXCLUDED.name
           WHERE apps.name = apps.identifier AND EXCLUDED.name <> EXCLUDED.identifier",
    )
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(platform)
    .bind(identifier)
    .bind(name)
    .bind(actor)
    .execute(&mut *conn)
    .await?;
    sqlx::query_as(&format!(
        "SELECT {APP_COLS} FROM apps a WHERE a.tenant_id = $1 AND a.platform = $2 AND a.identifier = $3"
    ))
    .bind(tenant_id)
    .bind(platform)
    .bind(identifier)
    .fetch_one(conn)
    .await
}

/// The app with this identifier on the platform, if the catalog holds it.
pub async fn find_app(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    platform: &str,
    identifier: &str,
) -> sqlx::Result<Option<App>> {
    sqlx::query_as(&format!(
        "SELECT {APP_COLS} FROM apps a WHERE a.tenant_id = $1 AND a.platform = $2 AND a.identifier = $3"
    ))
    .bind(tenant_id)
    .bind(platform)
    .bind(identifier)
    .fetch_optional(conn)
    .await
}

pub async fn list_apps(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<App>> {
    sqlx::query_as(&format!(
        "SELECT {APP_COLS} FROM apps a WHERE a.tenant_id = $1 ORDER BY a.name"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

pub async fn get_app(pool: &PgPool, tenant_id: Uuid, id: Uuid) -> sqlx::Result<Option<App>> {
    sqlx::query_as(&format!(
        "SELECT {APP_COLS} FROM apps a WHERE a.tenant_id = $1 AND a.id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// What an admin may change about an app (docs/design/app-lifecycle-and-internal-app-store.md,
/// "App details"). `None` leaves a field as it is; an empty string clears an optional one.
#[derive(Debug, Clone, Default)]
pub struct DetailsEdit<'a> {
    pub name: Option<&'a str>,
    pub description: Option<&'a str>,
    pub category: Option<&'a str>,
    pub publisher: Option<&'a str>,
}

/// Write an admin's edit of the details and record who made it. Returns `false` when no such app.
pub async fn set_details(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    edit: &DetailsEdit<'_>,
    actor: &str,
) -> sqlx::Result<bool> {
    let done = sqlx::query(
        "UPDATE apps SET name = COALESCE($3, name),
                description = CASE WHEN $4::text IS NULL THEN description ELSE NULLIF($4, '') END,
                category = CASE WHEN $5::text IS NULL THEN category ELSE NULLIF($5, '') END,
                publisher = CASE WHEN $6::text IS NULL THEN publisher ELSE NULLIF($6, '') END,
                details_edited_by = $7, details_edited_at = now()
          WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(edit.name)
    .bind(edit.description)
    .bind(edit.category)
    .bind(edit.publisher)
    .bind(actor)
    .execute(conn)
    .await?;
    Ok(done.rows_affected() == 1)
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct AppVersion {
    pub app_id: Uuid,
    pub version_code: i64,
    pub version_name: Option<String>,
    pub sha256: String,
    pub size: i64,
    pub signing_cert_sha256: Option<String>,
    pub min_sdk: Option<i32>,
    pub metadata: Value,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

const VER_COLS: &str = "app_id, version_code, version_name, sha256, size, signing_cert_sha256, min_sdk, metadata, created_by, created_at";

pub async fn version(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    app_id: Uuid,
    code: i64,
) -> sqlx::Result<Option<AppVersion>> {
    sqlx::query_as(&format!(
        "SELECT {VER_COLS} FROM app_versions WHERE tenant_id = $1 AND app_id = $2 AND version_code = $3"
    ))
    .bind(tenant_id)
    .bind(app_id)
    .bind(code)
    .fetch_optional(conn)
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn insert_version(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    app_id: Uuid,
    code: i64,
    name: Option<&str>,
    sha256: &str,
    size: i64,
    signing_cert_sha256: Option<&str>,
    min_sdk: Option<i32>,
    metadata: &Value,
    actor: &str,
) -> sqlx::Result<AppVersion> {
    sqlx::query_as(&format!(
        "INSERT INTO app_versions (tenant_id, app_id, version_code, version_name, sha256, size, signing_cert_sha256, min_sdk, metadata, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING {VER_COLS}"
    ))
    .bind(tenant_id)
    .bind(app_id)
    .bind(code)
    .bind(name)
    .bind(sha256)
    .bind(size)
    .bind(signing_cert_sha256)
    .bind(min_sdk)
    .bind(metadata)
    .bind(actor)
    .fetch_one(conn)
    .await
}

pub async fn versions(
    pool: &PgPool,
    tenant_id: Uuid,
    app_id: Uuid,
) -> sqlx::Result<Vec<AppVersion>> {
    sqlx::query_as(&format!(
        "SELECT {VER_COLS} FROM app_versions WHERE tenant_id = $1 AND app_id = $2 ORDER BY version_code DESC"
    ))
    .bind(tenant_id)
    .bind(app_id)
    .fetch_all(pool)
    .await
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct AgentRelease {
    pub platform: String,
    pub flavour: String,
    pub version: String,
    pub sha256: String,
    pub signature_checksum: Option<String>,
    pub is_current: bool,
    pub created_at: DateTime<Utc>,
}

const REL_COLS: &str =
    "platform, flavour, version, sha256, signature_checksum, is_current, created_at";

/// Add a release and make it the current one for its platform and flavour.
#[allow(clippy::too_many_arguments)]
pub async fn add_release(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    platform: &str,
    flavour: &str,
    version: &str,
    sha256: &str,
    signature_checksum: Option<&str>,
    actor: &str,
) -> sqlx::Result<AgentRelease> {
    sqlx::query("UPDATE agent_releases SET is_current = false WHERE tenant_id = $1 AND platform = $2 AND flavour = $3 AND is_current")
        .bind(tenant_id)
        .bind(platform)
        .bind(flavour)
        .execute(&mut *conn)
        .await?;
    sqlx::query_as(&format!(
        "INSERT INTO agent_releases (tenant_id, platform, flavour, version, sha256, signature_checksum, is_current, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, true, $7)
         ON CONFLICT (tenant_id, platform, flavour, version) DO UPDATE SET is_current = true
         RETURNING {REL_COLS}"
    ))
    .bind(tenant_id)
    .bind(platform)
    .bind(flavour)
    .bind(version)
    .bind(sha256)
    .bind(signature_checksum)
    .bind(actor)
    .fetch_one(conn)
    .await
}

pub async fn current_release(
    pool: &PgPool,
    tenant_id: Uuid,
    platform: &str,
    flavour: &str,
) -> sqlx::Result<Option<AgentRelease>> {
    sqlx::query_as(&format!(
        "SELECT {REL_COLS} FROM agent_releases WHERE tenant_id = $1 AND platform = $2 AND flavour = $3 AND is_current"
    ))
    .bind(tenant_id)
    .bind(platform)
    .bind(flavour)
    .fetch_optional(pool)
    .await
}

pub async fn releases(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<AgentRelease>> {
    sqlx::query_as(&format!(
        "SELECT {REL_COLS} FROM agent_releases WHERE tenant_id = $1 ORDER BY created_at DESC"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await
}

/// Whether any tenant publishes this blob as an agent release (public download for provisioning).
pub async fn is_release_blob(pool: &PgPool, sha256: &str) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM agent_releases WHERE sha256 = $1)")
        .bind(sha256)
        .fetch_one(pool)
        .await
}

/// Current Windows and Linux agent packages, by package key (`deb-x86_64`, `msi-aarch64`, …), for
/// the hashes the install scripts carry.
pub async fn current_desktop_packages(
    pool: &PgPool,
    tenant_id: Uuid,
) -> sqlx::Result<std::collections::BTreeMap<String, String>> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT flavour, sha256 FROM agent_releases
          WHERE tenant_id = $1 AND platform IN ('linux', 'windows', 'freebsd') AND is_current",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;
    let mut map: std::collections::BTreeMap<String, String> = rows.into_iter().collect();
    // Packages the publisher's index lists but the server hasn't stored yet, where they are newer
    // than the stored one (a server update brings a new index) or the flavour has none (a new
    // architecture): the script names the hash, and the first download fetches it
    // (PLAN.md, "Agent and server updates from the console").
    for (flavour, _, sha256) in
        crate::agent_updates::uncached_newer_packages(pool, tenant_id).await?
    {
        map.insert(flavour, sha256);
    }
    Ok(map)
}

/// The install scripts as served and as hashed into the one-liners: the current packages and the
/// setting for unsigned MSIs, both read from the database now (never from a per-process cache), so
/// mdm-api's hash and the script mdm-device serves agree as soon as a change is stored.
pub async fn install_scripts(
    pool: &PgPool,
    tenant_id: Uuid,
) -> sqlx::Result<mdm_core::install::Scripts> {
    let packages = current_desktop_packages(pool, tenant_id).await?;
    let allow_unsigned = crate::settings::load(pool, tenant_id)
        .await?
        .bool(crate::settings::ALLOW_UNSIGNED_WINDOWS_AGENT);
    Ok(mdm_core::install::render(&packages, allow_unsigned))
}

/// The Android agent release whose APK hash starts with `prefix` (at least 12 hex), for the short
/// download link in provisioning QR codes.
pub async fn android_release_by_prefix(
    pool: &PgPool,
    prefix: &str,
) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar("SELECT sha256 FROM agent_releases WHERE platform = 'android' AND sha256 LIKE $1 || '%' ORDER BY created_at DESC LIMIT 1")
        .bind(prefix)
        .fetch_optional(pool)
        .await
}
