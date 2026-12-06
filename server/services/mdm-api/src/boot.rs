// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `/api/v1/boot`: network boot images, profiles, hardware, pairing approvals, enrolment codes,
//! install sessions, and arming a reinstall of a device
//! (PLAN.md, Network boot installs and recovery (PXE)).
//!
//! Approving a pairing or arming a reinstall wipes a disk, so both need `boot.approve` and are
//! audited; a caller limited to device groups can only send machines into, and reinstall
//! devices of, those groups.

use crate::rbac;
use crate::AppState;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use chrono::{Duration, Utc};
use mdm_core::secrets;
use mdm_db::{apps, audit, boot, devices, groups};
use mdm_http::{check_len, ApiError, ApiResult};
use mdm_netboot::render::{self, ProfileSettings};
use rand::Rng;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

/// `fedora`: a Fedora netinstall ISO, the installer for container images (bootc, e.g. Bazzite).
const OS_FAMILIES: &[&str] = &["ubuntu", "rocky", "fedora", "debian", "windows", "other"];

fn in_scope(group: Option<Uuid>) -> ApiResult<()> {
    if let Some(mine) = rbac::scope() {
        if !group.is_some_and(|g| mine.contains(&g)) {
            return Err(ApiError::Forbidden {
                code: "scope",
                message: "that device group is outside your scope",
            });
        }
    }
    Ok(())
}

// ---- images ------------------------------------------------------------------------------------

pub async fn list_images(State(st): State<AppState>) -> ApiResult<Json<Vec<boot::Image>>> {
    Ok(Json(boot::images(&st.pool, st.tenant_id).await?))
}

#[derive(Deserialize)]
pub struct NewImage {
    name: String,
    os_family: String,
    #[serde(default)]
    version: Option<String>,
    /// An ISO already uploaded through `/api/v1/content`.
    sha256: String,
    #[serde(default)]
    kernel_path: Option<String>,
    #[serde(default)]
    initrd_path: Option<String>,
    /// `x86_64`, `aarch64` or `i686`. Read from the ISO's EFI boot files when left out; give it
    /// for media that don't say (BIOS-only 32-bit ISOs).
    #[serde(default)]
    arch: Option<String>,
}

/// An architecture from a request: one of `mdm_netboot::arch::ALL` (aliases such as `amd64`,
/// `arm64` and `x64` accepted).
fn parse_arch(a: Option<&str>) -> ApiResult<Option<&'static str>> {
    match a.map(str::trim).filter(|a| !a.is_empty()) {
        None => Ok(None),
        Some(a) => mdm_netboot::arch::normalise(a).map(Some).ok_or_else(|| {
            ApiError::BadRequest(format!(
                "`arch` must be one of {}",
                mdm_netboot::arch::ALL.join(", ")
            ))
        }),
    }
}

/// The names in an ISO's `EFI/BOOT` folder (any case), for its architecture.
fn efi_boot_names(iso: &mut mdm_netboot::media::Media) -> Vec<String> {
    for dir in ["EFI/BOOT", "efi/boot", "EFI/boot", "efi/BOOT"] {
        if let Ok(Some(list)) = iso.list(dir) {
            return list.into_iter().map(|(n, _, _)| n).collect();
        }
    }
    vec![]
}

fn safe_iso_path(p: &Option<String>) -> ApiResult<()> {
    if let Some(p) = p {
        if p.is_empty()
            || p.len() > 200
            || p.contains("..")
            || !p
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "/._-".contains(c))
        {
            return Err(ApiError::BadRequest(format!(
                "`{p}` is not a usable path inside the ISO"
            )));
        }
    }
    Ok(())
}

/// What reading an uploaded ISO found: boot files missing, its architecture, its Windows version.
type ImageCheck = (Vec<String>, Option<&'static str>, Option<String>);

/// The file version of a Windows ISO's `setup.exe` (`6.1.7601.17514`), or `None`.
fn windows_media_version(
    iso: &mut mdm_netboot::media::Media,
    path: &std::path::Path,
) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let f = iso.file("setup.exe").ok()??;
    if f.size > 16 << 20 {
        return None;
    }
    let bytes = match f.data {
        Some(d) => d,
        None => {
            let mut file = std::fs::File::open(path).ok()?;
            let mut out = Vec::with_capacity(f.size as usize);
            for e in &f.extents {
                let mut buf = vec![0u8; e.size as usize];
                file.seek(SeekFrom::Start(e.offset)).ok()?;
                file.read_exact(&mut buf).ok()?;
                out.extend_from_slice(&buf);
            }
            out.truncate(f.size as usize);
            out
        }
    };
    mdm_pkginfo::inspect(&bytes).ok()?.version
}

pub async fn create_image(
    State(st): State<AppState>,
    Json(b): Json<NewImage>,
) -> ApiResult<(StatusCode, Json<boot::Image>)> {
    let name = b.name.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest("`name` is required".into()));
    }
    check_len("name", Some(name), 100)?;
    check_len("version", b.version.as_deref(), 50)?;
    if !OS_FAMILIES.contains(&b.os_family.as_str()) {
        return Err(ApiError::BadRequest(format!(
            "`os_family` must be one of {}",
            OS_FAMILIES.join(", ")
        )));
    }
    safe_iso_path(&b.kernel_path)?;
    safe_iso_path(&b.initrd_path)?;
    let given_arch = parse_arch(b.arch.as_deref())?;
    let blob = apps::blob(&st.pool, st.tenant_id, &b.sha256)
        .await?
        .ok_or_else(|| ApiError::BadRequest("upload the ISO to /api/v1/content first".into()))?;
    let path = st
        .content
        .as_ref()
        .and_then(|c| c.path(&b.sha256))
        .ok_or_else(|| ApiError::Unavailable("content store is not configured".into()))?;
    // Read the architecture (unless given) and check the installer files are really in the ISO
    // before anyone boots it.
    let os_family = b.os_family.clone();
    let (kernel_path, initrd_path) = (b.kernel_path.clone(), b.initrd_path.clone());
    let want_version = b.os_family == "windows" && b.version.is_none();
    let iso_path = path.clone();
    let check = tokio::task::spawn_blocking(move || -> Result<ImageCheck, String> {
        let mut iso = mdm_netboot::media::Media::open(&path).map_err(|e| e.to_string())?;
        let arch = given_arch.or_else(|| {
            mdm_netboot::arch::of_media(
                &efi_boot_names(&mut iso),
                kernel_path.as_deref().unwrap_or(""),
            )
        });
        let (dk, di) = render::default_boot_files(&os_family, arch).unwrap_or(("", ""));
        let kernel = kernel_path.unwrap_or_else(|| dk.into());
        let initrd = initrd_path.unwrap_or_else(|| di.into());
        let mut missing = vec![];
        for p in [kernel, initrd].into_iter().filter(|p| !p.is_empty()) {
            if iso.file(&p).map_err(|e| e.to_string())?.is_none() {
                missing.push(p);
            }
        }
        // Windows media without a version given: the file version of its setup.exe
        // (6.1.7601… for Windows 7), so Windows 7, 8 and 8.1 get what they need
        // (`mdm_netboot::arch::windows_legacy`; PLAN.md "Windows 7, 8 and 8.1 agent").
        let version = if want_version {
            windows_media_version(&mut iso, &iso_path)
        } else {
            None
        };
        Ok((missing, arch, version))
    })
    .await
    .map_err(|e| ApiError::Internal(e.into()))?;
    let (arch, read_version) = match check {
        Err(e) => return Err(ApiError::BadRequest(format!("not a readable ISO: {e}"))),
        Ok((missing, _, _)) if !missing.is_empty() => {
            return Err(ApiError::BadRequest(format!(
                "not found in the ISO: {}",
                missing.join(", ")
            )))
        }
        Ok((_, arch, version)) => (arch, version),
    };
    let mut tx = st.pool.begin().await?;
    let actor = rbac::actor();
    let img = boot::insert_image(
        &mut tx,
        st.tenant_id,
        &boot::NewImage {
            name,
            os_family: &b.os_family,
            version: b.version.as_deref().or(read_version.as_deref()),
            sha256: &b.sha256,
            size: blob.size,
            kernel_path: b.kernel_path.as_deref(),
            initrd_path: b.initrd_path.as_deref(),
            created_by: &actor,
            arch,
        },
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "boot.image.create",
        &format!("boot_image:{}", img.id),
        json!({"name": name, "os_family": b.os_family, "sha256": b.sha256, "arch": arch}),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(img)))
}

#[derive(Deserialize)]
pub struct ImageUpdate {
    /// `x86_64`, `aarch64`, `i686`, or null for "not recorded" (every machine may boot it).
    arch: Option<String>,
}

/// `PATCH /api/v1/boot/images/{id}`: correct an image's architecture (images added before it was
/// recorded, or media whose EFI files don't say).
pub async fn update_image(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<ImageUpdate>,
) -> ApiResult<Json<boot::Image>> {
    let arch = parse_arch(b.arch.as_deref())?;
    let mut tx = st.pool.begin().await?;
    let img = boot::set_image_arch(&mut tx, st.tenant_id, id, arch)
        .await?
        .ok_or(ApiError::NotFound)?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "boot.image.update",
        &format!("boot_image:{id}"),
        json!({"arch": arch}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(img))
}

/// Refuse a profile whose image doesn't fit a machine's reported architecture.
async fn check_arch(st: &AppState, host: &boot::Host, profile: &boot::Profile) -> ApiResult<()> {
    let image = boot::image(&st.pool, st.tenant_id, profile.image_id).await?;
    if let Some(why) = mdm_netboot::arch::mismatch(
        image.as_ref().and_then(|i| i.arch.as_deref()),
        host.arch.as_deref(),
        host.platform.as_deref(),
    ) {
        return Err(ApiError::BadRequest(format!(
            "profile `{}` doesn't fit this machine: {why}",
            profile.name
        )));
    }
    Ok(())
}

pub async fn retire_image(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let mut tx = st.pool.begin().await?;
    if !boot::retire_image(&mut tx, st.tenant_id, id).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "boot.image.retire",
        &format!("boot_image:{id}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- profiles ----------------------------------------------------------------------------------

pub async fn list_profiles(State(st): State<AppState>) -> ApiResult<Json<Vec<boot::Profile>>> {
    Ok(Json(boot::profiles(&st.pool, st.tenant_id).await?))
}

#[derive(Deserialize)]
pub struct ProfileBody {
    name: String,
    image_id: Uuid,
    #[serde(default)]
    device_group_id: Option<Uuid>,
    #[serde(default)]
    settings: Value,
}

async fn check_profile(st: &AppState, b: &ProfileBody) -> ApiResult<Value> {
    let name = b.name.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest("`name` is required".into()));
    }
    check_len("name", Some(name), 100)?;
    let image = boot::image(&st.pool, st.tenant_id, b.image_id)
        .await?
        .filter(|i| i.retired_at.is_none())
        .ok_or_else(|| ApiError::BadRequest("unknown boot image".into()))?;
    if let Some(g) = b.device_group_id {
        let mut conn = st.pool.acquire().await?;
        if !groups::exists(&mut conn, st.tenant_id, g).await? {
            return Err(ApiError::BadRequest("unknown device group".into()));
        }
    }
    in_scope(b.device_group_id)?;
    let settings = if b.settings.is_null() {
        json!({})
    } else {
        b.settings.clone()
    };
    let parsed: ProfileSettings = serde_json::from_value(settings.clone())
        .map_err(|e| ApiError::BadRequest(format!("settings: {e}")))?;
    parsed.validate().map_err(ApiError::BadRequest)?;
    // A container image needs an Anaconda installer; Fedora's netinstall ISO installs nothing else.
    match image.os_family.as_str() {
        "fedora" if parsed.bootc_image.is_empty() => {
            return Err(ApiError::BadRequest(
                "a Fedora boot image installs a container image: set `bootc_image` (e.g. ghcr.io/ublue-os/bazzite:stable)".into(),
            ))
        }
        "fedora" | "rocky" => {}
        _ if !parsed.bootc_image.is_empty() => {
            return Err(ApiError::BadRequest(
                "`bootc_image` needs a Fedora or Rocky/Alma/RHEL boot image".into(),
            ))
        }
        _ => {}
    }
    Ok(settings)
}

pub async fn create_profile(
    State(st): State<AppState>,
    Json(b): Json<ProfileBody>,
) -> ApiResult<(StatusCode, Json<boot::Profile>)> {
    let settings = check_profile(&st, &b).await?;
    let mut tx = st.pool.begin().await?;
    let actor = rbac::actor();
    let p = boot::insert_profile(
        &mut tx,
        st.tenant_id,
        b.name.trim(),
        b.image_id,
        b.device_group_id,
        &settings,
        &actor,
    )
    .await
    .map_err(|e| match &e {
        sqlx::Error::Database(d) if d.is_unique_violation() => {
            ApiError::Conflict("a boot profile with that name exists".into())
        }
        _ => e.into(),
    })?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "boot.profile.create",
        &format!("boot_profile:{}", p.id),
        json!({"name": p.name, "image_id": p.image_id, "device_group_id": p.device_group_id, "settings": settings}),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(p)))
}

pub async fn update_profile(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<ProfileBody>,
) -> ApiResult<Json<boot::Profile>> {
    let settings = check_profile(&st, &b).await?;
    let mut tx = st.pool.begin().await?;
    let p = boot::update_profile(
        &mut tx,
        st.tenant_id,
        id,
        b.name.trim(),
        b.image_id,
        b.device_group_id,
        &settings,
    )
    .await?
    .ok_or(ApiError::NotFound)?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "boot.profile.update",
        &format!("boot_profile:{id}"),
        json!({"name": p.name, "image_id": p.image_id, "device_group_id": p.device_group_id, "settings": settings}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(p))
}

pub async fn retire_profile(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let mut tx = st.pool.begin().await?;
    if !boot::retire_profile(&mut tx, st.tenant_id, id).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "boot.profile.retire",
        &format!("boot_profile:{id}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- hosts -------------------------------------------------------------------------------------

pub async fn list_hosts(State(st): State<AppState>) -> ApiResult<Json<Vec<boot::Host>>> {
    Ok(Json(boot::hosts(&st.pool, st.tenant_id).await?))
}

#[derive(Deserialize)]
pub struct HostBody {
    #[serde(default)]
    smbios_uuid: Option<String>,
    #[serde(default)]
    serial: Option<String>,
    #[serde(default)]
    macs: Vec<String>,
    #[serde(default)]
    profile_id: Option<Uuid>,
    #[serde(default)]
    hostname: Option<String>,
    /// Update only: keep or drop the registration.
    #[serde(default = "yes")]
    registered: bool,
}

fn yes() -> bool {
    true
}

async fn check_host_profile(
    st: &AppState,
    profile_id: Option<Uuid>,
    hostname: &Option<String>,
    host: Option<&boot::Host>,
) -> ApiResult<()> {
    if let Some(h) = hostname {
        if !render::valid_hostname(h) {
            return Err(ApiError::BadRequest(
                "`hostname` is not a valid host name".into(),
            ));
        }
    }
    if let Some(pid) = profile_id {
        let p = boot::profile(&st.pool, st.tenant_id, pid)
            .await?
            .filter(|p| p.retired_at.is_none())
            .ok_or_else(|| ApiError::BadRequest("unknown boot profile".into()))?;
        in_scope(p.device_group_id)?;
        if let Some(h) = host {
            check_arch(st, h, &p).await?;
        }
    }
    Ok(())
}

/// Register hardware in advance: the next boot installs with the profile, nobody at the keyboard.
pub async fn register_host(
    State(st): State<AppState>,
    Json(b): Json<HostBody>,
) -> ApiResult<(StatusCode, Json<boot::Host>)> {
    let mut q = std::collections::HashMap::new();
    if let Some(u) = &b.smbios_uuid {
        q.insert("uuid".to_string(), u.clone());
    }
    if let Some(s) = &b.serial {
        q.insert("serial".to_string(), s.clone());
    }
    let f = mdm_device_facts(&q);
    let macs: Vec<String> = b
        .macs
        .iter()
        .filter_map(|m| {
            let mut q = std::collections::HashMap::new();
            q.insert("mac".to_string(), m.clone());
            mdm_device_facts(&q).mac
        })
        .collect();
    if macs.len() != b.macs.len() || macs.len() > 8 {
        return Err(ApiError::BadRequest(
            "`macs` must be up to 8 MAC addresses".into(),
        ));
    }
    if f.smbios_uuid.is_none() && f.serial.is_none() && macs.is_empty() {
        return Err(ApiError::BadRequest(
            "give a meaningful serial, an SMBIOS UUID or a MAC address".into(),
        ));
    }
    check_host_profile(&st, b.profile_id, &b.hostname, None).await?;
    let mut tx = st.pool.begin().await?;
    let h = boot::register_host(
        &mut tx,
        st.tenant_id,
        f.smbios_uuid.as_deref(),
        f.serial.as_deref(),
        &macs,
        b.profile_id,
        b.hostname.as_deref(),
        None,
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "boot.host.register",
        &format!("boot_host:{}", h.id),
        json!({"serial": h.serial, "smbios_uuid": h.smbios_uuid, "macs": h.macs, "profile_id": h.profile_id, "hostname": h.hostname}),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(h)))
}

fn mdm_device_facts(q: &std::collections::HashMap<String, String>) -> boot::Facts {
    boot::facts(q)
}

pub async fn update_host(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<HostBody>,
) -> ApiResult<Json<boot::Host>> {
    let host = boot::host(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    check_host_profile(&st, b.profile_id, &b.hostname, Some(&host)).await?;
    let mut tx = st.pool.begin().await?;
    let h = boot::update_host(
        &mut tx,
        st.tenant_id,
        id,
        b.registered,
        b.profile_id,
        b.hostname.as_deref(),
    )
    .await?
    .ok_or(ApiError::NotFound)?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "boot.host.update",
        &format!("boot_host:{id}"),
        json!({"registered": h.registered, "profile_id": h.profile_id, "hostname": h.hostname}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(h))
}

pub async fn delete_host(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let mut tx = st.pool.begin().await?;
    if !boot::delete_host(&mut tx, st.tenant_id, id).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "boot.host.delete",
        &format!("boot_host:{id}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- pairings ----------------------------------------------------------------------------------

pub async fn list_pairings(State(st): State<AppState>) -> ApiResult<Json<Value>> {
    let pairings = boot::pairings(&st.pool, st.tenant_id).await?;
    let hosts = boot::hosts(&st.pool, st.tenant_id).await?;
    let out: Vec<Value> = pairings
        .into_iter()
        .map(|p| {
            let h = hosts.iter().find(|h| h.id == p.host_id);
            let mut v = serde_json::to_value(&p).unwrap_or(Value::Null);
            v["host"] = serde_json::to_value(h).unwrap_or(Value::Null);
            v
        })
        .collect();
    Ok(Json(Value::Array(out)))
}

#[derive(Deserialize)]
pub struct Decision {
    #[serde(default)]
    profile_id: Option<Uuid>,
    #[serde(default)]
    hostname: Option<String>,
    /// The pairing number the admin read off the machine's screen, as a check.
    number: String,
}

pub async fn approve_pairing(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<Decision>,
) -> ApiResult<Json<boot::Pairing>> {
    let pid = b
        .profile_id
        .ok_or_else(|| ApiError::BadRequest("`profile_id` is required".into()))?;
    let host_id: Option<Uuid> =
        sqlx::query_scalar("SELECT host_id FROM boot_pairings WHERE tenant_id = $1 AND id = $2")
            .bind(st.tenant_id)
            .bind(id)
            .fetch_optional(&st.pool)
            .await?;
    let host = match host_id {
        Some(h) => boot::host(&st.pool, st.tenant_id, h).await?,
        None => None,
    };
    check_host_profile(&st, Some(pid), &b.hostname, host.as_ref()).await?;
    decide(&st, id, true, Some(pid), b.hostname.as_deref(), &b.number).await
}

pub async fn reject_pairing(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<Decision>,
) -> ApiResult<Json<boot::Pairing>> {
    decide(&st, id, false, None, None, &b.number).await
}

async fn decide(
    st: &AppState,
    id: Uuid,
    approve: bool,
    profile_id: Option<Uuid>,
    hostname: Option<&str>,
    number: &str,
) -> ApiResult<Json<boot::Pairing>> {
    let actor = rbac::actor();
    let mut tx = st.pool.begin().await?;
    let current: Option<(String, Uuid)> = sqlx::query_as(
        "SELECT number, host_id FROM boot_pairings WHERE tenant_id = $1 AND id = $2",
    )
    .bind(st.tenant_id)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let (expected, host_id) = current.ok_or(ApiError::NotFound)?;
    if !secrets::constant_time_eq(expected.as_bytes(), number.trim().as_bytes()) {
        return Err(ApiError::BadRequest(
            "the pairing number doesn't match the one shown for this machine".into(),
        ));
    }
    // A reinstall of a device the caller can't reach is refused.
    if let Some(h) = boot::host(&st.pool, st.tenant_id, host_id).await? {
        if let Some(d) = h.device_id {
            if let Some(dev) = devices::get(&st.pool, st.tenant_id, d).await? {
                if dev.status != "retired" && approve {
                    in_scope(dev.device_group_id)?;
                }
            }
        }
    }
    let p = boot::decide_pairing(
        &mut tx,
        st.tenant_id,
        id,
        approve,
        profile_id,
        hostname,
        &actor,
    )
    .await?
    .ok_or_else(|| ApiError::Conflict("the pairing is no longer waiting".into()))?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        if approve {
            "boot.pairing.approved"
        } else {
            "boot.pairing.rejected"
        },
        &format!("boot_pairing:{id}"),
        json!({"host_id": p.host_id, "kind": p.kind, "profile_id": profile_id, "hostname": hostname}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(p))
}

// ---- enrolment codes ---------------------------------------------------------------------------

pub async fn list_codes(State(st): State<AppState>) -> ApiResult<Json<Vec<boot::Code>>> {
    Ok(Json(boot::codes(&st.pool, st.tenant_id).await?))
}

#[derive(Deserialize)]
pub struct NewCode {
    profile_id: Uuid,
    #[serde(default)]
    description: Option<String>,
    /// Default 1; at most 500.
    #[serde(default)]
    max_uses: Option<i32>,
    /// Default 1 hour; at most 168 (7 days).
    #[serde(default)]
    hours: Option<i64>,
}

/// `XXXX-XXXX-XX`: 10 characters from a 32-letter alphabet without look-alikes (50 bits).
fn new_code() -> String {
    const A: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut r = rand::rngs::OsRng;
    let s: String = (0..10)
        .map(|_| A[r.gen_range(0..A.len())] as char)
        .collect();
    format!("{}-{}-{}", &s[0..4], &s[4..8], &s[8..10])
}

pub async fn create_code(
    State(st): State<AppState>,
    Json(b): Json<NewCode>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    check_len("description", b.description.as_deref(), 200)?;
    let uses = b.max_uses.unwrap_or(1);
    let hours = b.hours.unwrap_or(1);
    if !(1..=500).contains(&uses) || !(1..=168).contains(&hours) {
        return Err(ApiError::BadRequest(
            "`max_uses` must be 1-500 and `hours` 1-168".into(),
        ));
    }
    check_host_profile(&st, Some(b.profile_id), &None, None).await?;
    let code = new_code();
    let stored: String = code.chars().filter(|c| *c != '-').collect();
    let mut tx = st.pool.begin().await?;
    let actor = rbac::actor();
    let row = boot::insert_code(
        &mut tx,
        st.tenant_id,
        &secrets::hash_secret(&format!("mdmcode_{stored}")),
        b.description.as_deref(),
        b.profile_id,
        uses,
        Utc::now() + Duration::hours(hours),
        &actor,
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "boot.code.created",
        &format!("boot_code:{}", row.id),
        json!({"profile_id": b.profile_id, "max_uses": uses, "hours": hours}),
    )
    .await?;
    tx.commit().await?;
    // The code is shown once.
    let mut v = serde_json::to_value(&row).map_err(|e| ApiError::Internal(e.into()))?;
    v["code"] = json!(code);
    Ok((StatusCode::CREATED, Json(v)))
}

pub async fn revoke_code(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let mut tx = st.pool.begin().await?;
    if !boot::revoke_code(&mut tx, st.tenant_id, id).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "boot.code.revoked",
        &format!("boot_code:{id}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- sessions ----------------------------------------------------------------------------------

pub async fn list_sessions(State(st): State<AppState>) -> ApiResult<Json<Vec<boot::Session>>> {
    Ok(Json(boot::sessions(&st.pool, st.tenant_id).await?))
}

pub async fn get_session(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    let s = boot::session(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let events = boot::events(&st.pool, id).await?;
    Ok(Json(json!({"session": s, "events": events})))
}

pub async fn cancel_session(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let s = boot::session(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if s.finished_at.is_some() {
        return Err(ApiError::Conflict(
            "the install has already finished".into(),
        ));
    }
    let mut tx = st.pool.begin().await?;
    boot::set_session_status(&mut tx, id, "cancelled", Some("cancelled by an admin")).await?;
    if let Some(t) = s.enrollment_token_id {
        mdm_db::tokens::revoke(&mut tx, st.tenant_id, t).await?;
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "boot.session.cancelled",
        &format!("boot_session:{id}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- reinstall a device ------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct Reinstall {
    /// Default: the profile the device was last installed with.
    #[serde(default)]
    profile_id: Option<Uuid>,
    /// How long the arm lasts (default 24, at most 168).
    #[serde(default)]
    hours: Option<i64>,
}

/// `POST /api/v1/devices/{id}/reinstall`: the device's next network boot reinstalls it and
/// recovers it to its last known state (group, name, policy, apps, accounts). Single use.
pub async fn arm_reinstall(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<Reinstall>,
) -> ApiResult<Json<boot::Host>> {
    let dev = devices::get(&st.pool, st.tenant_id, id)
        .await?
        .filter(|d| d.status != "retired")
        .ok_or(ApiError::NotFound)?;
    if dev.platform == "android" {
        return Err(ApiError::BadRequest(
            "Android devices are not installed over the network".into(),
        ));
    }
    in_scope(dev.device_group_id)?;
    let hours = b.hours.unwrap_or(24);
    if !(1..=168).contains(&hours) {
        return Err(ApiError::BadRequest("`hours` must be 1-168".into()));
    }
    let mut tx = st.pool.begin().await?;
    // The boot host of this device: the one it was installed from, or one made from its serial.
    let host = match boot::host_for_device(&mut tx, st.tenant_id, id).await? {
        Some(h) => h,
        None => {
            let serial = dev
                .serial
                .clone()
                .filter(|s| devices::meaningful_serial(s))
                .ok_or_else(|| {
                    ApiError::BadRequest(
                        "this device has no usable serial number to recognise it at boot; register its MAC address under Network boot".into(),
                    )
                })?;
            boot::register_host(
                &mut tx,
                st.tenant_id,
                None,
                Some(&serial),
                &[],
                None,
                dev.hostname
                    .as_deref()
                    .filter(|h| render::valid_hostname(h)),
                Some(id),
            )
            .await?
        }
    };
    let profile_id = b
        .profile_id
        .or(host.profile_id)
        .or(host.reinstall_profile_id)
        .or({
            let last: Option<Uuid> = sqlx::query_scalar(
                "SELECT profile_id FROM boot_sessions WHERE host_id = $1 ORDER BY created_at DESC LIMIT 1",
            )
            .bind(host.id)
            .fetch_optional(&mut *tx)
            .await?;
            last
        })
        .ok_or_else(|| ApiError::BadRequest("choose a boot profile (`profile_id`)".into()))?;
    let p = boot::profile(&st.pool, st.tenant_id, profile_id)
        .await?
        .filter(|p| p.retired_at.is_none())
        .ok_or_else(|| ApiError::BadRequest("unknown boot profile".into()))?;
    check_arch(&st, &host, &p).await?;
    let os = boot::image(&st.pool, st.tenant_id, p.image_id)
        .await?
        .map(|i| i.os_family)
        .unwrap_or_default();
    if (os == "windows") != (dev.platform == "windows") {
        return Err(ApiError::BadRequest(format!(
            "profile `{}` installs {os}, but this is a {} device",
            p.name, dev.platform
        )));
    }
    let actor = rbac::actor();
    let until = Utc::now() + Duration::hours(hours);
    let h = boot::set_reinstall(
        &mut tx,
        st.tenant_id,
        host.id,
        Some(profile_id),
        Some(until),
        Some(&actor),
    )
    .await?
    .ok_or(ApiError::NotFound)?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "boot.reinstall.armed",
        &format!("device:{id}"),
        json!({"host_id": h.id, "profile_id": profile_id, "until": until}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(h))
}

pub async fn disarm_reinstall(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let dev = devices::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    in_scope(dev.device_group_id)?;
    let mut tx = st.pool.begin().await?;
    if let Some(h) = boot::host_for_device(&mut tx, st.tenant_id, id).await? {
        boot::set_reinstall(&mut tx, st.tenant_id, h.id, None, None, None).await?;
        audit::append(
            &mut tx,
            st.tenant_id,
            &rbac::actor(),
            "boot.reinstall.disarmed",
            &format!("device:{id}"),
            json!({"host_id": h.id}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    #[test]
    fn codes_look_right() {
        let c = super::new_code();
        assert_eq!(c.len(), 12);
        assert_eq!(c.matches('-').count(), 2);
        assert!(!c.contains('0') && !c.contains('O') && !c.contains('I') && !c.contains('1'));
    }
}
