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

use crate::policy::issue_command;
use crate::rbac;
use crate::AppState;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Duration, Utc};
use mdm_core::network_boot::{self, Action, Obstacle, Restart};
use mdm_core::policy::CommandType;
use mdm_core::secrets;
use mdm_db::{apps, audit, boot, commands, devices, groups};
use mdm_http::{check_len, ApiError, ApiResult};
use mdm_netboot::render::{self, ProfileSettings};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::PgConnection;
use uuid::Uuid;

/// `fedora`: a Fedora netinstall ISO, the installer for container images (bootc, e.g. Bazzite).
pub(crate) const OS_FAMILIES: &[&str] =
    &["ubuntu", "rocky", "fedora", "debian", "windows", "other"];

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
    let img = add_image(&st, b).await?;
    Ok((StatusCode::CREATED, Json(img)))
}

/// Checks the ISO and records it as a boot image (the upload endpoint and staging's downloads).
async fn add_image(st: &AppState, b: NewImage) -> ApiResult<boot::Image> {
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
    Ok(img)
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
pub(crate) async fn check_arch(
    st: &AppState,
    host: &boot::Host,
    profile: &boot::Profile,
) -> ApiResult<()> {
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

#[derive(Deserialize)]
pub struct ManagedAdminQuery {
    /// `windows` or `linux`.
    platform: String,
    /// The profile's device group; left out: the platform's default group.
    #[serde(default)]
    device_group_id: Option<Uuid>,
}

/// Answer of `GET /api/v1/boot/managed-admin`.
#[derive(Serialize)]
pub struct ManagedAdmin {
    /// `None`: no policy makes one, and an install with `managed_admin` creates no account.
    pub name: Option<String>,
}

/// `GET /api/v1/boot/managed-admin?platform=&device_group_id=`: the administrator a network
/// install with `managed_admin` makes, from the policies of the group.
pub async fn managed_admin(
    State(st): State<AppState>,
    Query(q): Query<ManagedAdminQuery>,
) -> ApiResult<Json<ManagedAdmin>> {
    if let Some(g) = q.device_group_id {
        in_scope(Some(g))?;
    }
    let name =
        mdm_db::company_admin::managed_name(&st.pool, st.tenant_id, q.device_group_id, &q.platform)
            .await?;
    Ok(Json(ManagedAdmin { name }))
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
    .map_err(profile_name_taken)?;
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

fn profile_name_taken(e: sqlx::Error) -> ApiError {
    match &e {
        sqlx::Error::Database(d) if d.is_unique_violation() => {
            ApiError::Conflict("a boot profile with that name exists".into())
        }
        _ => e.into(),
    }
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
    .await
    .map_err(profile_name_taken)?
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

/// A machine with what MyDM knows about it.
#[derive(Serialize)]
pub struct HostView {
    #[serde(flatten)]
    host: boot::Host,
    /// The active device this machine is: installed from the network, or enrolled by itself and
    /// recognised by its serial number. Its name is left out for callers who can't see its group.
    device: Option<boot::HostDevice>,
    /// The boot profile of its latest network install.
    last_profile_id: Option<Uuid>,
}

/// Every machine that booted from the network or was registered, with its device and profiles.
pub async fn list_hosts(State(st): State<AppState>) -> ApiResult<Json<Vec<HostView>>> {
    let hosts = boot::hosts(&st.pool, st.tenant_id).await?;
    let mut devices = boot::host_devices(&st.pool, st.tenant_id).await?;
    let last = boot::last_profiles(&st.pool, st.tenant_id).await?;
    let out = hosts.into_iter().map(|host| {
        let mut device = devices.remove(&host.id);
        if let Some(d) = device.as_mut() {
            if in_scope(d.device_group_id).is_err() {
                d.hostname = None;
            }
        }
        HostView {
            device,
            last_profile_id: last.get(&host.id).copied(),
            host,
        }
    });
    Ok(Json(out.collect()))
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

pub(crate) async fn check_host_profile(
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

/// What a machine to register is known by: its SMBIOS UUID and serial number, brought to the form
/// the boot loader's are kept in and left out where they mean nothing, and its MAC addresses.
pub(crate) fn identity(
    smbios_uuid: Option<&str>,
    serial: Option<&str>,
    macs: &[String],
) -> ApiResult<(boot::Facts, Vec<String>)> {
    let fact = |k: &str, v: &str| {
        mdm_device_facts(&std::collections::HashMap::from([(
            k.to_string(),
            v.to_string(),
        )]))
    };
    let f = boot::Facts {
        smbios_uuid: smbios_uuid.and_then(|u| fact("uuid", u).smbios_uuid),
        serial: serial.and_then(|s| fact("serial", s).serial),
        ..Default::default()
    };
    let good: Vec<String> = macs.iter().filter_map(|m| fact("mac", m).mac).collect();
    if good.len() != macs.len() || good.len() > 8 {
        return Err(ApiError::BadRequest(
            "`macs` must be up to 8 MAC addresses".into(),
        ));
    }
    if f.smbios_uuid.is_none() && f.serial.is_none() && good.is_empty() {
        return Err(ApiError::BadRequest(
            "give a meaningful serial, an SMBIOS UUID or a MAC address".into(),
        ));
    }
    Ok((f, good))
}

/// Register hardware in advance: the next boot installs with the profile, nobody at the keyboard.
pub async fn register_host(
    State(st): State<AppState>,
    Json(b): Json<HostBody>,
) -> ApiResult<(StatusCode, Json<boot::Host>)> {
    let (f, macs) = identity(b.smbios_uuid.as_deref(), b.serial.as_deref(), &b.macs)?;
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

#[derive(Deserialize)]
pub struct Assign {
    /// The boot profile; null takes the assigned one away.
    #[serde(default)]
    profile_id: Option<Uuid>,
    /// Machines from the hardware list.
    #[serde(default)]
    host_ids: Vec<Uuid>,
    /// Enrolled devices, also ones that never booted from the network.
    #[serde(default)]
    device_ids: Vec<Uuid>,
}

/// A machine or device the profile was not assigned to.
#[derive(Serialize)]
pub struct Refused {
    /// The ID as given in `host_ids` or `device_ids`.
    id: Uuid,
    reason: String,
}

#[derive(Serialize)]
pub struct Assigned {
    assigned: Vec<boot::Host>,
    refused: Vec<Refused>,
}

/// Assign a boot profile to machines that are already known. A machine without an enrolled device
/// installs with it at its next network boot (its disk is erased); an enrolled device keeps
/// running and is only reinstalled with it once someone arms a reinstall.
pub async fn assign_profile(
    State(st): State<AppState>,
    Json(b): Json<Assign>,
) -> ApiResult<Json<Assigned>> {
    let n = b.host_ids.len() + b.device_ids.len();
    if n == 0 || n > 500 {
        return Err(ApiError::BadRequest(
            "give 1 to 500 machines in `host_ids` and `device_ids`".into(),
        ));
    }
    check_host_profile(&st, b.profile_id, &None, None).await?;
    let mut out = Assigned {
        assigned: vec![],
        refused: vec![],
    };
    let ids =
        (b.host_ids.iter().map(|i| (*i, false))).chain(b.device_ids.iter().map(|i| (*i, true)));
    for (id, is_device) in ids {
        // One transaction per machine, so a refused one leaves nothing behind.
        let mut tx = st.pool.begin().await?;
        match assign_one(&st, &mut tx, id, is_device, b.profile_id).await {
            Ok(h) => {
                tx.commit().await?;
                out.assigned.push(h);
            }
            Err(ApiError::BadRequest(reason)) => out.refused.push(Refused { id, reason }),
            Err(ApiError::NotFound) => out.refused.push(Refused {
                id,
                reason: "not found".into(),
            }),
            Err(ApiError::Forbidden { message, .. }) => out.refused.push(Refused {
                id,
                reason: message.into(),
            }),
            Err(e) => return Err(e),
        }
    }
    Ok(Json(out))
}

async fn assign_one(
    st: &AppState,
    conn: &mut PgConnection,
    id: Uuid,
    is_device: bool,
    profile_id: Option<Uuid>,
) -> ApiResult<boot::Host> {
    let (host, device) = if is_device {
        let dev = installable_device(st, id).await?;
        let host = host_of_device(conn, st.tenant_id, &dev).await?;
        let d = boot::HostDevice {
            id,
            hostname: dev.hostname,
            platform: dev.platform,
            device_group_id: dev.device_group_id,
        };
        (host, Some(d))
    } else {
        let host = boot::host(&st.pool, st.tenant_id, id)
            .await?
            .ok_or(ApiError::NotFound)?;
        let device = boot::host_device(conn, st.tenant_id, id).await?;
        (host, device)
    };
    if let Some(d) = &device {
        in_scope(d.device_group_id)?;
        // A device that enrolled by itself: from now on the boot menu knows the machine as it.
        if host.device_id != Some(d.id) {
            boot::link_device(conn, host.id, d.id).await?;
        }
    }
    if let Some(pid) = profile_id {
        let p = boot::profile(&st.pool, st.tenant_id, pid)
            .await?
            .ok_or(ApiError::NotFound)?;
        check_arch(st, &host, &p).await?;
        if let Some(d) = &device {
            check_same_os(st, &p, &d.platform).await?;
        }
    }
    // `registered` makes a machine without a device install by itself. An enrolled device doesn't
    // get it here: retiring the device later must not make its next network boot erase the disk.
    let registered = profile_id.is_some() && device.is_none();
    let h = boot::update_host(
        conn,
        st.tenant_id,
        host.id,
        registered,
        profile_id,
        host.hostname.as_deref(),
    )
    .await?
    .ok_or(ApiError::NotFound)?;
    audit::append(
        conn,
        st.tenant_id,
        &rbac::actor(),
        "boot.host.assign",
        &format!("boot_host:{}", h.id),
        json!({"profile_id": profile_id, "device_id": h.device_id, "registered": h.registered}),
    )
    .await?;
    Ok(h)
}

pub async fn delete_host(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let device = boot::host(&st.pool, st.tenant_id, id)
        .await?
        .and_then(|h| h.device_id);
    let mut tx = st.pool.begin().await?;
    if !boot::delete_host(&mut tx, st.tenant_id, id).await? {
        return Err(ApiError::NotFound);
    }
    // Its armed reinstall went with it.
    if let Some(d) = device {
        take_back_network_start(&st, &mut tx, d).await?;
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

#[derive(Serialize)]
pub struct PairingView {
    #[serde(flatten)]
    pairing: boot::Pairing,
    /// The machine that shows the pairing code.
    host: Option<boot::Host>,
}

pub async fn list_pairings(State(st): State<AppState>) -> ApiResult<Json<Vec<PairingView>>> {
    let pairings = boot::pairings(&st.pool, st.tenant_id).await?;
    let hosts = boot::hosts(&st.pool, st.tenant_id).await?;
    let out = pairings
        .into_iter()
        .map(|p| PairingView {
            host: hosts.iter().find(|h| h.id == p.host_id).cloned(),
            pairing: p,
        })
        .collect();
    Ok(Json(out))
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

#[derive(Serialize)]
pub struct NewCodeOut {
    #[serde(flatten)]
    row: boot::Code,
    /// The code itself, in this answer only.
    code: String,
}

pub async fn create_code(
    State(st): State<AppState>,
    Json(b): Json<NewCode>,
) -> ApiResult<(StatusCode, Json<NewCodeOut>)> {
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
    Ok((StatusCode::CREATED, Json(NewCodeOut { row, code })))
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

#[derive(Serialize)]
pub struct SessionDetail {
    session: boot::Session,
    events: Vec<boot::Event>,
}

pub async fn get_session(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<SessionDetail>> {
    let s = boot::session(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let events = boot::events(&st.pool, id).await?;
    Ok(Json(SessionDetail { session: s, events }))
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

/// An enrolled device that can be installed over the network.
async fn installable_device(st: &AppState, id: Uuid) -> ApiResult<devices::Device> {
    let dev = devices::get(&st.pool, st.tenant_id, id)
        .await?
        .filter(|d| d.status != "retired")
        .ok_or(ApiError::NotFound)?;
    if dev.platform == "android" {
        return Err(ApiError::BadRequest(
            "Android devices are not installed over the network".into(),
        ));
    }
    Ok(dev)
}

/// The machine of a device: the one it was installed from, one that booted from the network with
/// its serial number, or a new entry made from that serial.
pub(crate) async fn host_of_device(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    dev: &devices::Device,
) -> ApiResult<boot::Host> {
    if let Some(h) = boot::host_for_device(conn, tenant_id, dev.id).await? {
        return Ok(h);
    }
    let serial = dev
        .serial
        .as_deref()
        .map(str::trim)
        // At boot a machine gives only its system serial number, never its mainboard's.
        .filter(|s| dev.serial_source.is_none() && devices::meaningful_serial(s))
        .ok_or_else(|| {
            ApiError::BadRequest(
                "this device has no usable serial number to recognise it at boot; register its MAC address under Network boot".into(),
            )
        })?;
    if let Some(mut h) = boot::unlinked_host_by_serial(conn, tenant_id, serial).await? {
        boot::link_device(conn, h.id, dev.id).await?;
        h.device_id = Some(dev.id);
        return Ok(h);
    }
    // The machine's own name, not one an admin chose for MyDM's pages.
    let hostname = dev.reported_hostname.as_deref();
    Ok(boot::register_host(
        conn,
        tenant_id,
        None,
        Some(serial),
        &[],
        None,
        hostname.filter(|h| render::valid_hostname(h)),
        Some(dev.id),
    )
    .await?)
}

/// A device keeps its record when it is reinstalled, so its profile must be for its own OS family.
pub(crate) async fn check_same_os(
    st: &AppState,
    p: &boot::Profile,
    platform: &str,
) -> ApiResult<()> {
    let os = boot::image(&st.pool, st.tenant_id, p.image_id)
        .await?
        .map(|i| i.os_family)
        .unwrap_or_default();
    if (os == "windows") != (platform == "windows") {
        return Err(ApiError::BadRequest(format!(
            "profile `{}` installs {os}, but this is a {platform} device",
            p.name
        )));
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct Reinstall {
    /// Default: the profile the device was last installed with.
    #[serde(default)]
    profile_id: Option<Uuid>,
    /// How long the arm lasts (default 24, at most 168).
    #[serde(default)]
    hours: Option<i64>,
    /// Also have the agent start the computer from the network once (UEFI). Refused, with nothing
    /// armed, when `GET` on this path names an `obstacle`. Also needs `device.wipe`. Default: somebody starts it by hand.
    #[serde(default)]
    network_start: bool,
    /// With `network_start`: `now` restarts the computer in a minute; `never` (default) waits
    /// until somebody restarts it.
    #[serde(default)]
    restart: Restart,
}

/// `POST /api/v1/devices/{id}/reinstall`: the device's next network boot reinstalls it and
/// recovers it to its last known state (group, name, policy, apps, accounts). Single use.
pub async fn arm_reinstall(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<Reinstall>,
) -> ApiResult<Json<boot::Host>> {
    let dev = installable_device(&st, id).await?;
    in_scope(dev.device_group_id)?;
    // Without a person at the computer this is a remote wipe, so it needs the same right.
    if b.network_start
        && !rbac::PRINCIPAL
            .try_with(|p| p.role.grants("device.wipe"))
            .unwrap_or(false)
    {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message: "your role can arm a reinstall, but not start it remotely: that erases the device, which needs the permission to wipe devices",
        });
    }
    let hours = b.hours.unwrap_or(24);
    if !(1..=168).contains(&hours) {
        return Err(ApiError::BadRequest("`hours` must be 1-168".into()));
    }
    let mut tx = st.pool.begin().await?;
    let host = host_of_device(&mut tx, st.tenant_id, &dev).await?;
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
    check_same_os(&st, &p, &dev.platform).await?;
    if b.network_start {
        if let Some(o) = network_start_facts(&st, id).await?.obstacle {
            return Err(ApiError::Conflict(format!(
                "MyDM can't start this computer from the network: {}",
                o.text()
            )));
        }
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
        json!({"host_id": h.id, "profile_id": profile_id, "until": until,
            "network_start": b.network_start, "restart": b.network_start.then_some(b.restart)}),
    )
    .await?;
    if b.network_start {
        // The new command replaces one from an earlier arm.
        commands::withdraw_network_start(&mut tx, id).await?;
        let params = json!(network_boot::Params {
            action: Action::Set,
            until: Some(until),
            restart: b.restart,
        });
        let ty = CommandType::NetworkBootOnce;
        issue_command(&st, &mut tx, id, ty, &params, hours * 3600).await?;
    } else {
        take_back_network_start(&st, &mut tx, id).await?;
    }
    tx.commit().await?;
    Ok(Json(h))
}

/// What the agent last reported about starting from the network, and what stands in the way.
struct NetworkStartFacts {
    report: Option<network_boot::Report>,
    reported_at: Option<DateTime<Utc>>,
    obstacle: Option<Obstacle>,
}

async fn network_start_facts(st: &AppState, device_id: Uuid) -> ApiResult<NetworkStartFacts> {
    let rows: Vec<(String, Value, DateTime<Utc>)> = sqlx::query_as(
        "SELECT i.section, i.data, i.updated_at FROM device_inventory i JOIN devices d ON d.id = i.device_id
          WHERE d.tenant_id = $1 AND i.device_id = $2 AND i.section IN ('mdm', $3)",
    )
    .bind(st.tenant_id)
    .bind(device_id)
    .bind(network_boot::SECTION)
    .fetch_all(&st.pool)
    .await?;
    let able = rows.iter().any(|(s, v, _)| {
        s == "mdm"
            && v["capabilities"]
                .as_array()
                .is_some_and(|c| c.iter().any(|c| c == network_boot::CAPABILITY))
    });
    // An agent that went back to an older release leaves its last report behind.
    let own = rows
        .into_iter()
        .find(|(s, _, _)| able && s == network_boot::SECTION);
    let reported_at = own.as_ref().map(|(_, _, at)| *at);
    let report = own.and_then(|(_, v, _)| serde_json::from_value(v).ok());
    Ok(NetworkStartFacts {
        obstacle: network_boot::obstacle(report.as_ref()),
        report,
        reported_at,
    })
}

/// The reinstall is off: a command the device hasn't fetched is withdrawn, and one it may have
/// carried out is undone.
async fn take_back_network_start(
    st: &AppState,
    tx: &mut PgConnection,
    device_id: Uuid,
) -> ApiResult<()> {
    let Some(until) = commands::network_start_until(tx, device_id).await? else {
        return Ok(());
    };
    commands::withdraw_network_start(tx, device_id).await?;
    let params = json!(network_boot::Params {
        action: Action::Clear,
        until: None,
        restart: Restart::Never,
    });
    // After that time the agent takes the entry out by itself.
    let ttl = (until - Utc::now()).num_seconds().max(60);
    let ty = CommandType::NetworkBootOnce;
    issue_command(st, tx, device_id, ty, &params, ttl).await?;
    Ok(())
}

/// Where the one-time start from the network stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StartState {
    /// The agent hasn't fetched it yet.
    Waiting,
    /// The computer's next start is from the network.
    Set,
    /// The start was used, but the computer didn't reach MyDM's boot menu.
    Missed,
    /// The agent could not set it; `detail` says why.
    Failed,
}

#[derive(Debug, Serialize)]
pub struct NetworkStart {
    state: StartState,
    restart: Restart,
    detail: Option<String>,
    asked_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct ReinstallView {
    /// The reinstall waits for the next network boot until then; `null`: none is armed.
    armed_until: Option<DateTime<Utc>>,
    /// Why MyDM can't start this computer from the network; `null`: it can.
    obstacle: Option<Obstacle>,
    /// The same in words.
    obstacle_text: Option<String>,
    /// The firmware's network entry the agent would use.
    entry: Option<network_boot::Entry>,
    reported_at: Option<DateTime<Utc>>,
    /// The one-time start asked for with this reinstall.
    network_start: Option<NetworkStart>,
}

/// `GET /api/v1/devices/{id}/reinstall`: whether a reinstall is armed, and whether MyDM can start
/// the computer from the network for it.
pub async fn reinstall_view(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<ReinstallView>> {
    let dev = installable_device(&st, id).await?;
    in_scope(dev.device_group_id)?;
    let facts = network_start_facts(&st, id).await?;
    let mut conn = st.pool.acquire().await?;
    let armed_until = boot::host_for_device(&mut conn, st.tenant_id, id)
        .await?
        .and_then(|h| h.reinstall_until)
        .filter(|u| *u > Utc::now());
    drop(conn);
    let last = match armed_until {
        Some(_) => commands::last_network_start(&st.pool, st.tenant_id, id).await?,
        None => None,
    };
    let set_until = facts.report.as_ref().and_then(|r| r.set_until);
    let network_start = last.and_then(|c| {
        let params: network_boot::Params = serde_json::from_value(c.params).ok()?;
        // Taken back: this reinstall was armed without one.
        if params.action != Action::Set {
            return None;
        }
        let state = match c.status.as_str() {
            "queued" | "pending" => StartState::Waiting,
            // The agent sends its report in the round that sets the start, and again once the
            // firmware has used it.
            "done" if set_until.is_none() && facts.reported_at > c.acked_at => StartState::Missed,
            "done" => StartState::Set,
            "expired" => return None,
            _ => StartState::Failed,
        };
        Some(NetworkStart {
            state,
            restart: params.restart,
            detail: c.result_detail,
            asked_at: c.issued_at,
        })
    });
    Ok(Json(ReinstallView {
        armed_until,
        obstacle: facts.obstacle,
        obstacle_text: facts.obstacle.map(|o| o.text().into()),
        entry: facts.report.and_then(|r| r.entry),
        reported_at: facts.reported_at,
        network_start,
    }))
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
        take_back_network_start(&st, &mut tx, id).await?;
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

// ---- downloaded boot images ---------------------------------------------------------------------

#[derive(Serialize)]
pub struct PresetView {
    id: String,
    name: String,
    os_family: String,
    arch: String,
    approx_mb: u64,
    base_url: String,
    /// Its latest download, if any.
    download: Option<mdm_db::boot_downloads::Download>,
}

#[derive(Serialize)]
pub struct PresetList {
    presets: Vec<PresetView>,
}

/// `GET /api/v1/boot/image-presets`: the bundled Linux boot images (schema/boot-images), each with
/// its latest download.
pub async fn list_image_presets(State(st): State<AppState>) -> ApiResult<Json<PresetList>> {
    let downloads = mdm_db::boot_downloads::list(&st.pool, st.tenant_id).await?;
    let presets = mdm_feeds::boot_images::all()
        .into_iter()
        .map(|p| {
            let last = downloads
                .iter()
                .find(|d| d.preset_id.as_deref() == Some(p.id.as_str()));
            PresetView {
                download: last.cloned(),
                id: p.id,
                name: p.name,
                os_family: p.os_family,
                arch: p.arch,
                approx_mb: p.approx_mb,
                base_url: p.base_url,
            }
        })
        .collect();
    Ok(Json(PresetList { presets }))
}

#[derive(Serialize)]
pub struct DownloadList {
    downloads: Vec<mdm_db::boot_downloads::Download>,
}

/// `GET /api/v1/boot/downloads`: boot images staging downloads or has downloaded.
pub async fn list_downloads(State(st): State<AppState>) -> ApiResult<Json<DownloadList>> {
    let downloads = mdm_db::boot_downloads::list(&st.pool, st.tenant_id).await?;
    Ok(Json(DownloadList { downloads }))
}

#[derive(Deserialize)]
pub struct DownloadBody {
    /// A bundled preset's id (`GET /api/v1/boot/image-presets`).
    #[serde(default)]
    preset_id: Option<String>,
    /// Or an extra image: `ubuntu`, `debian`, `rocky` or `fedora` (never Windows) …
    #[serde(default)]
    os_family: Option<String>,
    /// … its `https://` ISO URL …
    #[serde(default)]
    url: Option<String>,
    /// … and its SHA-256, or the `https://` URL of a checksum list signed by a bundled key.
    #[serde(default)]
    check: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

/// `POST /api/v1/boot/downloads`: has staging download a boot image, check it and add it.
pub async fn queue_download(
    State(st): State<AppState>,
    Json(b): Json<DownloadBody>,
) -> ApiResult<(StatusCode, Json<mdm_db::boot_downloads::Download>)> {
    check_len("name", b.name.as_deref(), 100)?;
    let actor = rbac::actor();
    let mut tx = st.pool.begin().await?;
    let d = queue_one(&mut tx, &st, &b, &actor)
        .await?
        .ok_or_else(|| ApiError::Conflict("that image is already being downloaded".into()))?;
    tx.commit().await?;
    Ok((StatusCode::ACCEPTED, Json(d)))
}

/// Queues one download inside `tx` (also the demo's first start). `None`: already queued.
pub(crate) async fn queue_one(
    tx: &mut sqlx::PgConnection,
    st: &AppState,
    b: &DownloadBody,
    actor: &str,
) -> ApiResult<Option<mdm_db::boot_downloads::Download>> {
    let (preset, extra) = match (&b.preset_id, &b.url) {
        (Some(id), None) => {
            let p = mdm_feeds::boot_images::all()
                .into_iter()
                .find(|p| &p.id == id)
                .ok_or_else(|| ApiError::BadRequest(format!("no bundled boot image `{id}`")))?;
            (Some(p), None)
        }
        (None, Some(url)) => {
            let spec = format!(
                "{}|{}|{}",
                b.os_family.as_deref().unwrap_or_default(),
                url,
                b.check.as_deref().unwrap_or_default()
            );
            let mut e = mdm_feeds::boot_images::parse_extra(&spec)
                .map_err(|e| ApiError::BadRequest(e.replace("MDM_DEMO_BOOT_IMAGES: ", "")))?;
            (None, e.pop())
        }
        _ => {
            return Err(ApiError::BadRequest(
                "give either `preset_id`, or `os_family`, `url` and `check`".into(),
            ))
        }
    };
    let (name, family) = match (&preset, &extra) {
        (Some(p), _) => (
            b.name.clone().unwrap_or_else(|| p.name.clone()),
            p.os_family.clone(),
        ),
        (None, Some(e)) => (
            b.name
                .clone()
                .unwrap_or_else(|| e.url.rsplit('/').next().unwrap_or("ISO").to_string()),
            e.os_family.clone(),
        ),
        _ => return Err(ApiError::BadRequest("nothing to download".into())),
    };
    let d = mdm_db::boot_downloads::queue(
        &mut *tx,
        st.tenant_id,
        &mdm_db::boot_downloads::NewDownload {
            preset_id: preset.as_ref().map(|p| p.id.as_str()),
            name: &name,
            os_family: &family,
            source_url: extra.as_ref().map(|e| e.url.as_str()),
            source_check: extra.as_ref().map(|e| e.check.as_str()),
            requested_by: actor,
        },
    )
    .await?;
    if let Some(d) = &d {
        audit::append(
            &mut *tx,
            st.tenant_id,
            actor,
            "boot.image.download",
            &format!("boot_download:{}", d.id),
            json!({"name": d.name, "preset": d.preset_id, "url": d.source_url}),
        )
        .await?;
    }
    Ok(d)
}

/// Body for a demo or wizard download of a preset.
pub(crate) fn preset_body(id: &str) -> DownloadBody {
    DownloadBody {
        preset_id: Some(id.into()),
        os_family: None,
        url: None,
        check: None,
        name: None,
    }
}

/// Body for an extra image (`MDM_DEMO_BOOT_IMAGES`).
pub(crate) fn extra_body(e: &mdm_feeds::boot_images::Extra) -> DownloadBody {
    DownloadBody {
        preset_id: None,
        os_family: Some(e.os_family.clone()),
        url: Some(e.url.clone()),
        check: Some(e.check.clone()),
        name: None,
    }
}

/// Adds a download's ISO, now in the content store, as a boot image (checked like an upload).
pub(crate) async fn add_stored(
    st: &AppState,
    d: &mdm_db::boot_downloads::Download,
    sha256: &str,
) -> ApiResult<boot::Image> {
    let body = NewImage {
        name: d.name.clone(),
        os_family: d.os_family.clone(),
        version: None,
        sha256: sha256.into(),
        kernel_path: None,
        initrd_path: None,
        arch: None,
    };
    add_image(st, body).await
}

/// Adds the ISOs staging stored as boot images (checked like an upload). Returns how many.
pub async fn add_downloaded(st: &AppState) -> anyhow::Result<usize> {
    let mut added = 0;
    for d in mdm_db::boot_downloads::stored(&st.pool, st.tenant_id).await? {
        let Some(sha256) = d.sha256.clone() else {
            continue;
        };
        match add_stored(st, &d, &sha256).await {
            Ok(img) => {
                let mut conn = st.pool.acquire().await?;
                mdm_db::boot_downloads::set_added(&mut conn, st.tenant_id, d.id, img.id).await?;
                tracing::info!(image = %img.name, "downloaded boot image added");
                added += 1;
            }
            Err(e) => {
                let msg = match e {
                    ApiError::BadRequest(m) => m,
                    e => format!("{e:?}"),
                };
                tracing::warn!(image = %d.name, error = %msg, "downloaded boot image refused");
                mdm_db::boot_downloads::set_failed(&st.pool, st.tenant_id, d.id, &msg).await?;
            }
        }
    }
    Ok(added)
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
