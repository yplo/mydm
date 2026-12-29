// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Erasing Windows and Linux devices (docs/contracts/v1.md §53,
//! docs/design/erase-windows-and-linux-devices.md): whether a device can be erased, and the
//! signed parameters of its `wipe`. Security path: it erases disks, so every way to a `wipe` for
//! a computer (the command, a replacement, its later step) goes through [`params`].

use crate::{boot, rbac, AppState};
use axum::{
    extract::{Path, State},
    Json,
};
use mdm_core::erase::{support, File, How, Reinstall, Support, KEY};
use mdm_db::{boot as db, devices, erases};
use mdm_http::{ApiError, ApiResult};
use mdm_netboot::render;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use std::io::{Read, Seek, SeekFrom};
use uuid::Uuid;

/// Answer of `GET /api/v1/devices/{id}/erase`.
#[derive(Serialize)]
pub struct EraseView {
    /// `phone` (an ordinary wipe), `windows_reset`, `linux_reinstall`, `no` or `not_reported`.
    support: &'static str,
    /// Why not, in plain words.
    reason: Option<String>,
    /// Linux: a boot profile must be named (`boot_profile_id`).
    needs_boot_profile: bool,
    /// The last erase that began. `back_at`: the device called in again, so it didn't finish.
    last: Option<erases::Erase>,
}

const NOT_REPORTED: &str =
    "this computer's agent can't erase it, or hasn't said so yet: update the agent first";

/// Whether this device can be erased from here, and how far the last erase got.
pub async fn view(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<Json<EraseView>> {
    let d = devices::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let s = support(
        &d.platform,
        &erases::mdm_section(&st.pool, st.tenant_id, id).await?,
    );
    let (name, reason) = match &s {
        Support::Phone => ("phone", None),
        Support::Computer(How::WindowsReset) => ("windows_reset", None),
        Support::Computer(_) => ("linux_reinstall", None),
        Support::No(why) => ("no", Some(why.clone())),
        Support::NotReported => ("not_reported", Some(NOT_REPORTED.into())),
    };
    Ok(Json(EraseView {
        support: name,
        reason,
        needs_boot_profile: s == Support::Computer(How::LinuxReinstall),
        last: erases::get(&st.pool, st.tenant_id, id).await?,
    }))
}

/// How a computer would be erased (`None`: a phone), or a `409` that says why it can't be.
pub async fn check(st: &AppState, d: &devices::Device) -> ApiResult<Option<How>> {
    match support(
        &d.platform,
        &erases::mdm_section(&st.pool, st.tenant_id, d.id).await?,
    ) {
        Support::Phone => Ok(None),
        Support::Computer(how) => Ok(Some(how)),
        Support::No(why) => Err(ApiError::Conflict(format!("not erased: {why}"))),
        Support::NotReported => Err(ApiError::Conflict(format!("not erased: {NOT_REPORTED}"))),
    }
}

/// A Linux erase installs an OS: the caller also needs `boot.approve` and a profile that fits.
pub async fn check_profile(
    st: &AppState,
    d: &devices::Device,
    how: Option<How>,
    profile_id: Option<Uuid>,
) -> ApiResult<()> {
    if how != Some(How::LinuxReinstall) {
        return match profile_id {
            None => Ok(()),
            Some(_) => Err(ApiError::BadRequest(
                "a boot profile is only for erasing Linux computers".into(),
            )),
        };
    }
    if !rbac::grants("boot.approve") {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message: "your role does not allow installing an operating system over the network",
        });
    }
    profile(st, d, profile_id).await.map(|_| ())
}

async fn profile(
    st: &AppState,
    d: &devices::Device,
    profile_id: Option<Uuid>,
) -> ApiResult<(db::Profile, db::Image)> {
    let id = profile_id.ok_or_else(|| {
        ApiError::BadRequest(
            "choose the boot profile this Linux computer is reinstalled with (`boot_profile_id`)"
                .into(),
        )
    })?;
    let p = db::profile(&st.pool, st.tenant_id, id)
        .await?
        .filter(|p| p.retired_at.is_none())
        .ok_or_else(|| ApiError::BadRequest("unknown boot profile".into()))?;
    boot::check_same_os(st, &p, &d.platform).await?;
    let image = db::image(&st.pool, st.tenant_id, p.image_id)
        .await?
        .filter(|i| i.retired_at.is_none())
        .ok_or_else(|| ApiError::BadRequest("the boot profile's image is gone".into()))?;
    // Fedora's netinstall image has no packages: it only installs a container image (bootc).
    let settings: render::ProfileSettings =
        serde_json::from_value(p.settings.clone()).unwrap_or_default();
    if image.os_family == "fedora" && settings.bootc_image.is_empty() {
        return Err(ApiError::BadRequest(
            "this boot profile has no container image to install".into(),
        ));
    }
    // Debian's installer needs the ISO's loop driver as a second initrd, which network boot loads
    // but the computer's own GRUB doesn't get yet (TODO.md, "Erase a Debian computer").
    if image.os_family == "debian" {
        return Err(ApiError::BadRequest(
            "Debian boot profiles can't erase a computer yet: reinstall it from the network instead"
                .into(),
        ));
    }
    Ok((p, image))
}

/// The signed parameters of a `wipe` for this device. Never taken from a request: the installer's
/// files are read from the boot image in the content store and named by their hash.
pub async fn params(
    st: &AppState,
    conn: &mut PgConnection,
    d: &devices::Device,
    profile_id: Option<Uuid>,
) -> ApiResult<Value> {
    if check(st, d).await? != Some(How::LinuxReinstall) {
        return Ok(json!({}));
    }
    let (p, image) = profile(st, d, profile_id).await?;
    // The machine the install session is made for when the device starts.
    let host = boot::host_of_device(conn, st.tenant_id, d).await?;
    boot::check_arch(st, &host, &p).await?;
    let base = st.netboot_url.as_deref().ok_or_else(|| {
        ApiError::Conflict(
            "erasing Linux computers needs network boot on the server (MDM_NETBOOT_URL)".into(),
        )
    })?;
    let (dk, di) = render::default_boot_files(&image.os_family, image.arch.as_deref())
        .ok_or_else(|| ApiError::BadRequest("this boot image can't be installed".into()))?;
    let kernel_path = image.kernel_path.clone().unwrap_or_else(|| dk.into());
    let initrd_path = image.initrd_path.clone().unwrap_or_else(|| di.into());
    let settings: render::ProfileSettings =
        serde_json::from_value(p.settings.clone()).unwrap_or_default();
    let image_id = image.id.to_string();
    let cmdline = render::installer_cmdline(&render::BootTarget {
        base,
        os_family: &image.os_family,
        arch: image.arch.as_deref(),
        windows_version: None,
        image_id: &image_id,
        kernel_path: &kernel_path,
        initrd_path: &initrd_path,
        session_key: KEY,
        title: "",
        profile: &p.name,
        os_label: "",
        hostname: "",
        ipv6: false,
        countdown_secs: 0,
        serial_console: settings.serial_console,
        loop_udeb: None,
    })
    .map_err(ApiError::BadRequest)?;
    let iso = st
        .content
        .as_ref()
        .and_then(|s| s.path(&image.sha256))
        .ok_or_else(|| ApiError::Conflict("the boot image's file is missing".into()))?;
    let (kernel, initrd) = tokio::task::spawn_blocking(move || {
        Ok::<_, String>((hash(&iso, &kernel_path)?, hash(&iso, &initrd_path)?))
    })
    .await
    .map_err(|e| ApiError::Internal(e.into()))?
    .map_err(ApiError::Conflict)?;
    let r = Reinstall {
        profile_id: p.id,
        kernel,
        initrd,
        cmdline,
    };
    r.validate().map_err(ApiError::Conflict)?;
    Ok(json!({ "reinstall": r }))
}

/// SHA-256 and size of one file inside an installation ISO.
fn hash(iso: &std::path::Path, path: &str) -> Result<File, String> {
    let bad = |e: &dyn std::fmt::Display| format!("the boot image's {path} can't be read: {e}");
    let f = mdm_netboot::media::Media::open(iso)
        .and_then(|mut m| m.file(path))
        .map_err(|e| bad(&e))?
        .ok_or_else(|| bad(&"it isn't in the image"))?;
    let mut h = Sha256::new();
    if let Some(data) = &f.data {
        h.update(data);
    } else {
        let mut file = std::fs::File::open(iso).map_err(|e| bad(&e))?;
        let mut buf = vec![0u8; 1 << 20];
        for e in &f.extents {
            file.seek(SeekFrom::Start(e.offset)).map_err(|e| bad(&e))?;
            let mut left = e.size;
            while left > 0 {
                let want = left.min(buf.len() as u64) as usize;
                file.read_exact(&mut buf[..want]).map_err(|e| bad(&e))?;
                h.update(&buf[..want]);
                left -= want as u64;
            }
        }
    }
    Ok(File {
        sha256: format!("{:x}", h.finalize()),
        size: f.size,
    })
}
