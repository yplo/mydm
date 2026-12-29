// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `/boot/v1`: the network boot API that PXE clients reach through netboot.xyz
//! (PLAN.md, Network boot installs and recovery (PXE)).
//!
//! Nothing here is authenticated: boot clients have no credential. So:
//! - a disk is only wiped for an armed reinstall, registered hardware, an approved pairing or a
//!   valid enrolment code, never for a MAC address alone;
//! - session and pairing URLs carry 128-bit keys (stored hashed), are bound to the client address
//!   that booted and expire; answer files hold no passwords, only a single-use enrollment token
//!   bound to the session's hardware and device group;
//! - enrolment codes travel in a POST body, never in a URL.
//!
//! Each boot address belongs to one tenant (`MDM_NETBOOT_TENANT`, default the default tenant).
//! Interim: the TFTP listener (`MDM_NETBOOT_TFTP_LISTEN`) and the optional proxyDHCP listener
//! (`MDM_NETBOOT_PROXYDHCP_LISTEN`) run in this process until `mdm-netboot` is its own service.

use crate::AppState;
use axum::{
    body::Body,
    extract::{ConnectInfo, FromRequestParts, Path, Query, State},
    http::{header, request::Parts, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Form, Router,
};
use chrono::{Duration, Utc};
use mdm_core::secrets;
use mdm_db::{audit, boot, devices, tokens};
use mdm_http::{ApiError, ApiResult};
use mdm_netboot::render::{self, ProfileSettings};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::PgConnection;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use uuid::Uuid;

/// Network boot settings (env: `MDM_NETBOOT_URL`, `MDM_NETBOOT_TENANT`, `MDM_NETBOOT_UPSTREAM`,
/// `MDM_PUBLIC_URL`, `MDM_BOOTSTRAP_URL`, `MDM_CA_SHA256`).
#[derive(Clone, Debug)]
pub struct BootConfig {
    /// Plain-HTTP address of this service as boot clients reach it, e.g. `http://192.168.1.5:8081`.
    pub base_url: String,
    pub tenant_id: Uuid,
    /// netboot.xyz's own (internet) menu offered under "tools".
    pub upstream: bool,
    /// Where the installed system fetches `/mdm/install.sh` (default `base_url`).
    pub bootstrap_url: String,
    /// HTTPS address the agent enrolls with.
    pub server_url: String,
    pub ca_sha256: Option<String>,
    /// Directory with the netboot.xyz loaders served over TFTP (`MDM_NETBOOT_DIR`).
    pub loader_dir: Option<std::path::PathBuf>,
    /// The same service as IPv6 clients reach it, e.g. `http://[fd00::5]:8081`
    /// (`MDM_NETBOOT_URL6`). Without it every client gets `base_url`.
    pub base_url6: Option<String>,
}

impl BootConfig {
    /// The address to put in scripts for a client: the IPv6 one for clients that came over IPv6
    /// (when set), so an IPv6-only machine never gets an IPv4 URL.
    pub fn base_for(&self, client_ip: &str) -> &str {
        base_for(&self.base_url, self.base_url6.as_deref(), client_ip)
    }
}

/// See [`BootConfig::base_for`]; `client_ip` is canonical (IPv4-mapped addresses are IPv4).
pub fn base_for<'a>(v4: &'a str, v6: Option<&'a str>, client_ip: &str) -> &'a str {
    match (v6, client_ip.parse::<std::net::IpAddr>()) {
        (Some(v6), Ok(std::net::IpAddr::V6(_))) => v6,
        _ => v4,
    }
}

/// Session lifetime: an install plus its first boot.
const SESSION_HOURS: i64 = 6;
/// Pairing wait at the menu.
const PAIRING_MINUTES: i64 = 30;
/// Cancel window before the disk is wiped.
const COUNTDOWN_SECS: u32 = 10;
/// Answer-file fetches allowed per session (installers retry).
const MAX_FETCHES: i32 = 40;
/// Fetches allowed in a first boot as well (a Windows 7, 8 or 8.1 first boot checks the network
/// at each of its restarts and downloads its prerequisites).
const MAX_FIRST_BOOT_FETCHES: i32 = 200;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/boot/v1/menu.ipxe", get(menu))
        .route("/boot/v1/pair", get(pair))
        .route("/boot/v1/pair/{key}", get(pair_wait))
        .route("/boot/v1/code", post(code))
        .route("/boot/v1/s/{key}/user-data", get(user_data))
        .route("/boot/v1/s/{key}/meta-data", get(meta_data))
        .route("/boot/v1/s/{key}/vendor-data", get(vendor_data))
        .route("/boot/v1/s/{key}/events", post(events))
        .route("/boot/v1/s/{key}/ks.cfg", get(ks_cfg))
        .route("/boot/v1/s/{key}/preseed.cfg", get(preseed))
        .route("/boot/v1/s/{key}/debian-early.sh", get(debian_early))
        .route("/boot/v1/s/{key}/debian-late.sh", get(debian_late))
        .route("/boot/v1/s/{key}/winpeshl.ini", get(winpeshl))
        .route("/boot/v1/s/{key}/mdmpe.cmd", get(mdmpe))
        .route("/boot/v1/s/{key}/pe.json", get(pe_json))
        .route("/boot/v1/s/{key}/unattend.xml", get(unattend))
        .route("/boot/v1/s/{key}/firstboot.ps1", get(firstboot))
        .route("/boot/v1/s/{key}/setupcomplete.cmd", get(setupcomplete))
        .route("/boot/v1/s/{key}/prereq/{sha256}", get(prereq))
        .route("/boot/v1/s/{key}/ping", get(ping))
        .route("/boot/v1/loader/{name}", get(loader))
        .route("/boot/v1/agent/mdm-agent.exe", get(agent_exe))
        .route("/boot/v1/images/{id}/{*path}", get(image_file))
        .route("/boot/v1/iso/{id}/{name}", get(image_iso))
}

fn cfg(st: &AppState) -> ApiResult<&BootConfig> {
    st.boot.as_ref().ok_or(ApiError::NotFound)
}

/// The client's address (needs `into_make_service_with_connect_info`; the TLS listener adds it).
pub struct ClientIp(pub String);

impl<S: Send + Sync> FromRequestParts<S> for ClientIp {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| ClientIp(c.0.ip().to_canonical().to_string()))
            .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("client address unavailable")))
    }
}

fn ipxe(script: String) -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        script,
    )
        .into_response()
}

fn text(body: String) -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

// ---- facts ---------------------------------------------------------------------------------------

/// Normalise what iPXE reported (see `mdm_db::boot::facts`).
pub fn facts(q: &HashMap<String, String>) -> boot::Facts {
    boot::facts(q)
}

fn describe(h: &boot::Host) -> String {
    let model = [h.manufacturer.as_deref(), h.product.as_deref()]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" ");
    let mut parts = vec![if model.is_empty() {
        "Machine".into()
    } else {
        model
    }];
    if let Some(s) = &h.serial {
        parts.push(format!("serial {s}"));
    }
    if let Some(m) = h.macs.first() {
        parts.push(format!("MAC {m}"));
    }
    parts.join(", ")
}

// ---- menu ----------------------------------------------------------------------------------------

/// `GET /boot/v1/menu.ipxe?mac=&uuid=&serial=…`: decide what this machine does.
async fn menu(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Response> {
    let c = cfg(&st)?.clone();
    let f = facts(&q);
    if f.mac.is_none() && f.smbios_uuid.is_none() && f.serial.is_none() {
        return Ok(ipxe(render::local_disk(
            "MyDM: this machine reported no MAC, UUID or serial.",
        )));
    }
    let mut tx = st.pool.begin().await?;
    let host = match boot::find_host(&mut tx, c.tenant_id, &f).await? {
        Some(h) => boot::touch_host(&mut tx, h.id, &f, &ip).await?,
        None => boot::insert_seen_host(&mut tx, c.tenant_id, &f, &ip).await?,
    };
    // A device record linked to this hardware, if still active.
    let device = match host.device_id {
        Some(d) => devices::get(&st.pool, c.tenant_id, d)
            .await?
            .filter(|d| d.status != "retired"),
        None => None,
    };

    // 1. Armed reinstall (single use).
    if let (Some(pid), Some(until)) = (host.reinstall_profile_id, host.reinstall_until) {
        if until > Utc::now() {
            boot::set_reinstall(&mut tx, c.tenant_id, host.id, None, None, None).await?;
            // It got here by itself: a one-time network start still waiting for the agent would
            // only restart the machine again.
            if let Some(d) = &device {
                mdm_db::commands::withdraw_network_start(&mut tx, d.id).await?;
            }
            let by = host.reinstall_by.clone();
            let script = start(
                &st,
                &c,
                &mut tx,
                &host,
                pid,
                "armed",
                by.as_deref(),
                device.as_ref().map(|d| d.id),
                None,
                &ip,
            )
            .await?;
            tx.commit().await?;
            return Ok(ipxe(script));
        }
    }
    // 2. Registered hardware with a profile and no active device yet, unless an install of it is
    // already past the installer (it reboots into its new OS; starting over would wipe it).
    let mid_install: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM boot_sessions WHERE host_id = $1 AND status = 'first_boot' AND finished_at IS NULL AND expires_at > now())",
    )
    .bind(host.id)
    .fetch_one(&mut *tx)
    .await?;
    if mid_install {
        tx.commit().await?;
        return Ok(ipxe(render::local_disk(
            "MyDM: this machine's install is finishing; booting its new system.",
        )));
    }
    if host.registered && device.is_none() {
        if let Some(pid) = host.profile_id {
            let script = start(
                &st,
                &c,
                &mut tx,
                &host,
                pid,
                "registered",
                None,
                None,
                None,
                &ip,
            )
            .await?;
            tx.commit().await?;
            return Ok(ipxe(script));
        }
    }
    tx.commit().await?;
    // 3. Known device: local disk by default; 4. unknown: pairing or code.
    let known = device
        .as_ref()
        .map(|d| d.hostname.clone().unwrap_or_else(|| d.id.to_string()));
    let title = match &known {
        Some(name) => format!("{name} ({})", describe(&host)),
        None => format!("New machine: {}", describe(&host)),
    };
    let host_id = host.id.to_string();
    Ok(ipxe(render::choice_menu(&render::MenuChoices {
        base: c.base_for(&ip),
        title: &title,
        known_device: known.as_deref(),
        timeout_secs: if known.is_some() { 10 } else { 60 },
        upstream: c.upstream,
        host_id: &host_id,
    })))
}

/// Why a profile can't install on this machine because of its processor (PLAN.md, Network boot:
/// architectures), as the boot screen says it; `None` when it fits or the profile is gone (then
/// `start` explains that instead).
async fn arch_refusal(
    st: &AppState,
    c: &BootConfig,
    host: &boot::Host,
    profile_id: Uuid,
) -> ApiResult<Option<String>> {
    let Some(profile) = boot::profile(&st.pool, c.tenant_id, profile_id).await? else {
        return Ok(None);
    };
    let Some(image) = boot::image(&st.pool, c.tenant_id, profile.image_id).await? else {
        return Ok(None);
    };
    if let Some(why) = mdm_netboot::arch::mismatch(
        image.arch.as_deref(),
        host.arch.as_deref(),
        host.platform.as_deref(),
    ) {
        return Ok(Some(format!(
            "MyDM: boot profile {} can't install here: {why}. Ask an admin for a profile that fits.",
            profile.name
        )));
    }
    if image.os_family == "windows" && image.arch.as_deref() == Some("aarch64") {
        return Ok(Some(
            "MyDM: network installs of Windows on Arm64 are not supported yet.".into(),
        ));
    }
    Ok(None)
}

/// Start an install session and return its boot script.
#[allow(clippy::too_many_arguments)]
async fn start(
    st: &AppState,
    c: &BootConfig,
    conn: &mut PgConnection,
    host: &boot::Host,
    profile_id: Uuid,
    via: &str,
    approved_by: Option<&str>,
    replaces: Option<Uuid>,
    hostname: Option<&str>,
    ip: &str,
) -> ApiResult<String> {
    let Some(profile) = boot::profile(&st.pool, c.tenant_id, profile_id)
        .await?
        .filter(|p| p.retired_at.is_none())
    else {
        return Ok(render::message(
            "MyDM: the boot profile for this machine no longer exists. Ask an admin.",
        ));
    };
    let Some(image) = boot::image(&st.pool, c.tenant_id, profile.image_id)
        .await?
        .filter(|i| i.retired_at.is_none())
    else {
        return Ok(render::message(
            "MyDM: the boot image of this profile is missing. Ask an admin.",
        ));
    };
    // The image must be for this machine's processor (PLAN.md, Network boot: architectures).
    if let Some(msg) = arch_refusal(st, c, host, profile.id).await? {
        return Ok(render::message(&msg));
    }
    let Some((dk, di)) = render::default_boot_files(&image.os_family, image.arch.as_deref()) else {
        return Ok(render::message(&format!(
            "MyDM: network installs of {} are not supported yet.",
            image.os_family
        )));
    };
    let settings: ProfileSettings =
        serde_json::from_value(profile.settings.clone()).unwrap_or_default();
    // Fedora's netinstall ISO has no packages: it only installs a container image (bootc).
    if image.os_family == "fedora" && settings.bootc_image.is_empty() {
        return Ok(render::message(
            "MyDM: this boot profile has no container image to install. Ask an admin.",
        ));
    }
    // Debian's installer gets the whole ISO and mounts it with a driver from the ISO itself.
    let loop_udeb = if image.os_family == "debian" {
        match debian_loop_udeb(st, c, image.id).await? {
            Some(path) => Some(path),
            None => {
                return Ok(render::message(
                    "MyDM: the boot image is not a Debian installation ISO. Ask an admin.",
                ))
            }
        }
    } else {
        None
    };
    // Recovery: the replaced device's group and name come back.
    let old = match replaces {
        Some(d) => devices::get(&st.pool, c.tenant_id, d).await?,
        None => None,
    };
    let hostname = hostname
        .map(str::to_string)
        .or_else(|| host.hostname.clone())
        .or_else(|| old.as_ref().and_then(|o| o.reported_hostname.clone()))
        .or_else(|| {
            (!settings.hostname.is_empty()).then(|| {
                render::expand_hostname(&settings.hostname, host.serial.as_deref().unwrap_or(""))
            })
        })
        .filter(|h| render::valid_hostname(h));
    let group = old
        .as_ref()
        .and_then(|o| o.device_group_id)
        .or(profile.device_group_id);
    let key = secrets::generate_short_secret("mdmboot");
    let session = boot::insert_session(
        conn,
        c.tenant_id,
        &boot::NewSession {
            host_id: host.id,
            profile_id: profile.id,
            image_id: image.id,
            image_sha256: &image.sha256,
            kind: if replaces.is_some() {
                "recover"
            } else {
                "install"
            },
            started_via: via,
            approved_by,
            key_hash: &secrets::hash_secret(&key),
            client_ip: ip,
            hostname: hostname.as_deref(),
            device_group_id: group,
            replaces_device_id: replaces,
            expires_at: Utc::now() + Duration::hours(SESSION_HOURS),
        },
    )
    .await?;
    boot::add_event(
        conn,
        session.id,
        "approved",
        Some(&format!("install started ({via})")),
        Some(&json!({"profile": profile.name, "image": image.name, "client_ip": ip})),
    )
    .await?;
    audit::append(
        conn,
        c.tenant_id,
        approved_by.unwrap_or("boot"),
        "boot.session.started",
        &format!("boot_session:{}", session.id),
        json!({"host_id": host.id, "profile_id": profile.id, "image_sha256": image.sha256, "via": via, "replaces_device_id": replaces, "hostname": hostname}),
    )
    .await?;
    let os_label = if settings.bootc_image.is_empty() {
        render::os_label(&image.os_family, image.version.as_deref())
    } else {
        render::bootc_label(&settings.bootc_image)
    };
    let title = format!(
        "Installing {os_label} on {}",
        hostname.as_deref().unwrap_or("this machine")
    );
    let image_id = image.id.to_string();
    render::install_boot(&render::BootTarget {
        base: c.base_for(ip),
        os_family: &image.os_family,
        arch: image.arch.as_deref(),
        windows_version: image.version.as_deref(),
        image_id: &image_id,
        kernel_path: image.kernel_path.as_deref().unwrap_or(dk),
        initrd_path: image.initrd_path.as_deref().unwrap_or(di),
        session_key: key.trim_start_matches("mdmboot_"),
        title: &title,
        profile: &profile.name,
        os_label: &os_label,
        hostname: hostname.as_deref().unwrap_or(""),
        ipv6: ip.parse::<std::net::IpAddr>().is_ok_and(|a| a.is_ipv6()),
        countdown_secs: COUNTDOWN_SECS,
        serial_console: settings.serial_console,
        loop_udeb: loop_udeb.as_deref(),
    })
    .map_err(ApiError::BadRequest)
}

// ---- pairing -------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct PairQuery {
    host: Uuid,
    #[serde(default)]
    kind: Option<String>,
}

/// `GET /boot/v1/pair?host=&kind=`: show a pairing number and wait for an admin.
async fn pair(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Query(q): Query<PairQuery>,
) -> ApiResult<Response> {
    let c = cfg(&st)?.clone();
    let host = boot::host(&st.pool, c.tenant_id, q.host)
        .await?
        .ok_or(ApiError::NotFound)?;
    // Only the machine that just showed the menu may ask for itself.
    if host.last_ip.as_deref() != Some(ip.as_str()) {
        return Ok(ipxe(render::local_disk(
            "MyDM: pairing must be requested from the machine's own boot menu.",
        )));
    }
    let recent: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM boot_pairings WHERE client_ip = $1 AND created_at > now() - interval '10 minutes'",
    )
    .bind(&ip)
    .fetch_one(&st.pool)
    .await?;
    if recent >= 10 {
        return Ok(ipxe(render::local_disk(
            "MyDM: too many pairing requests from this address; try again later.",
        )));
    }
    let kind = if q.kind.as_deref() == Some("reinstall") {
        "reinstall"
    } else {
        "new"
    };
    let key = secrets::generate_short_secret("mdmpair");
    let number = format!("{:06}", rand::random::<u32>() % 1_000_000);
    let mut tx = st.pool.begin().await?;
    boot::insert_pairing(
        &mut tx,
        c.tenant_id,
        host.id,
        &secrets::hash_secret(&key),
        &number,
        kind,
        &ip,
        Utc::now() + Duration::minutes(PAIRING_MINUTES),
    )
    .await?;
    tx.commit().await?;
    Ok(ipxe(render::pairing_wait(
        c.base_for(&ip),
        key.trim_start_matches("mdmpair_"),
        &number,
        &describe(&host),
    )))
}

/// `GET /boot/v1/pair/{key}`: poll a pairing; continue with the install once approved.
async fn pair_wait(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(key): Path<String>,
) -> ApiResult<Response> {
    let c = cfg(&st)?.clone();
    let full = format!("mdmpair_{key}");
    let mut tx = st.pool.begin().await?;
    let Some(p) =
        boot::pairing_by_key(&mut tx, c.tenant_id, &secrets::hash_secret_all(&full)).await?
    else {
        return Ok(ipxe(render::local_disk("MyDM: unknown pairing.")));
    };
    if p.client_ip != ip {
        return Ok(ipxe(render::local_disk(
            "MyDM: pairing belongs to another machine.",
        )));
    }
    let host = boot::host(&st.pool, c.tenant_id, p.host_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    match p.status.as_str() {
        "waiting" if p.expires_at > Utc::now() => {
            tx.commit().await?;
            Ok(ipxe(render::pairing_wait(
                c.base_for(&ip),
                &key,
                &p.number,
                &describe(&host),
            )))
        }
        "approved" if boot::mark_pairing_used(&mut tx, p.id).await? => {
            let Some(pid) = p.profile_id else {
                return Ok(ipxe(render::message("MyDM: approved without a profile.")));
            };
            // A reinstall pairing of a known device replaces that device.
            let replaces = match (p.kind.as_str(), host.device_id) {
                ("reinstall", Some(d)) => Some(d),
                _ => None,
            };
            let script = start(
                &st,
                &c,
                &mut tx,
                &host,
                pid,
                "pairing",
                p.decided_by.as_deref(),
                replaces,
                p.hostname.as_deref(),
                &ip,
            )
            .await?;
            tx.commit().await?;
            Ok(ipxe(script))
        }
        "rejected" => Ok(ipxe(render::local_disk(
            "MyDM: an admin rejected this machine.",
        ))),
        _ => Ok(ipxe(render::local_disk("MyDM: this pairing has expired."))),
    }
}

// ---- enrolment code ------------------------------------------------------------------------------

#[derive(Deserialize)]
struct CodeForm {
    host: Uuid,
    code: String,
}

/// `POST /boot/v1/code` (form body from iPXE `params`): start an install with an enrolment code.
async fn code(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Form(f): Form<CodeForm>,
) -> ApiResult<Response> {
    let c = cfg(&st)?.clone();
    let host = boot::host(&st.pool, c.tenant_id, f.host)
        .await?
        .ok_or(ApiError::NotFound)?;
    if host.last_ip.as_deref() != Some(ip.as_str()) {
        return Ok(ipxe(render::local_disk(
            "MyDM: codes must be entered at the machine's own boot menu.",
        )));
    }
    // Wrong guesses from this address in the last 15 minutes.
    let failures: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'boot.code.refused' AND detail->>'client_ip' = $1 AND at > now() - interval '15 minutes'",
    )
    .bind(&ip)
    .fetch_one(&st.pool)
    .await
    .unwrap_or(0);
    if failures >= 5 {
        return Ok(ipxe(render::local_disk(
            "MyDM: too many wrong codes from this address; try again in 15 minutes.",
        )));
    }
    let normal = normalise_code(&f.code);
    let mut tx = st.pool.begin().await?;
    let Some(code) =
        boot::consume_code(&mut tx, c.tenant_id, &secrets::hash_secret_all(&normal)).await?
    else {
        audit::append(
            &mut tx,
            c.tenant_id,
            "boot",
            "boot.code.refused",
            &format!("boot_host:{}", host.id),
            json!({"client_ip": ip}),
        )
        .await?;
        tx.commit().await?;
        return Ok(ipxe(render::message(
            "MyDM: that enrolment code is not valid. Reboot to try again.",
        )));
    };
    // A code for a profile this machine can't run is not used up: the transaction that consumed
    // it is dropped (rolled back), so the code still works on a machine it fits.
    if let Some(msg) = arch_refusal(&st, &c, &host, code.profile_id).await? {
        drop(tx);
        return Ok(ipxe(render::message(&msg)));
    }
    audit::append(
        &mut tx,
        c.tenant_id,
        "boot",
        "boot.code.used",
        &format!("boot_code:{}", code.id),
        json!({"host_id": host.id, "client_ip": ip}),
    )
    .await?;
    let by = format!("boot_code:{}", code.id);
    let script = start(
        &st,
        &c,
        &mut tx,
        &host,
        code.profile_id,
        "code",
        Some(&by),
        None,
        None,
        &ip,
    )
    .await?;
    tx.commit().await?;
    Ok(ipxe(script))
}

/// Codes are shown as `XXXX-XXXX-XX`; people type them with or without dashes, in any case.
pub fn normalise_code(s: &str) -> String {
    let core: String = s
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .take(32)
        .collect();
    format!("mdmcode_{core}")
}

// ---- answer files --------------------------------------------------------------------------------

async fn session_for(
    st: &AppState,
    c: &BootConfig,
    key: &str,
    ip: &str,
) -> ApiResult<boot::Session> {
    let full = format!("mdmboot_{key}");
    let mut conn = st.pool.acquire().await?;
    let s = boot::open_session(&mut conn, c.tenant_id, &secrets::hash_secret_all(&full))
        .await?
        .ok_or(ApiError::NotFound)?;
    let address_ok = s.client_ip == ip
        || s.installer_ip.as_deref() == Some(ip)
        || (s.installer_ip.is_none() && boot::claim_installer_ip(&mut conn, s.id, ip).await?);
    if !address_ok || s.fetches > MAX_FETCHES {
        tracing::warn!(session = %s.id, %ip, "boot session URL used from another address or too often");
        return Err(ApiError::NotFound);
    }
    Ok(s)
}

/// The session for a request of an install's first boot (`prereq`, `ping`): status `first_boot`,
/// bound to the address like [`session_for`]. The install routes (`session_for`) close once
/// Windows is applied; a Windows 7, 8 or 8.1 first boot still needs these two.
async fn first_boot_session_for(
    st: &AppState,
    c: &BootConfig,
    key: &str,
    ip: &str,
) -> ApiResult<boot::Session> {
    let full = format!("mdmboot_{key}");
    let mut conn = st.pool.acquire().await?;
    let s = boot::first_boot_session(&mut conn, c.tenant_id, &secrets::hash_secret_all(&full))
        .await?
        .ok_or(ApiError::NotFound)?;
    let address_ok = s.client_ip == ip
        || s.installer_ip.as_deref() == Some(ip)
        || (s.installer_ip.is_none() && boot::claim_installer_ip(&mut conn, s.id, ip).await?);
    if !address_ok || s.fetches > MAX_FIRST_BOOT_FETCHES {
        tracing::warn!(session = %s.id, %ip, "first-boot URL used from another address or too often");
        return Err(ApiError::NotFound);
    }
    Ok(s)
}

/// `GET /boot/v1/s/{key}/ping`: 204 while the install is in its first boot; the Windows 7, 8 and
/// 8.1 first-boot script waits for it before downloading (the network comes up after the task).
async fn ping(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(key): Path<String>,
) -> ApiResult<StatusCode> {
    let c = cfg(&st)?.clone();
    first_boot_session_for(&st, &c, &key, &ip).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// A new single-use enrollment token for the session (earlier ones are revoked), and the
/// enrollment one-liners carrying it.
async fn issue_token(
    st: &AppState,
    c: &BootConfig,
    s: &boot::Session,
    platform: &str,
    what: &str,
) -> ApiResult<mdm_core::install::InstallCommands> {
    let host = boot::host(&st.pool, c.tenant_id, s.host_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let token = secrets::generate_secret("mdmenr");
    let mut tx = st.pool.begin().await?;
    let token_id = tokens::create_for_boot(
        &mut tx,
        c.tenant_id,
        &secrets::hash_secret(&token),
        platform,
        s.device_group_id,
        s.expires_at,
        s.id,
        // The agent never reports a placeholder, so a token bound to one would enroll nothing.
        host.serial
            .as_deref()
            .filter(|s| mdm_db::devices::meaningful_serial(s)),
        s.replaces_device_id,
    )
    .await?;
    boot::set_session_token(&mut tx, s.id, token_id).await?;
    if s.status == "approved" {
        boot::set_session_status(&mut tx, s.id, "installing", Some("answer file fetched")).await?;
    }
    boot::add_event(
        &mut tx,
        s.id,
        "answer_file",
        Some(&format!("{what} fetched")),
        None,
    )
    .await?;
    tx.commit().await?;
    // MDM_CA_SHA256, else the tenant's active root (docs/design/key-setup-and-upgrade-wizards.md).
    let pin = match &c.ca_sha256 {
        Some(p) => Some(p.clone()),
        None => mdm_http::tls::root_pin(&st.pool, c.tenant_id).await?,
    };
    let scripts = mdm_db::apps::install_scripts(&st.pool, c.tenant_id).await?;
    mdm_core::install::install_commands(
        &c.bootstrap_url,
        &c.server_url,
        &token,
        pin.as_deref(),
        &scripts,
    )
    .map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))
}

async fn session_profile(
    st: &AppState,
    c: &BootConfig,
    s: &boot::Session,
) -> ApiResult<ProfileSettings> {
    let profile = boot::profile(&st.pool, c.tenant_id, s.profile_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let mut settings: ProfileSettings =
        serde_json::from_value(profile.settings).unwrap_or_default();
    if !settings.managed_admin {
        return Ok(settings);
    }
    let windows = boot::image(&st.pool, c.tenant_id, s.image_id)
        .await?
        .is_some_and(|i| i.os_family == "windows");
    let platform = if windows { "windows" } else { "linux" };
    // From the policies the device gets once it is enrolled.
    let group = s.device_group_id;
    match mdm_db::company_admin::managed_name(&st.pool, c.tenant_id, group, platform).await? {
        Some(n) => settings.add_managed(&n),
        None => {
            // Without a policy its password would never be set, so no account is made.
            let why = "no policy of the device group makes an administrator: none is created";
            tracing::warn!(session = %s.id, platform, "network install: {why}");
            let told = boot::events(&st.pool, s.id)
                .await?
                .iter()
                .any(|e| e.message.as_deref() == Some(why));
            if !told {
                let mut conn = st.pool.acquire().await?;
                boot::add_event(&mut conn, s.id, "progress", Some(why), None).await?;
            }
        }
    }
    Ok(settings)
}

/// `GET /boot/v1/s/{key}/user-data`: the Ubuntu autoinstall answer file, with a new single-use
/// token (earlier tokens of the session are revoked).
async fn user_data(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(key): Path<String>,
) -> ApiResult<Response> {
    let c = cfg(&st)?.clone();
    let s = session_for(&st, &c, &key, &ip).await?;
    let settings = session_profile(&st, &c, &s).await?;
    let cmds = issue_token(&st, &c, &s, "linux", "user-data").await?;
    Ok(text(render::ubuntu_user_data(&render::UbuntuInstall {
        base: c.base_for(&ip),
        session_key: &key,
        hostname: s.hostname.as_deref(),
        settings: &settings,
        enroll_command: &cmds.linux_bash,
        overwrite: s.started_via == "erase",
    })))
}

/// `GET /boot/v1/s/{key}/ks.cfg`: the Rocky/Alma/RHEL or Fedora kickstart (a container image
/// for bootc profiles, e.g. Bazzite), with a new single-use token.
async fn ks_cfg(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(key): Path<String>,
) -> ApiResult<Response> {
    let c = cfg(&st)?.clone();
    let s = session_for(&st, &c, &key, &ip).await?;
    let settings = session_profile(&st, &c, &s).await?;
    let family = boot::image(&st.pool, c.tenant_id, s.image_id)
        .await?
        .map(|i| i.os_family)
        .unwrap_or_else(|| "rocky".into());
    let cmds = issue_token(&st, &c, &s, "linux", "ks.cfg").await?;
    Ok(text(render::kickstart_for(
        &render::UbuntuInstall {
            base: c.base_for(&ip),
            session_key: &key,
            hostname: s.hostname.as_deref(),
            settings: &settings,
            enroll_command: &cmds.linux_bash,
            overwrite: s.started_via == "erase",
        },
        &family,
    )))
}

// ---- Debian: answer file and the installer's scripts -----------------------------------------------

/// Where a Debian boot image has its loop driver (`mdm_netboot::debian::loop_udeb`).
async fn debian_loop_udeb(
    st: &AppState,
    c: &BootConfig,
    image_id: Uuid,
) -> ApiResult<Option<String>> {
    let (_, iso) = image_and_path(st, c, image_id).await?;
    tokio::task::spawn_blocking(move || {
        let mut m = mdm_netboot::media::Media::open(&iso)?;
        mdm_netboot::debian::loop_udeb(|dir| {
            Ok::<_, mdm_netboot::iso::IsoError>(
                m.list(dir)?
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(name, is_dir, _)| (name, is_dir))
                    .collect(),
            )
        })
    })
    .await
    .map_err(|e| ApiError::Internal(e.into()))?
    .map_err(|e| ApiError::Internal(anyhow::anyhow!("boot image {image_id}: {e}")))
}

/// `GET /boot/v1/s/{key}/preseed.cfg`: the Debian answer file; it holds no token.
async fn preseed(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(key): Path<String>,
) -> ApiResult<Response> {
    let c = cfg(&st)?.clone();
    let s = session_for(&st, &c, &key, &ip).await?;
    let settings = session_profile(&st, &c, &s).await?;
    Ok(text(mdm_netboot::debian::preseed(
        &settings,
        s.hostname.as_deref(),
    )))
}

/// `GET /boot/v1/s/{key}/debian-early.sh`: mounts the ISO in the Debian installer and picks the
/// disk.
async fn debian_early(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(key): Path<String>,
) -> ApiResult<Response> {
    let c = cfg(&st)?.clone();
    let s = session_for(&st, &c, &key, &ip).await?;
    Ok(text(mdm_netboot::debian::early_script(
        c.base_for(&ip),
        &key,
        s.started_via == "erase",
    )))
}

/// `GET /boot/v1/s/{key}/debian-late.sh`: accounts and the first boot of a Debian install, with a
/// new single-use token.
async fn debian_late(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(key): Path<String>,
) -> ApiResult<Response> {
    let c = cfg(&st)?.clone();
    let s = session_for(&st, &c, &key, &ip).await?;
    let settings = session_profile(&st, &c, &s).await?;
    let cmds = issue_token(&st, &c, &s, "linux", "debian-late.sh").await?;
    Ok(text(mdm_netboot::debian::late_script(
        &render::UbuntuInstall {
            base: c.base_for(&ip),
            session_key: &key,
            hostname: s.hostname.as_deref(),
            settings: &settings,
            enroll_command: &cmds.linux_bash,
            overwrite: s.started_via == "erase",
        },
    )))
}

// ---- Windows: WinPE files, answer file, first boot -------------------------------------------------

async fn winpeshl(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(key): Path<String>,
) -> ApiResult<Response> {
    let c = cfg(&st)?.clone();
    let s = session_for(&st, &c, &key, &ip).await?;
    let legacy = boot::image(&st.pool, c.tenant_id, s.image_id)
        .await?
        .is_some_and(|i| mdm_netboot::arch::windows_legacy(i.version.as_deref()));
    Ok(text(if legacy {
        render::winpeshl_ini_legacy()
    } else {
        render::winpeshl_ini()
    }))
}

async fn mdmpe(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(key): Path<String>,
) -> ApiResult<Response> {
    let c = cfg(&st)?.clone();
    session_for(&st, &c, &key, &ip).await?;
    Ok(text(render::mdmpe_cmd(c.base_for(&ip), &key)))
}

/// `GET /boot/v1/s/{key}/pe.json`: what `mdm-agent pe-install` installs.
async fn pe_json(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(key): Path<String>,
) -> ApiResult<Response> {
    let c = cfg(&st)?.clone();
    let s = session_for(&st, &c, &key, &ip).await?;
    let settings = session_profile(&st, &c, &s).await?;
    let (image, iso) = image_and_path(&st, &c, s.image_id).await?;
    // install.wim, or install.esd on media made from the download tool.
    let install = tokio::task::spawn_blocking(
        move || -> Result<Option<&'static str>, mdm_netboot::iso::IsoError> {
            let mut m = mdm_netboot::media::Media::open(&iso)?;
            for p in ["sources/install.wim", "sources/install.esd"] {
                if m.file(p)?.is_some() {
                    return Ok(Some(p));
                }
            }
            Ok(None)
        },
    )
    .await
    .map_err(|e| ApiError::Internal(e.into()))?
    .map_err(|e| ApiError::Internal(anyhow::anyhow!("boot image: {e}")))?
    .ok_or_else(|| {
        ApiError::BadRequest("the image has no sources/install.wim or install.esd".into())
    })?;
    let edition = if settings.windows_edition.is_empty() {
        mdm_netboot::arch::default_edition(image.version.as_deref())
    } else {
        &settings.windows_edition
    };
    let mut conn = st.pool.acquire().await?;
    boot::add_event(
        &mut conn,
        s.id,
        "installing",
        Some("Windows PE started"),
        None,
    )
    .await?;
    if s.status == "approved" {
        boot::set_session_status(&mut conn, s.id, "installing", Some("Windows PE started")).await?;
    }
    Ok(axum::Json(render::pe_json(
        c.base_for(&ip),
        &key,
        &s.image_id.to_string(),
        install,
        edition,
        s.hostname.as_deref(),
    ))
    .into_response())
}

async fn unattend(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(key): Path<String>,
) -> ApiResult<Response> {
    let c = cfg(&st)?.clone();
    let s = session_for(&st, &c, &key, &ip).await?;
    let settings = session_profile(&st, &c, &s).await?;
    let image = boot::image(&st.pool, c.tenant_id, s.image_id).await?;
    let legacy =
        mdm_netboot::arch::windows_legacy(image.as_ref().and_then(|i| i.version.as_deref()));
    Ok(text(render::unattend_xml_for(
        &settings,
        s.hostname.as_deref(),
        image.as_ref().and_then(|i| i.arch.as_deref()),
        legacy,
    )))
}

/// `GET /boot/v1/s/{key}/firstboot.ps1`: the first-boot enrollment, with a new single-use token.
async fn firstboot(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(key): Path<String>,
) -> ApiResult<Response> {
    let c = cfg(&st)?.clone();
    let s = session_for(&st, &c, &key, &ip).await?;
    let settings = session_profile(&st, &c, &s).await?;
    let cmds = issue_token(&st, &c, &s, "windows", "firstboot.ps1").await?;
    let legacy = boot::image(&st.pool, c.tenant_id, s.image_id)
        .await?
        .is_some_and(|i| mdm_netboot::arch::windows_legacy(i.version.as_deref()));
    let render = if legacy {
        render::windows_firstboot_legacy
    } else {
        render::windows_firstboot
    };
    Ok(text(render(
        c.base_for(&ip),
        &key,
        &cmds.windows_powershell,
        &settings,
    )))
}

/// `GET /boot/v1/s/{key}/prereq/{sha256}`: one of the boot profile's `windows_prereqs` (updates a
/// Windows 7, 8 or 8.1 install needs before the agent), for that install's first boot. Only files
/// the profile lists, from the content store (PLAN.md "Windows 7, 8 and 8.1 agent"). Only in the
/// first boot ([`first_boot_session_for`]): the install routes close once Windows is applied.
async fn prereq(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Path((key, sha256)): Path<(String, String)>,
) -> ApiResult<Response> {
    let c = cfg(&st)?.clone();
    let s = first_boot_session_for(&st, &c, &key, &ip).await?;
    let settings = session_profile(&st, &c, &s).await?;
    let sha = sha256.to_ascii_lowercase();
    if !settings
        .windows_prereqs
        .iter()
        .any(|f| f.sha256.eq_ignore_ascii_case(&sha))
    {
        return Err(ApiError::NotFound);
    }
    let path = st
        .content
        .as_ref()
        .and_then(|cs| cs.path(&sha))
        .ok_or(ApiError::NotFound)?;
    let file = tokio::fs::File::open(&path)
        .await
        .map_err(|_| ApiError::NotFound)?;
    let len = file.metadata().await.map(|m| m.len()).unwrap_or(0);
    let body = axum::body::Body::from_stream(tokio_util::io::ReaderStream::new(file));
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_LENGTH, len.to_string()),
        ],
        body,
    )
        .into_response())
}

async fn setupcomplete(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(key): Path<String>,
) -> ApiResult<Response> {
    let c = cfg(&st)?.clone();
    session_for(&st, &c, &key, &ip).await?;
    Ok(text(render::setupcomplete_cmd()))
}

/// `GET /boot/v1/loader/{name}`: boot loaders over HTTP (wimboot), from `MDM_NETBOOT_DIR`.
async fn loader(State(st): State<AppState>, Path(name): Path<String>) -> ApiResult<Response> {
    let c = cfg(&st)?.clone();
    // MyDM's own Windows PE boot configuration for Windows 7, 8 and 8.1 (one processor).
    if name == mdm_netboot::render::BCD_ONECPU {
        return Ok((
            [(header::CONTENT_TYPE, "application/octet-stream")],
            mdm_netboot::render::BCD_ONECPU_BYTES,
        )
            .into_response());
    }
    let dir = c.loader_dir.ok_or(ApiError::NotFound)?;
    if name.is_empty()
        || name.starts_with('.')
        || !name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || "-_.".contains(ch))
    {
        return Err(ApiError::NotFound);
    }
    let data = tokio::fs::read(dir.join(&name))
        .await
        .map_err(|_| ApiError::NotFound)?;
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], data).into_response())
}

#[derive(Deserialize)]
struct AgentExeQuery {
    #[serde(default)]
    arch: Option<String>,
    /// `win7`: Windows PE of Windows 7, 8 or 8.1 gets the Windows 7 build (`msi-win7_<arch>`).
    #[serde(default)]
    variant: Option<String>,
}

/// `GET /boot/v1/agent/mdm-agent.exe?arch=`: the agent executable for Windows PE, taken out of
/// the current agent MSI for the image's architecture (`x86_64` when not given; the same signed
/// release devices install).
async fn agent_exe(
    State(st): State<AppState>,
    Query(q): Query<AgentExeQuery>,
) -> ApiResult<Response> {
    let c = cfg(&st)?.clone();
    let arch = match q.arch.as_deref().filter(|a| !a.is_empty()) {
        None => "x86_64",
        Some(a) => mdm_netboot::arch::normalise(a).ok_or(ApiError::NotFound)?,
    };
    let key = match q.variant.as_deref() {
        Some("win7") => format!("msi-win7_{arch}"),
        _ => format!("msi-{arch}"),
    };
    let packages = mdm_db::apps::current_desktop_packages(&st.pool, c.tenant_id).await?;
    let sha = packages
        .get(&key)
        .cloned()
        .ok_or_else(|| ApiError::BadRequest(format!("no current Windows agent MSI ({key})")))?;
    let path = st
        .content
        .as_ref()
        .and_then(|s| s.path(&sha))
        .ok_or(ApiError::NotFound)?;
    let exe = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<u8>> {
        let msi = std::fs::read(path)?;
        // Windows PE keeps calling it mdm-agent.exe.
        Ok(mdm_pkginfo::msi_file(&msi, "mydm-agent.exe")?)
    })
    .await
    .map_err(|e| ApiError::Internal(e.into()))?
    .map_err(ApiError::Internal)?;
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], exe).into_response())
}

async fn meta_data(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(key): Path<String>,
) -> ApiResult<Response> {
    let c = cfg(&st)?.clone();
    let s = session_for(&st, &c, &key, &ip).await?;
    Ok(text(render::ubuntu_meta_data(
        &s.id.to_string(),
        s.hostname.as_deref(),
    )))
}

async fn vendor_data(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(key): Path<String>,
) -> ApiResult<Response> {
    let c = cfg(&st)?.clone();
    session_for(&st, &c, &key, &ip).await?;
    Ok(text("#cloud-config\n{}\n".into()))
}

/// `POST /boot/v1/s/{key}/events`: progress from the installer (subiquity's webhook reporter
/// and our own scripts). Stored insert-only; a few kinds move the session state.
async fn events(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(key): Path<String>,
    body: axum::body::Bytes,
) -> ApiResult<StatusCode> {
    let c = cfg(&st)?.clone();
    if body.len() > 64 * 1024 {
        return Err(ApiError::BadRequest("event too large".into()));
    }
    let full = format!("mdmboot_{key}");
    let mut tx = st.pool.begin().await?;
    // Events may arrive after the session moved on (first boot), so look it up without the
    // open-status filter, but still bound to the client address and not after it finished. A
    // failed install's own report of why (its `error-commands`) comes just after the failure.
    let s: Option<(Uuid, String, Option<String>, String)> = sqlx::query_as(
        "SELECT id, client_ip, installer_ip, status FROM boot_sessions WHERE tenant_id = $1 AND key_hash = ANY($2)
           AND (finished_at IS NULL OR (status = 'failed' AND finished_at > now() - interval '15 minutes'))
           AND expires_at > now()",
    )
    .bind(c.tenant_id)
    .bind(secrets::hash_secret_all(&full))
    .fetch_optional(&mut *tx)
    .await?;
    let Some((id, client_ip, installer_ip, status)) = s else {
        return Err(ApiError::NotFound);
    };
    if client_ip != ip && installer_ip.as_deref() != Some(ip.as_str()) {
        return Err(ApiError::NotFound);
    }
    let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    // Subiquity webhook events: {"event_type":"start|finish","name":…,"description":…,"result":…}
    let kind = v
        .get("kind")
        .or_else(|| v.get("event_type"))
        .and_then(Value::as_str)
        .unwrap_or("event")
        .chars()
        .take(40)
        .collect::<String>();
    let message = v
        .get("message")
        .or_else(|| v.get("description"))
        .and_then(Value::as_str)
        .map(|m| m.chars().take(500).collect::<String>());
    let failed = kind == "failed" || v.get("result").and_then(Value::as_str) == Some("FAIL");
    // Subiquity reports a lot; keep the step-level ones (no "/" deeper than two levels).
    let keep = !matches!(kind.as_str(), "start" | "finish")
        || failed
        || v.get("name")
            .and_then(Value::as_str)
            .is_some_and(|n| n.matches('/').count() <= 1);
    if keep {
        boot::add_event(&mut tx, id, &kind, message.as_deref(), Some(&v)).await?;
    }
    let next = match kind.as_str() {
        _ if failed => Some("failed"),
        "installing" if status == "approved" => Some("installing"),
        "installed" | "first_boot" if matches!(status.as_str(), "approved" | "installing") => {
            Some("first_boot")
        }
        _ => None,
    };
    if let Some(n) = next {
        boot::set_session_status(&mut tx, id, n, message.as_deref()).await?;
        if n == "failed" && status != "failed" {
            audit::append(
                &mut tx,
                c.tenant_id,
                "boot",
                "boot.session.failed",
                &format!("boot_session:{id}"),
                json!({"message": message}),
            )
            .await?;
        }
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Called from enrollment, in its transaction: the session's token was used.
pub async fn enrolled(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    session_id: Uuid,
    device_id: Uuid,
) -> ApiResult<()> {
    if let Some(s) = boot::session_enrolled(conn, session_id, device_id).await? {
        boot::link_device(conn, s.host_id, device_id).await?;
        boot::add_event(
            conn,
            s.id,
            "enrolled",
            Some("agent enrolled"),
            Some(&json!({"device_id": device_id})),
        )
        .await?;
        audit::append(
            conn,
            tenant_id,
            &format!("device:{device_id}"),
            "boot.session.enrolled",
            &format!("boot_session:{session_id}"),
            json!({"device_id": device_id, "replaces_device_id": s.replaces_device_id}),
        )
        .await?;
    }
    Ok(())
}

// ---- image files ---------------------------------------------------------------------------------

async fn image_and_path(
    st: &AppState,
    c: &BootConfig,
    id: Uuid,
) -> ApiResult<(boot::Image, std::path::PathBuf)> {
    let image = boot::image(&st.pool, c.tenant_id, id)
        .await?
        .filter(|i| i.retired_at.is_none())
        .ok_or(ApiError::NotFound)?;
    let path = st
        .content
        .as_ref()
        .and_then(|s| s.path(&image.sha256))
        .ok_or(ApiError::NotFound)?;
    Ok((image, path))
}

/// `GET /boot/v1/images/{id}/{path}`: one file from inside a boot image's ISO. Installation media
/// `GET /boot/v1/images/{id}/{path}`: one file from inside a boot image's ISO (ISO 9660 or
/// UDF). Installation media are not secret, so this is open to boot clients like the agent
/// packages are.
async fn image_file(
    State(st): State<AppState>,
    Path((id, path)): Path<(Uuid, String)>,
    headers: axum::http::HeaderMap,
) -> ApiResult<Response> {
    let c = cfg(&st)?.clone();
    let (image, _) = image_and_path(&st, &c, id).await?;
    serve_image_file(&st, &image.sha256, &path, &headers).await
}

/// One file from inside a boot image's ISO.
pub(crate) async fn serve_image_file(
    st: &AppState,
    image_sha256: &str,
    path: &str,
    headers: &axum::http::HeaderMap,
) -> ApiResult<Response> {
    let iso_path = st
        .content
        .as_ref()
        .and_then(|s| s.path(image_sha256))
        .ok_or(ApiError::NotFound)?;
    let (p, ip) = (path.to_string(), iso_path.clone());
    let file = tokio::task::spawn_blocking(move || mdm_netboot::media::Media::open(&ip)?.file(&p))
        .await
        .map_err(|e| ApiError::Internal(e.into()))?
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("boot image {image_sha256}: {e}")))?
        .ok_or(ApiError::NotFound)?;
    if let Some(data) = file.data {
        return Ok(([(header::CONTENT_TYPE, "application/octet-stream")], data).into_response());
    }
    serve_extents(
        iso_path,
        file.extents,
        file.size,
        "application/octet-stream",
        headers,
    )
    .await
}

/// `GET /boot/v1/iso/{id}/{name}`: the whole ISO (Ubuntu's `url=` boot).
async fn image_iso(
    State(st): State<AppState>,
    Path((id, _name)): Path<(Uuid, String)>,
    headers: axum::http::HeaderMap,
) -> ApiResult<Response> {
    let c = cfg(&st)?.clone();
    let (image, path) = image_and_path(&st, &c, id).await?;
    let size = image.size as u64;
    serve_extents(
        path,
        vec![mdm_netboot::iso::Extent { offset: 0, size }],
        size,
        "application/x-iso9660-image",
        &headers,
    )
    .await
}

/// The parts of `extents` that hold bytes `start..=end` of the file they make up.
fn slice_extents(
    extents: &[mdm_netboot::iso::Extent],
    start: u64,
    end: u64,
) -> Vec<mdm_netboot::iso::Extent> {
    let (mut at, mut out) = (0u64, Vec::new());
    for e in extents {
        let (from, to) = (start.max(at), (end + 1).min(at + e.size));
        if from < to {
            out.push(mdm_netboot::iso::Extent {
                offset: e.offset + (from - at),
                size: to - from,
            });
        }
        at += e.size;
    }
    out
}

/// Stream byte ranges of a file in order (a UDF file over 1 GiB has several extents). Answers
/// `Range`, so an installer goes on where a dropped connection left it.
async fn serve_extents(
    path: std::path::PathBuf,
    extents: Vec<mdm_netboot::iso::Extent>,
    size: u64,
    media_type: &'static str,
    headers: &axum::http::HeaderMap,
) -> ApiResult<Response> {
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    let mut f = tokio::fs::File::open(&path)
        .await
        .map_err(|_| ApiError::NotFound)?;
    let range = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| crate::wsus::parse_range(v, size));
    let (status, extents, length, content_range) = match range {
        Some(Err(())) => {
            return Ok((
                StatusCode::RANGE_NOT_SATISFIABLE,
                [(header::CONTENT_RANGE, format!("bytes */{size}"))],
            )
                .into_response())
        }
        Some(Ok((start, end))) => (
            StatusCode::PARTIAL_CONTENT,
            slice_extents(&extents, start, end),
            end - start + 1,
            HeaderValue::from_str(&format!("bytes {start}-{end}/{size}")).ok(),
        ),
        None => (StatusCode::OK, extents, size, None),
    };
    let (mut tx, rx) = tokio::io::duplex(256 * 1024);
    tokio::spawn(async move {
        for e in extents {
            if f.seek(std::io::SeekFrom::Start(e.offset)).await.is_err() {
                return;
            }
            let mut part = (&mut f).take(e.size);
            if tokio::io::copy(&mut part, &mut tx).await.is_err() {
                return; // client went away
            }
        }
    });
    let body = Body::from_stream(tokio_util::io::ReaderStream::with_capacity(rx, 256 * 1024));
    let mut resp = (status, body).into_response();
    let h = resp.headers_mut();
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Some(v) = content_range {
        h.insert(header::CONTENT_RANGE, v);
    }
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(media_type));
    Ok(resp)
}

// ---- TFTP ----------------------------------------------------------------------------------------

/// What the TFTP server hands out: the generated iPXE files, and netboot.xyz loaders from
/// `MDM_NETBOOT_DIR` (only plain file names in that directory).
pub struct TftpFiles {
    pub base_url: String,
    /// Handed to clients that asked over IPv6 (`MDM_NETBOOT_URL6`).
    pub base_url6: Option<String>,
    pub loader_dir: Option<std::path::PathBuf>,
}

impl mdm_netboot::tftp::Source for TftpFiles {
    fn get(&self, req: mdm_netboot::tftp::Request) -> mdm_netboot::tftp::SourceFuture {
        let peer = req.peer.ip().to_canonical().to_string();
        let base = base_for(&self.base_url, self.base_url6.as_deref(), &peer).to_string();
        let dir = self.loader_dir.clone();
        Box::pin(async move {
            let name = req.path.rsplit('/').next().unwrap_or("").to_string();
            match name.as_str() {
                "menu.ipxe" => Some(render::tftp_menu(&base).into_bytes()),
                "local-vars.ipxe" => Some(render::tftp_local_vars(&base).into_bytes()),
                n if n.starts_with("MAC-") || n.starts_with("HOSTNAME-") => None,
                n if !n.is_empty()
                    && n.chars()
                        .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
                    && !n.starts_with('.') =>
                {
                    tokio::fs::read(dir?.join(n)).await.ok()
                }
                _ => None,
            }
        })
    }
}

/// Start the TFTP listeners (interim, inside `mdm-device`): `listen` is one address or several,
/// comma-separated, e.g. `0.0.0.0:69,[::]:69` for IPv4 and IPv6. `ports`:
/// `MDM_NETBOOT_TFTP_SINGLE_PORT`.
pub async fn spawn_tftp(
    listen: &str,
    files: TftpFiles,
    ports: mdm_netboot::tftp::Ports,
) -> anyhow::Result<()> {
    let files = Arc::new(files);
    for a in listen.split(',').map(str::trim).filter(|a| !a.is_empty()) {
        let addr: SocketAddr = a.parse().map_err(|_| {
            anyhow::anyhow!("MDM_NETBOOT_TFTP_LISTEN: `{a}` is not an address:port")
        })?;
        let sock = mdm_netboot::tftp::bind(addr)?;
        tracing::info!(listen = %addr, "network boot TFTP listening");
        let files = files.clone();
        tokio::spawn(async move {
            if let Err(e) = mdm_netboot::tftp::serve(sock, files, ports).await {
                tracing::error!(error = %e, "TFTP listener stopped");
            }
        });
    }
    Ok(())
}

// ---- ProxyDHCP -----------------------------------------------------------------------------------

/// Seconds between attempts to resolve the host name in `MDM_NETBOOT_URL`.
const RESOLVE_RETRY_SECS: u64 = 30;

/// The host machines find the TFTP server at: the one in `MDM_NETBOOT_URL`. PXE firmware needs an
/// IPv4 address, so an IPv6 one is refused; a name is resolved by [`resolve`].
fn proxy_dhcp_host(base_url: &str) -> anyhow::Result<url::Host<String>> {
    let url = url::Url::parse(base_url)?;
    match url.host().map(|h| h.to_owned()) {
        Some(url::Host::Ipv4(ip)) if ip.is_loopback() || ip.is_unspecified() => {
            anyhow::bail!("proxyDHCP: machines can't reach {ip}, the address in MDM_NETBOOT_URL")
        }
        Some(url::Host::Ipv6(_)) | None => {
            anyhow::bail!("proxyDHCP needs an IPv4 address or a name in MDM_NETBOOT_URL")
        }
        Some(h) => Ok(h),
    }
}

/// The first IPv4 address of a name that other machines can use, asked for until there is one.
async fn resolve(name: &str) -> std::net::Ipv4Addr {
    let mut warned = false;
    loop {
        if let Ok(found) = tokio::net::lookup_host((name, 0)).await {
            for a in found {
                match a.ip() {
                    std::net::IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => {
                        return ip
                    }
                    _ => {}
                }
            }
        }
        if !warned {
            tracing::warn!(%name, "proxyDHCP: no IPv4 address for the name in MDM_NETBOOT_URL yet; asking again");
            warned = true;
        }
        tokio::time::sleep(std::time::Duration::from_secs(RESOLVE_RETRY_SECS)).await;
    }
}

/// Start the proxyDHCP server (`MDM_NETBOOT_PROXYDHCP_LISTEN`, e.g. `0.0.0.0:67`), which also
/// listens on port 4011 of the same address. Settings that can't work are an error; a port that
/// can't be opened is logged and leaves the rest of the device service running.
pub fn spawn_proxy_dhcp(
    listen: &str,
    base_url: &str,
    loader_dir: Option<std::path::PathBuf>,
) -> anyhow::Result<()> {
    use mdm_netboot::proxydhcp::{self, Port, ProxyDhcp, BOOT_SERVER_PORT};
    use std::net::SocketAddrV4;

    let addr: SocketAddrV4 = listen.trim().parse().map_err(|_| {
        anyhow::anyhow!("MDM_NETBOOT_PROXYDHCP_LISTEN: `{listen}` is not an IPv4 address:port")
    })?;
    let Some(dir) = loader_dir else {
        anyhow::bail!("MDM_NETBOOT_PROXYDHCP_LISTEN needs MDM_NETBOOT_DIR (the boot loaders)");
    };
    let host = proxy_dhcp_host(base_url)?;
    tokio::spawn(async move {
        let server = match host {
            url::Host::Ipv4(ip) => ip,
            url::Host::Domain(name) => resolve(&name).await,
            url::Host::Ipv6(_) => return, // refused above
        };
        let dhcp = match proxydhcp::bind(addr, server) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(listen = %addr, error = %e,
                    "proxyDHCP is off: the port can't be opened (another DHCP server has it, or this user may not open ports below 1024)");
                return;
            }
        };
        let boot_addr = SocketAddr::from((*addr.ip(), BOOT_SERVER_PORT));
        let boot = match mdm_netboot::tftp::bind(boot_addr) {
            Ok(s) => Arc::new(s),
            Err(e) => {
                tracing::error!(listen = %boot_addr, error = %e, "proxyDHCP is off: the port can't be opened");
                return;
            }
        };
        tracing::info!(listen = %addr, boot_server = %boot_addr, tftp = %server, "network boot proxyDHCP listening");
        let proxy = ProxyDhcp::new(server, dir);
        let any = Arc::new(dhcp.any);
        match dhcp.own.map(Arc::new) {
            Some(own) => {
                tokio::join!(
                    proxy.serve(any, own.clone(), Port::Dhcp),
                    proxy.serve(own.clone(), own, Port::Dhcp),
                    proxy.serve(boot.clone(), boot, Port::BootServer),
                );
            }
            None => {
                tokio::join!(
                    proxy.serve(any.clone(), any, Port::Dhcp),
                    proxy.serve(boot.clone(), boot, Port::BootServer),
                );
            }
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_dhcp_settings() {
        let host = |u: &str| proxy_dhcp_host(u).ok().map(|h| h.to_string());
        assert_eq!(
            host("http://192.168.1.5:8081").as_deref(),
            Some("192.168.1.5")
        );
        assert_eq!(host("http://mdm.lan").as_deref(), Some("mdm.lan"));
        assert_eq!(host("http://127.0.0.1:8081"), None);
        assert_eq!(host("http://[fd00::5]:8081"), None);
        let start = |listen: &str, dir: Option<&str>| {
            spawn_proxy_dhcp(listen, "http://192.168.1.5:8081", dir.map(Into::into))
                .unwrap_err()
                .to_string()
        };
        assert!(start("67", Some("/netboot")).contains("not an IPv4 address:port"));
        assert!(start("[::]:67", Some("/netboot")).contains("not an IPv4 address:port"));
        assert!(start("0.0.0.0:67", None).contains("MDM_NETBOOT_DIR"));
    }

    #[test]
    fn ranges_cross_extents() {
        use mdm_netboot::iso::Extent;
        let e = |offset, size| Extent { offset, size };
        let cut = |start, end| {
            slice_extents(&[e(1000, 10), e(5000, 10), e(9000, 5)], start, end)
                .iter()
                .map(|x| (x.offset, x.size))
                .collect::<Vec<_>>()
        };
        assert_eq!(cut(0, 24), [(1000, 10), (5000, 10), (9000, 5)]);
        assert_eq!(cut(8, 20), [(1008, 2), (5000, 10), (9000, 1)]);
        assert_eq!(cut(10, 10), [(5000, 1)]);
        assert_eq!(cut(24, 24), [(9004, 1)]);
    }

    #[test]
    fn picks_the_address_family_the_client_used() {
        let v6 = Some("http://[fd00::5]:8081");
        assert_eq!(
            base_for("http://10.0.0.5:8081", v6, "fd00::99"),
            "http://[fd00::5]:8081"
        );
        assert_eq!(
            base_for("http://10.0.0.5:8081", v6, "10.0.0.99"),
            "http://10.0.0.5:8081"
        );
        assert_eq!(
            base_for("http://10.0.0.5:8081", None, "fd00::99"),
            "http://10.0.0.5:8081"
        );
    }

    #[test]
    fn normalises_facts() {
        let q: HashMap<String, String> = [
            ("mac", "00-0C-29-AB-CD-EF"),
            ("uuid", "00000000-0000-0000-0000-000000000000"),
            ("serial", "To Be Filled By O.E.M."),
            ("product", "VMware7,1"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        let f = facts(&q);
        assert_eq!(f.mac.as_deref(), Some("00:0c:29:ab:cd:ef"));
        assert!(f.smbios_uuid.is_none());
        assert!(f.serial.is_none());
        // The UUID one firmware maker gives every board names no machine either.
        let q = HashMap::from([(
            "uuid".to_string(),
            "03000200-0400-0500-0006-000700080009".to_string(),
        )]);
        assert!(facts(&q).smbios_uuid.is_none());
        assert_eq!(f.product.as_deref(), Some("VMware7,1"));
        assert_eq!(normalise_code("abcd-efgh-23"), "mdmcode_ABCDEFGH23");
    }
}
