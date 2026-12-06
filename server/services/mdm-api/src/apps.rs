// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Content uploads, the Android app catalog, agent releases and QR provisioning
//! (PLAN.md "Offline content", "App lifecycle and internal app store",
//! "Android kiosk mode and QR provisioning").

use crate::handlers::{issue_token, CreateToken};
use crate::AppState;
use axum::{
    body::Body,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use mdm_core::Platform;
use mdm_db::{apps, audit};
use mdm_http::{check_len, page_limit, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

/// Android package name of this MDM's agent (the device admin component lives in it).
pub const ANDROID_AGENT_PACKAGE: &str = "net.yplo.mydm.agent";
pub const ANDROID_ADMIN_RECEIVER: &str = ".AdminReceiver";

pub(crate) fn store(st: &AppState) -> ApiResult<&mdm_content::ContentStore> {
    st.content.as_ref().ok_or_else(|| {
        ApiError::Unavailable("content store is not configured (MDM_CONTENT_DIR)".into())
    })
}

pub(crate) fn content_err(e: mdm_content::ContentError) -> ApiError {
    match e {
        mdm_content::ContentError::TooLarge(_)
        | mdm_content::ContentError::HashMismatch { .. }
        | mdm_content::ContentError::Stream(_) => ApiError::BadRequest(e.to_string()),
        mdm_content::ContentError::Io(e) => ApiError::Internal(e.into()),
    }
}

/// Stream a request body into the store and register it for the tenant.
async fn ingest(
    st: &AppState,
    headers: &HeaderMap,
    body: Body,
    media_type: &str,
) -> ApiResult<apps::Blob> {
    let store = store(st)?;
    let expect = headers
        .get("x-content-sha256")
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase);
    let filename = headers
        .get("x-filename")
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            s.chars()
                .filter(|c| !c.is_control())
                .take(255)
                .collect::<String>()
        });
    // `content.max_upload_mb` (MDM_CONTENT_MAX_MB locks it).
    let max_bytes = crate::settings::values(st)
        .await?
        .int("content.max_upload_mb") as u64
        * 1024
        * 1024;
    let stored = store
        .put_stream(body.into_data_stream(), max_bytes, expect.as_deref())
        .await
        .map_err(content_err)?;
    let mut tx = st.pool.begin().await?;
    let blob = apps::register_blob(
        &mut tx,
        st.tenant_id,
        &stored.sha256,
        stored.size as i64,
        media_type,
        filename.as_deref(),
        &crate::rbac::actor(),
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &crate::rbac::actor(),
        "content.upload",
        &format!("content:{}", stored.sha256),
        json!({"size": stored.size, "media_type": media_type, "filename": filename}),
    )
    .await?;
    tx.commit().await?;
    Ok(blob)
}

/// `POST /api/v1/content`: raw bytes in, `{sha256, size}` out. Optional headers:
/// `X-Content-SHA256` (refuse if different), `X-Filename`.
pub async fn upload_content(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<(StatusCode, Json<apps::Blob>)> {
    let media = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .chars()
        .take(100)
        .collect::<String>();
    Ok((
        StatusCode::CREATED,
        Json(ingest(&st, &headers, body, &media).await?),
    ))
}

#[derive(Serialize)]
pub struct UploadedDesktopPackage {
    blob: apps::Blob,
    info: mdm_pkginfo::PkgInfo,
    /// A ready `desktop.applications@1` value for a policy that installs this package. For an EXE
    /// the installer isn't recognised (`info.installer` empty), add the silent switches and check
    /// the installed name before publishing.
    setting: Value,
}

/// Import options for `POST /api/v1/apps/desktop` (query string, all optional).
#[derive(Deserialize)]
pub struct DesktopUploadOptions {
    /// `machine` (default: all users) or `package` (as the package is built).
    #[serde(default)]
    scope: Option<String>,
    /// Delete the desktop shortcuts the installer adds (default off).
    #[serde(default)]
    remove_desktop_shortcuts: Option<bool>,
}

/// The `desktop.applications@1` value an upload suggests. Read values that the schema would refuse
/// (a version with spaces, an overlong name) are left out or cut, so the value always validates.
fn suggested_setting(
    info: &mdm_pkginfo::PkgInfo,
    blob: &apps::Blob,
    filename: Option<String>,
    all_users: bool,
    remove_shortcuts: bool,
) -> Value {
    let name: String = info
        .name
        .clone()
        .or(filename)
        .unwrap_or_else(|| "Application".into())
        .chars()
        .take(100)
        .collect();
    let mut setting = json!({
        "name": name,
        "action": "install",
        "format": info.format,
        "mdm": {"sha256": blob.sha256, "size": blob.size},
    });
    // What the package is built for (the publish fills it in again from the file).
    let archs = mdm_core::arch::list_for(info.architecture.as_deref());
    if !archs.is_empty() {
        setting["mdm"]["architectures"] = json!(archs);
    }
    let version_ok = |v: &str| {
        (1..=64).contains(&v.len())
            && v.chars()
                .all(|c| c.is_ascii_alphanumeric() || ".+~:_-".contains(c))
    };
    if let Some(v) = info.version.as_deref().filter(|v| version_ok(v)) {
        setting["version"] = json!(v);
    }
    let scope = if all_users { "machine" } else { "package" };
    match info.format {
        "msi" => {
            setting["product_code"] = json!(info.product_code);
            setting["install_scope"] = json!(scope);
            setting["remove_desktop_shortcuts"] = json!(remove_shortcuts);
        }
        "deb" | "rpm" => setting["package_name"] = json!(info.package_name),
        _ => {
            let mut args = mdm_pkginfo::silent_args(info.installer.unwrap_or_default());
            if !all_users {
                args.retain(|a| *a != "/ALLUSERS");
            }
            setting["install_args"] = json!(args);
            setting["display_name"] = json!(name);
            // Installers add the version or architecture to the name they register
            // ("Notepad++ (64-bit x64)"), so a name read from the EXE matches by its start.
            if info.name.is_some() {
                setting["display_name_match"] = json!("prefix");
            }
            setting["install_scope"] = json!(scope);
            setting["remove_desktop_shortcuts"] = json!(remove_shortcuts);
        }
    }
    setting
}

/// `POST /api/v1/apps/desktop`: upload an MSI, EXE, .deb or .rpm (raw bytes, optional
/// `X-Filename`). Stored in the content store like `/content`, then read on the server
/// (`mdm_pkginfo`) so the product code, package name and version are filled in for the admin
/// (PLAN.md, App catalog). A file that is none of these is refused (it stays in the content
/// store only as plain content, which no policy uses). The suggested setting installs for all
/// users unless `?scope=package`, and removes added desktop shortcuts with
/// `?remove_desktop_shortcuts=true`.
pub async fn upload_desktop_package(
    State(st): State<AppState>,
    Query(opt): Query<DesktopUploadOptions>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<(StatusCode, Json<UploadedDesktopPackage>)> {
    let all_users = match opt.scope.as_deref() {
        None | Some("machine") => true,
        Some("package") => false,
        Some(_) => {
            return Err(ApiError::BadRequest(
                "scope must be machine or package".into(),
            ))
        }
    };
    let blob = ingest(&st, &headers, body, "application/octet-stream").await?;
    let path = store(&st)?.path(&blob.sha256).ok_or(ApiError::NotFound)?;
    let info = tokio::task::spawn_blocking(move || {
        let bytes = std::fs::read(path)?;
        mdm_pkginfo::inspect(&bytes)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
    })
    .await
    .map_err(|e| ApiError::Internal(e.into()))?
    .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let filename = headers
        .get("x-filename")
        .and_then(|v| v.to_str().ok())
        .map(|f| f.chars().take(100).collect::<String>());
    let setting = suggested_setting(
        &info,
        &blob,
        filename,
        all_users,
        opt.remove_desktop_shortcuts.unwrap_or(false),
    );
    Ok((
        StatusCode::CREATED,
        Json(UploadedDesktopPackage {
            blob,
            info,
            setting,
        }),
    ))
}

#[derive(Deserialize)]
pub struct Limit {
    #[serde(default)]
    limit: Option<i64>,
}

pub async fn list_content(
    State(st): State<AppState>,
    Query(q): Query<Limit>,
) -> ApiResult<Json<Vec<apps::Blob>>> {
    Ok(Json(
        apps::blobs(&st.pool, st.tenant_id, page_limit(q.limit)).await?,
    ))
}

async fn parse_apk(st: &AppState, sha256: &str) -> ApiResult<mdm_apk::ApkInfo> {
    let path = store(st)?.path(sha256).ok_or(ApiError::NotFound)?;
    tokio::task::spawn_blocking(move || {
        let f = std::fs::File::open(path)?;
        mdm_apk::parse(std::io::BufReader::new(f))
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
    })
    .await
    .map_err(|e| ApiError::Internal(e.into()))?
    .map_err(|e| ApiError::BadRequest(format!("not a readable APK: {e}")))
}

#[derive(Serialize)]
pub struct UploadedApp {
    app: apps::App,
    version: apps::AppVersion,
    /// A ready `android.applications@1` value for a policy that requires this version.
    setting: Value,
}

/// `POST /api/v1/apps/android`: upload an APK. The server reads package, version and signer;
/// every version is kept. Uploading the same version again with the same bytes is a no-op.
pub async fn upload_android_app(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<(StatusCode, Json<UploadedApp>)> {
    let blob = ingest(
        &st,
        &headers,
        body,
        "application/vnd.android.package-archive",
    )
    .await?;
    let info = parse_apk(&st, &blob.sha256).await?;
    let name = headers
        .get("x-app-name")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().chars().take(200).collect::<String>())
        .filter(|s| !s.is_empty())
        .or_else(|| info.label.clone())
        .unwrap_or_else(|| info.package_name.clone());
    let mut tx = st.pool.begin().await?;
    let app = apps::upsert_app(
        &mut tx,
        st.tenant_id,
        "android",
        &info.package_name,
        &name,
        &crate::rbac::actor(),
    )
    .await?;
    let cert = info.signing_cert_sha256.first().cloned();
    let (status, version) = match apps::version(&mut tx, st.tenant_id, app.id, info.version_code)
        .await?
    {
        Some(v) if v.sha256 == blob.sha256 => (StatusCode::OK, v),
        Some(_) => {
            return Err(ApiError::Conflict(format!(
                "{} version {} was already uploaded with different contents; bump versionCode",
                info.package_name, info.version_code
            )))
        }
        None => {
            // A new version must be signed by the same certificate as the earlier ones,
            // or Android would refuse the update anyway.
            let earlier = apps::versions(&st.pool, st.tenant_id, app.id).await?;
            if let (Some(prev), Some(c)) = (
                earlier.first().and_then(|v| v.signing_cert_sha256.clone()),
                cert.as_ref(),
            ) {
                if &prev != c {
                    return Err(ApiError::Conflict(
                        "this APK is signed by a different certificate than earlier versions"
                            .into(),
                    ));
                }
            }
            let v = apps::insert_version(
                &mut tx,
                st.tenant_id,
                app.id,
                info.version_code,
                info.version_name.as_deref(),
                &blob.sha256,
                blob.size,
                cert.as_deref(),
                info.min_sdk.map(|x| x as i32),
                &json!({"target_sdk": info.target_sdk, "signing_certs": info.signing_cert_sha256}),
                &crate::rbac::actor(),
            )
            .await?;
            audit::append(&mut tx, st.tenant_id, &crate::rbac::actor(), "app.version.add", &format!("app:{}", app.id),
                json!({"package": info.package_name, "version_code": info.version_code, "sha256": blob.sha256})).await?;
            (StatusCode::CREATED, v)
        }
    };
    tx.commit().await?;
    let app = apps::get_app(&st.pool, st.tenant_id, app.id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let setting = application_setting(&app, &version, "FORCE_INSTALLED");
    Ok((
        status,
        Json(UploadedApp {
            app,
            version,
            setting,
        }),
    ))
}

/// `android.applications@1` value pointing at one catalog version.
pub fn application_setting(app: &apps::App, v: &apps::AppVersion, install_type: &str) -> Value {
    let mut mdm = json!({"versionCode": v.version_code, "sha256": v.sha256, "size": v.size});
    if let Some(c) = &v.signing_cert_sha256 {
        mdm["signingCertSha256"] = json!(c);
    }
    // The name devices show in the app store and install notifications (package name otherwise).
    if !app.name.trim().is_empty() && app.name != app.identifier {
        mdm["name"] = json!(app.name);
    }
    json!({"packageName": app.identifier, "installType": install_type, "minimumVersionCode": v.version_code, "mdm": mdm})
}

pub async fn list_apps(State(st): State<AppState>) -> ApiResult<Json<Vec<apps::App>>> {
    Ok(Json(apps::list_apps(&st.pool, st.tenant_id).await?))
}

pub async fn get_app(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    let app = apps::get_app(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let versions = apps::versions(&st.pool, st.tenant_id, id).await?;
    Ok(Json(json!({"app": app, "versions": versions})))
}

#[derive(Deserialize)]
pub struct ReleaseQuery {
    #[serde(default)]
    flavour: Option<String>,
}

/// `POST /api/v1/agent-releases/android?flavour=offline`: upload a signed agent APK and make it
/// the build QR provisioning installs.
pub async fn upload_android_release(
    State(st): State<AppState>,
    Query(q): Query<ReleaseQuery>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<(StatusCode, Json<apps::AgentRelease>)> {
    let flavour = q.flavour.unwrap_or_else(|| "offline".into());
    if !matches!(flavour.as_str(), "offline" | "gms") {
        return Err(ApiError::BadRequest(
            "`flavour` must be offline or gms".into(),
        ));
    }
    let blob = ingest(
        &st,
        &headers,
        body,
        "application/vnd.android.package-archive",
    )
    .await?;
    let info = parse_apk(&st, &blob.sha256).await?;
    let want = if flavour == "gms" {
        format!("{ANDROID_AGENT_PACKAGE}.gms")
    } else {
        ANDROID_AGENT_PACKAGE.to_string()
    };
    if info.package_name != want {
        return Err(ApiError::BadRequest(format!(
            "expected package {want}, got {}",
            info.package_name
        )));
    }
    let checksum = info
        .signature_checksum
        .ok_or_else(|| ApiError::BadRequest("APK has no v2/v3 signature".into()))?;
    let version = info
        .version_name
        .unwrap_or_else(|| info.version_code.to_string());
    let mut tx = st.pool.begin().await?;
    let rel = apps::add_release(
        &mut tx,
        st.tenant_id,
        "android",
        &flavour,
        &version,
        &blob.sha256,
        Some(&checksum),
        &crate::rbac::actor(),
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &crate::rbac::actor(),
        "agent_release.add",
        &format!("agent_release:android:{flavour}:{version}"),
        json!({"sha256": blob.sha256, "signature_checksum": checksum}),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(rel)))
}

#[derive(Deserialize)]
pub struct DesktopReleaseQuery {
    /// `deb`, `rpm`, `suse`, `static` (Linux) or `msi` (Windows), or `deb-desktop`,
    /// `rpm-desktop`, `suse-desktop` for the Linux desktop add-on (`mdm-agent-desktop`: tray,
    /// status window). Read from the file when left out (`rpm` for an RPM; `suse` must be given).
    #[serde(default)]
    package: Option<String>,
    /// `x86_64`, `aarch64` or `i686` (32-bit x86). Read from the file when left out.
    #[serde(default)]
    arch: Option<String>,
    /// Read from the file when left out (MSI ProductVersion, .deb Version, .rpm Version, without
    /// epoch or package revision); a static binary doesn't carry one, so it must be given.
    #[serde(default)]
    version: Option<String>,
    /// `win7`: the MSI is the Windows 7, 8 and 8.1 build (package key `msi-win7_<arch>`, PLAN.md
    /// "Windows 7, 8 and 8.1 agent"). Its file looks like any other MSI, so it must be named.
    #[serde(default)]
    variant: Option<String>,
}

/// What a desktop agent package says about itself (PLAN.md, Agent package metadata from the
/// binary): package type, architecture and version where the file carries them.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DesktopMeta {
    package: Option<&'static str>,
    arch: Option<&'static str>,
    version: Option<String>,
}

/// The agent's version without a Debian epoch (`1:`) or a package revision (`-1`, `-1.el9`).
fn upstream_version(v: &str) -> String {
    let v = v.split_once(':').map_or(v, |(_, rest)| rest);
    v.rsplit_once('-').map_or(v, |(up, _)| up).to_string()
}

fn norm_arch(a: &str) -> Option<&'static str> {
    match a.to_ascii_lowercase().as_str() {
        "x86_64" | "amd64" | "x64" | "intel64" => Some("x86_64"),
        "aarch64" | "arm64" => Some("aarch64"),
        // MSI summary Template `Intel`, Debian `i386`, rpm `i686`.
        "i686" | "i586" | "i386" | "x86" | "intel" => Some("i686"),
        _ => None,
    }
}

/// Read package type, architecture and version from an agent package. Refuses files that aren't
/// agent packages at all (other formats, or another package's name).
pub fn desktop_meta(bytes: &[u8]) -> Result<DesktopMeta, String> {
    if bytes.starts_with(b"\x7fELF") {
        // ELF header: EI_DATA at 5 (1 = little-endian), e_machine at 18.
        let machine = match (bytes.get(5), bytes.get(18..20)) {
            (Some(1), Some(m)) => u16::from_le_bytes([m[0], m[1]]),
            (Some(2), Some(m)) => u16::from_be_bytes([m[0], m[1]]),
            _ => 0,
        };
        return Ok(DesktopMeta {
            package: Some("static"),
            arch: match machine {
                0x3E => Some("x86_64"),
                0xB7 => Some("aarch64"),
                0x03 => Some("i686"),
                _ => None,
            },
            version: None,
        });
    }
    if looks_like("pkg", bytes) {
        // A FreeBSD package (compressed tar): its manifest isn't read here, so architecture and
        // version come from the upload's query, as for a static binary.
        return Ok(DesktopMeta {
            package: Some("pkg"),
            arch: None,
            version: None,
        });
    }
    let info = mdm_pkginfo::inspect(bytes).map_err(|e| e.to_string())?;
    // Package names: mydm-agent and mydm-agent-desktop.
    let addon = info.package_name.as_deref() == Some("mydm-agent-desktop");
    let package = match (info.format, addon) {
        ("msi", false) => "msi",
        ("deb", false) => "deb",
        ("rpm", false) => "rpm",
        ("deb", true) => "deb-desktop",
        ("rpm", true) => "rpm-desktop",
        (other, _) => return Err(format!("a {other} file is not an agent package")),
    };
    if let Some(name) = info.package_name.as_deref() {
        if name != "mydm-agent" && !addon {
            return Err(format!(
                "the package is {name}, not mydm-agent or mydm-agent-desktop"
            ));
        }
    }
    Ok(DesktopMeta {
        package: Some(package),
        arch: info.architecture.as_deref().and_then(norm_arch),
        // MSI ProductVersion as it is; .deb and .rpm without epoch and package revision.
        version: info.version.as_deref().map(|v| match package {
            "msi" => v.to_string(),
            _ => upstream_version(v),
        }),
    })
}

/// The release's package, architecture and version: what the admin gave, checked against what the
/// file says; what they left out, taken from the file.
fn resolve_release(
    q: &DesktopReleaseQuery,
    m: &DesktopMeta,
) -> Result<(String, String, String), String> {
    let package = match (q.package.as_deref(), m.package) {
        (Some(g), Some(f))
            if g == f
                || (g == "suse" && f == "rpm")
                || (g == "suse-desktop" && f == "rpm-desktop") =>
        {
            g.to_string()
        }
        (Some(g), Some(f)) => return Err(format!("the file is a {f} package, not {g}")),
        (Some(g), None) => g.to_string(),
        (None, Some(f)) => f.to_string(),
        (None, None) => return Err("give `package`: the file doesn't say".into()),
    };
    let arch = match (q.arch.as_deref(), m.arch) {
        (Some(g), Some(f)) if norm_arch(g) == Some(f) => f.to_string(),
        (Some(g), Some(f)) => return Err(format!("the file is built for {f}, not {g}")),
        (Some(g), None) => g.to_string(),
        (None, Some(f)) => f.to_string(),
        (None, None) => return Err("give `arch`: the file doesn't say".into()),
    };
    let version = match (q.version.as_deref().map(str::trim), m.version.as_deref()) {
        (Some(g), Some(f)) if g == f || upstream_version(g) == f => g.to_string(),
        (Some(g), Some(f)) => return Err(format!("the file is version {f}, not {g}")),
        (Some(g), None) if !g.is_empty() => g.to_string(),
        (_, Some(f)) => f.to_string(),
        _ => return Err("give `version`: the file doesn't say".into()),
    };
    Ok((package, arch, version))
}

/// File signatures: a wrong file is refused before any device could be offered it.
fn looks_like(package: &str, head: &[u8]) -> bool {
    match package.trim_end_matches("-desktop") {
        "deb" => head.starts_with(b"!<arch>\n"),
        "rpm" | "suse" => head.starts_with(&[0xED, 0xAB, 0xEE, 0xDB]),
        "static" => head.starts_with(b"\x7fELF"),
        "msi" => head.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]),
        // FreeBSD packages are tar archives, zstd-compressed by pkg 1.17 and later, xz before.
        "pkg" => {
            head.starts_with(&[0x28, 0xB5, 0x2F, 0xFD])
                || head.starts_with(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00])
        }
        _ => false,
    }
}

/// `POST /api/v1/agent-releases/desktop?package=deb&arch=x86_64&version=0.2.0`: upload a Windows
/// or Linux agent package and make it the current one for that package type and architecture.
/// Its SHA-256 goes into `/mdm/install.sh` or `/mdm/install.ps1`, which then only install it.
/// Package type, architecture and version are read from the file; given values are only checked
/// against it (a mismatch is refused), so all three may be left out except where the file doesn't
/// carry them (the version of a static binary, `suse` for an RPM).
pub async fn upload_desktop_release(
    State(st): State<AppState>,
    Query(q): Query<DesktopReleaseQuery>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<(StatusCode, Json<apps::AgentRelease>)> {
    let blob = ingest(&st, &headers, body, "application/octet-stream").await?;
    let path = store(&st)?.path(&blob.sha256).ok_or(ApiError::NotFound)?;
    let meta = tokio::task::spawn_blocking(move || {
        std::fs::read(path)
            .map(|bytes| (desktop_meta(&bytes), bytes[..bytes.len().min(8)].to_vec()))
    })
    .await
    .map_err(|e| ApiError::Internal(e.into()))?
    .map_err(|e| ApiError::Internal(e.into()))?;
    let (meta, head) = meta;
    let meta = meta.map_err(ApiError::BadRequest)?;
    let (package, arch, version) = resolve_release(&q, &meta).map_err(ApiError::BadRequest)?;
    let key = match q.variant.as_deref() {
        None | Some("") => format!("{package}-{arch}"),
        Some("win7") if package == "msi" => format!("msi-win7_{arch}"),
        Some(_) => {
            return Err(ApiError::BadRequest(
                "`variant` can only be win7, and only for an msi".into(),
            ))
        }
    };
    if !mdm_core::install::is_package_key(&key) {
        return Err(ApiError::BadRequest(
            "`package` must be deb, rpm, suse, static, msi, pkg, deb-desktop, rpm-desktop or suse-desktop and `arch` x86_64, aarch64 or i686".into(),
        ));
    }
    let version_ok = !version.is_empty()
        && version.len() <= 64
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-+~_".contains(c));
    if !version_ok {
        return Err(ApiError::BadRequest(
            "`version` is not a valid version string".into(),
        ));
    }
    let platform = mdm_core::updates::flavour_platform(&package);
    if !looks_like(&package, &head) {
        return Err(ApiError::BadRequest(format!(
            "the file is not a {package} package"
        )));
    }
    let mut tx = st.pool.begin().await?;
    let rel = apps::add_release(
        &mut tx,
        st.tenant_id,
        platform,
        &key,
        &version,
        &blob.sha256,
        None,
        &crate::rbac::actor(),
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &crate::rbac::actor(),
        "agent_release.add",
        &format!("agent_release:{platform}:{key}:{version}"),
        json!({"sha256": blob.sha256, "from_file": {"package": meta.package, "arch": meta.arch, "version": meta.version}}),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(rel)))
}

pub async fn list_releases(State(st): State<AppState>) -> ApiResult<Json<Vec<apps::AgentRelease>>> {
    Ok(Json(apps::releases(&st.pool, st.tenant_id).await?))
}

// ---- QR provisioning -----------------------------------------------------------------

#[derive(Deserialize)]
pub struct Wifi {
    ssid: String,
    /// NONE, WPA, WEP or EAP (Android provisioning values).
    #[serde(default)]
    security: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    hidden: bool,
}

#[derive(Deserialize)]
pub struct AndroidQr {
    #[serde(default)]
    device_group_id: Option<Uuid>,
    #[serde(default)]
    description: Option<String>,
    /// Default 24 hours, at most 30 days.
    #[serde(default)]
    ttl_hours: Option<i64>,
    #[serde(default)]
    max_uses: Option<i32>,
    /// fully_managed (default) or cope_work_profile.
    #[serde(default)]
    management_mode: Option<String>,
    #[serde(default)]
    wifi: Option<Wifi>,
    #[serde(default)]
    flavour: Option<String>,
    /// Leave all system apps enabled (default true: fewer surprises on first boot).
    #[serde(default)]
    leave_system_apps: Option<bool>,
}

/// `POST /api/v1/enrollment/android-qr`: an enrollment token plus the Android provisioning JSON
/// and its QR code (SVG). The QR is a secret: it holds the token and the Wi-Fi password.
pub async fn android_qr(
    State(st): State<AppState>,
    Json(body): Json<AndroidQr>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let install = st
        .install
        .clone()
        .ok_or_else(|| ApiError::Unavailable("MDM_PUBLIC_URL is not set".into()))?;
    let mode = body
        .management_mode
        .unwrap_or_else(|| "fully_managed".into());
    if !matches!(mode.as_str(), "fully_managed" | "cope_work_profile") {
        return Err(ApiError::BadRequest("`management_mode` must be fully_managed or cope_work_profile (BYOD enrolls from the company portal)".into()));
    }
    let flavour = body.flavour.unwrap_or_else(|| "offline".into());
    let rel = apps::current_release(&st.pool, st.tenant_id, "android", &flavour)
        .await?
        .ok_or_else(|| {
            ApiError::Conflict(format!("upload an Android agent release ({flavour}) first"))
        })?;
    // Short keys keep the QR code small (the agent also reads the long names): s = server URL,
    // t = token, p = root CA pin as base64url, m = management mode (left out when it's the default).
    let mut extras = json!({"s": install.server_url});
    if mode != "fully_managed" {
        extras["m"] = json!(mode);
    }
    if let Some(pin) = &install.ca_sha256 {
        let raw = hex::decode(pin).map_err(|e| ApiError::Internal(e.into()))?;
        extras["p"] = json!(mdm_core::envelope::b64(&raw));
    }
    let mut prov = json!({
    "android.app.extra.PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME":
        if flavour == "gms" {
            format!("{ANDROID_AGENT_PACKAGE}.gms/{ANDROID_AGENT_PACKAGE}{ANDROID_ADMIN_RECEIVER}")
        } else {
            // `pkg/.Class` is Android's short form for a class in the app's own package.
            format!("{ANDROID_AGENT_PACKAGE}/{ANDROID_ADMIN_RECEIVER}")
        },
    "android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_DOWNLOAD_LOCATION":
        // Short form (QR density): the first 16 hex of the APK's SHA-256; Android checks the
        // signing certificate against the checksum below.
        format!("{}/mdm/a/{}", install.bootstrap_url, &rel.sha256[..12]),
    "android.app.extra.PROVISIONING_DEVICE_ADMIN_SIGNATURE_CHECKSUM": rel.signature_checksum,
    });
    // Optional: costs about 70 characters of QR code. Without it Android turns off the
    // manufacturer's non-essential apps on fully managed devices.
    if body.leave_system_apps.unwrap_or(true) {
        prov["android.app.extra.PROVISIONING_LEAVE_ALL_SYSTEM_APPS_ENABLED"] = json!(true);
    }
    let mut wifi_ssid = None;
    if let Some(w) = &body.wifi {
        check_len("wifi.ssid", Some(&w.ssid), 32)?;
        check_len("wifi.password", w.password.as_deref(), 63)?;
        let sec = w.security.clone().unwrap_or_else(|| {
            if w.password.is_some() {
                "WPA".into()
            } else {
                "NONE".into()
            }
        });
        if !matches!(sec.as_str(), "NONE" | "WPA" | "WEP" | "EAP") {
            return Err(ApiError::BadRequest(
                "`wifi.security` must be NONE, WPA, WEP or EAP".into(),
            ));
        }
        prov["android.app.extra.PROVISIONING_WIFI_SSID"] = json!(w.ssid);
        prov["android.app.extra.PROVISIONING_WIFI_SECURITY_TYPE"] = json!(sec);
        prov["android.app.extra.PROVISIONING_WIFI_HIDDEN"] = json!(w.hidden);
        if let Some(p) = &w.password {
            prov["android.app.extra.PROVISIONING_WIFI_PASSWORD"] = json!(p);
        }
        wifi_ssid = Some(w.ssid.clone());
    }
    let req = CreateToken {
        description: body
            .description
            .clone()
            .or_else(|| Some(format!("Android QR ({mode})"))),
        platform: Some(Platform::Android),
        device_group_id: body.device_group_id,
        max_uses: body.max_uses,
        ttl_hours: body.ttl_hours,
        management_mode: Some(mode.clone()),
    };
    let (token, row) = issue_token(
        &st,
        &req,
        None,
        24 * 30,
        json!({"via": "android_qr", "management_mode": mode, "wifi_ssid": wifi_ssid}),
        true,
    )
    .await?;
    extras["t"] = json!(token);
    prov["android.app.extra.PROVISIONING_ADMIN_EXTRAS_BUNDLE"] = extras;
    let text = serde_json::to_string(&prov).map_err(|e| ApiError::Internal(e.into()))?;
    let svg = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::L)
        .map_err(|e| {
            ApiError::BadRequest(format!("provisioning data does not fit in a QR code: {e}"))
        })?
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(480, 480)
        .build();
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"enrollment_token": row, "token": token, "provisioning": prov, "qr_svg": svg, "secret": true}),
        ),
    ))
}

#[derive(Deserialize)]
pub struct AndroidByod {
    #[serde(default)]
    device_group_id: Option<Uuid>,
    #[serde(default)]
    description: Option<String>,
    /// Default 7 days, at most 30.
    #[serde(default)]
    ttl_hours: Option<i64>,
    #[serde(default)]
    max_uses: Option<i32>,
}

/// Percent-encoding for a value in the link's fragment (everything but RFC 3986 unreserved).
fn fragment_value(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for b in v.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The personal phone enrollment link (contract §31): the token and server ride in the fragment,
/// which browsers never send, so they can't land in a web server or proxy log.
pub(crate) fn byod_link(
    bootstrap_url: &str,
    server_url: &str,
    token: &str,
    pin: Option<&str>,
) -> String {
    let mut link = format!(
        "{}/mdm/byod#s={}&t={}",
        bootstrap_url.trim_end_matches('/'),
        fragment_value(server_url),
        fragment_value(token)
    );
    if let Some(p) = pin {
        link.push_str("&p=");
        link.push_str(&fragment_value(p));
    }
    link
}

/// `POST /api/v1/enrollment/android-byod`: an enrollment link for personal phones, which get a
/// work profile (docs/design/android-management-modes.md, "Build spec: work profiles"). The token
/// enrolls only `byod_work_profile` devices. The link and its QR are secrets: they hold the token.
pub async fn android_byod(
    State(st): State<AppState>,
    Json(body): Json<AndroidByod>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let install = st
        .install
        .clone()
        .ok_or_else(|| ApiError::Unavailable("MDM_PUBLIC_URL is not set".into()))?;
    apps::current_release(&st.pool, st.tenant_id, "android", "offline")
        .await?
        .ok_or_else(|| {
            ApiError::Conflict("upload an Android agent release (offline) first".into())
        })?;
    let pin = match &install.ca_sha256 {
        Some(p) => Some(mdm_core::envelope::b64(
            &hex::decode(p).map_err(|e| ApiError::Internal(e.into()))?,
        )),
        None => None,
    };
    let req = CreateToken {
        description: body
            .description
            .clone()
            .or_else(|| Some("Android personal device (work profile)".into())),
        platform: Some(Platform::Android),
        device_group_id: body.device_group_id,
        max_uses: body.max_uses,
        ttl_hours: body.ttl_hours,
        management_mode: Some(mdm_core::android_privacy::BYOD.into()),
    };
    let (token, row) = issue_token(
        &st,
        &req,
        Some(24 * 7),
        24 * 30,
        json!({"via": "android_byod", "management_mode": mdm_core::android_privacy::BYOD}),
        true,
    )
    .await?;
    let link = byod_link(
        &install.bootstrap_url,
        &install.server_url,
        &token,
        pin.as_deref(),
    );
    let svg = qrcode::QrCode::with_error_correction_level(link.as_bytes(), qrcode::EcLevel::L)
        .map_err(|e| ApiError::BadRequest(format!("the link does not fit in a QR code: {e}")))?
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(480, 480)
        .build();
    let apk_url = format!(
        "{}/mdm/byod/app.apk",
        install.bootstrap_url.trim_end_matches('/')
    );
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"enrollment_token": row, "token": token, "link": link, "qr_svg": svg, "apk_url": apk_url, "secret": true}),
        ),
    ))
}

#[derive(Deserialize)]
pub struct InstalledQuery {
    #[serde(default)]
    platform: Option<Platform>,
    #[serde(default)]
    q: Option<String>,
    /// Also list operating-system packages (dpkg/rpm base system, Android system apps).
    #[serde(default)]
    include_os: bool,
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    app_key: Option<String>,
}

fn caller_groups() -> Option<Vec<Uuid>> {
    crate::rbac::PRINCIPAL
        .try_with(|p| p.device_groups.clone())
        .ok()
        .flatten()
}

/// `GET /api/v1/installed-apps`: every app installed on the fleet, collated by platform, with
/// device counts and versions (inventory, PLAN.md Device inventory). Scoped callers see only
/// their device groups.
pub async fn installed_apps(
    State(st): State<AppState>,
    Query(q): Query<InstalledQuery>,
) -> ApiResult<Json<Vec<mdm_db::inventory::InstalledApp>>> {
    check_len("q", q.q.as_deref(), 100)?;
    let groups = caller_groups();
    Ok(Json(
        mdm_db::inventory::installed_apps(
            &st.pool,
            st.tenant_id,
            groups.as_deref(),
            q.platform.map(Platform::as_str),
            q.q.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            q.include_os,
            q.limit.unwrap_or(2000).clamp(1, 10_000),
        )
        .await?,
    ))
}

/// `GET /api/v1/installed-apps/devices?app_key=…`: the devices that have one app, with versions.
pub async fn installed_app_devices(
    State(st): State<AppState>,
    Query(q): Query<InstalledQuery>,
) -> ApiResult<Json<Vec<Value>>> {
    let key = q
        .app_key
        .ok_or_else(|| ApiError::BadRequest("`app_key` is required".into()))?;
    check_len("app_key", Some(&key), 300)?;
    let groups = caller_groups();
    Ok(Json(
        mdm_db::inventory::devices_with_app(&st.pool, st.tenant_id, groups.as_deref(), &key)
            .await?,
    ))
}

/// `GET /api/v1/apps/{id}/icon`: the app's icon (copied from its feed by staging, PLAN.md
/// "Installed apps linked to feed packages"). Only raster images are stored; sent with
/// `nosniff` and a CSP that allows nothing, so a file can't act as a page.
pub async fn app_icon(
    State(st): State<AppState>,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
) -> ApiResult<axum::response::Response> {
    use axum::http::header;
    use axum::response::IntoResponse;
    use tokio::io::AsyncReadExt;
    let (sha, kind) = mdm_db::app_updates::app_icon(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let mut f = store(&st)?.open(&sha).await.ok_or(ApiError::NotFound)?;
    let mut bytes = Vec::new();
    f.read_to_end(&mut bytes)
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;
    Ok((
        [
            (header::CONTENT_TYPE, kind),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'".to_string(),
            ),
            (header::CACHE_CONTROL, "private, max-age=86400".to_string()),
            (header::ETAG, format!("\"{sha}\"")),
        ],
        bytes,
    )
        .into_response())
}

#[cfg(test)]
mod byod_tests {
    #[test]
    fn link_keeps_the_token_in_the_fragment() {
        let l = super::byod_link(
            "http://mdm.lan:8081/",
            "https://mdm.lan:8443",
            "mdmenr_ab-c",
            Some("q+/="),
        );
        assert_eq!(
            l,
            "http://mdm.lan:8081/mdm/byod#s=https%3A%2F%2Fmdm.lan%3A8443&t=mdmenr_ab-c&p=q%2B%2F%3D"
        );
        assert!(!l.split('#').next().unwrap().contains("mdmenr"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blob() -> apps::Blob {
        apps::Blob {
            sha256: "a".repeat(64),
            size: 7,
            media_type: "application/octet-stream".into(),
            filename: None,
            created_by: "test".into(),
            created_at: chrono::Utc::now(),
        }
    }

    fn valid(value: &Value) {
        let s: mdm_core::policy::Setting = serde_json::from_value(
            json!({"type": "desktop.applications@1", "id": "app", "value": value}),
        )
        .unwrap();
        crate::policy::validate_setting(&s).unwrap();
    }

    fn info(format: &'static str) -> mdm_pkginfo::PkgInfo {
        // An empty PkgInfo: what a bare PE header reads as.
        let mut i = mdm_pkginfo::inspect(b"MZ").unwrap();
        i.format = format;
        i
    }

    #[test]
    fn exe_suggestions_for_known_installers_validate() {
        let mut i = info("exe");
        i.name = Some("WinMerge".into());
        i.version = Some("2.16.60.2".into());
        i.installer = Some("inno");
        let s = suggested_setting(&i, &blob(), Some("WinMerge-Setup.exe".into()), true, true);
        valid(&s);
        assert_eq!(s["display_name"], "WinMerge");
        assert_eq!(s["display_name_match"], "prefix");
        assert_eq!(s["install_scope"], "machine");
        assert_eq!(s["remove_desktop_shortcuts"], true);
        assert!(s["install_args"]
            .as_array()
            .unwrap()
            .contains(&json!("/ALLUSERS")));
        let s = suggested_setting(&i, &blob(), None, false, false);
        valid(&s);
        assert!(!s["install_args"]
            .as_array()
            .unwrap()
            .contains(&json!("/ALLUSERS")));
        // A version the schema would refuse is left out; an unknown EXE has no switches.
        i.version = Some("1.0 beta".into());
        i.installer = None;
        i.name = None;
        let s = suggested_setting(&i, &blob(), Some("tool.exe".into()), true, false);
        valid(&s);
        assert!(s.get("version").is_none() && s.get("display_name_match").is_none());
        assert_eq!(s["install_args"], json!([]));
    }

    #[test]
    fn msi_suggestion_installs_for_all_users_by_default() {
        let mut i = info("msi");
        i.name = Some("Notepad++ (x64)".into());
        i.version = Some("8.9.9.1".into());
        i.product_code = Some("{A23B657D-838B-4C9B-8F9D-386E50C1A76B}".into());
        let s = suggested_setting(&i, &blob(), None, true, false);
        valid(&s);
        assert_eq!(s["install_scope"], "machine");
    }
}

#[cfg(test)]
mod release_meta_tests {
    use super::*;

    fn q(package: Option<&str>, arch: Option<&str>, version: Option<&str>) -> DesktopReleaseQuery {
        DesktopReleaseQuery {
            package: package.map(Into::into),
            arch: arch.map(Into::into),
            version: version.map(Into::into),
            variant: None,
        }
    }

    #[test]
    fn read_from_the_file_and_checked_against_it() {
        let deb =
            desktop_meta(&mdm_pkginfo::build::deb("mydm-agent", "1:0.4.0-2", "amd64")).unwrap();
        assert_eq!(
            deb,
            DesktopMeta {
                package: Some("deb"),
                arch: Some("x86_64"),
                version: Some("0.4.0".into())
            }
        );
        assert_eq!(
            resolve_release(&q(None, None, None), &deb).unwrap(),
            ("deb".into(), "x86_64".into(), "0.4.0".into())
        );
        // A lab suffix on the typed version is kept.
        assert_eq!(
            resolve_release(&q(Some("deb"), Some("amd64"), Some("0.4.0-lab1")), &deb)
                .unwrap()
                .2,
            "0.4.0-lab1"
        );
        assert!(resolve_release(&q(Some("msi"), None, None), &deb).is_err());
        assert!(resolve_release(&q(None, Some("aarch64"), None), &deb).is_err());
        assert!(resolve_release(&q(None, None, Some("0.5.0")), &deb).is_err());

        let msi = desktop_meta(&mdm_pkginfo::build::msi("MyDM Agent", "0.4.0", "Arm64")).unwrap();
        assert_eq!((msi.package, msi.arch), (Some("msi"), Some("aarch64")));
        // `suse` is an RPM flavour the file can't tell apart: allowed when typed.
        let rpm = DesktopMeta {
            package: Some("rpm"),
            arch: Some("x86_64"),
            version: Some("0.4.0".into()),
        };
        assert_eq!(
            resolve_release(&q(Some("suse"), None, None), &rpm)
                .unwrap()
                .0,
            "suse"
        );

        let mut elf = b"\x7fELF\x02\x01\x01".to_vec();
        elf.resize(64, 0);
        elf[18] = 0x3E;
        let st = desktop_meta(&elf).unwrap();
        assert_eq!(
            (st.package, st.arch, st.version.as_deref()),
            (Some("static"), Some("x86_64"), None)
        );
        assert!(resolve_release(&q(None, None, None), &st).is_err());

        assert!(desktop_meta(&mdm_pkginfo::build::deb("htop", "3.3.0", "amd64")).is_err());
        assert!(desktop_meta(b"MZ not an agent").is_err());

        // FreeBSD: recognised by its compression; architecture and version from the query.
        let pkg = desktop_meta(&[0x28, 0xB5, 0x2F, 0xFD, 0, 0, 0, 0]).unwrap();
        assert_eq!(
            (pkg.package, pkg.arch, pkg.version.as_deref()),
            (Some("pkg"), None, None)
        );
        assert!(resolve_release(&q(None, None, None), &pkg).is_err());
        assert_eq!(
            resolve_release(&q(None, Some("x86_64"), Some("26.12.5")), &pkg).unwrap(),
            (
                "pkg".to_string(),
                "x86_64".to_string(),
                "26.12.5".to_string()
            )
        );
    }

    #[test]
    fn i686_and_the_desktop_addon() {
        let deb = desktop_meta(&mdm_pkginfo::build::deb("mydm-agent", "0.4.0", "i386")).unwrap();
        assert_eq!(deb.arch, Some("i686"));
        let msi = desktop_meta(&mdm_pkginfo::build::msi("MyDM Agent", "0.4.0", "Intel")).unwrap();
        assert_eq!(msi.arch, Some("i686"));
        let mut elf = b"\x7fELF\x01\x01\x01".to_vec();
        elf.resize(64, 0);
        elf[18] = 0x03;
        assert_eq!(desktop_meta(&elf).unwrap().arch, Some("i686"));

        let addon = desktop_meta(&mdm_pkginfo::build::deb(
            "mydm-agent-desktop",
            "0.4.0",
            "arm64",
        ))
        .unwrap();
        assert_eq!(
            (addon.package, addon.arch),
            (Some("deb-desktop"), Some("aarch64"))
        );
        let (package, arch, _) = resolve_release(&q(None, None, None), &addon).unwrap();
        assert!(mdm_core::install::is_package_key(&format!(
            "{package}-{arch}"
        )));
        // The add-on can't pass as the agent, nor the agent as the add-on.
        assert!(resolve_release(&q(Some("deb"), None, None), &addon).is_err());
        let agent = desktop_meta(&mdm_pkginfo::build::deb("mydm-agent", "0.4.0", "arm64")).unwrap();
        assert!(resolve_release(&q(Some("deb-desktop"), None, None), &agent).is_err());
        // mydm-agent and mydm-agent-desktop are the agent packages.
        let new = desktop_meta(&mdm_pkginfo::build::deb("mydm-agent", "0.4.0", "arm64")).unwrap();
        assert_eq!(new.package, Some("deb"));
        let new_addon = desktop_meta(&mdm_pkginfo::build::deb(
            "mydm-agent-desktop",
            "0.4.0",
            "arm64",
        ))
        .unwrap();
        assert_eq!(new_addon.package, Some("deb-desktop"));
        assert!(desktop_meta(&mdm_pkginfo::build::deb("htop", "3.0", "amd64")).is_err());
        let rpm_addon = DesktopMeta {
            package: Some("rpm-desktop"),
            arch: Some("x86_64"),
            version: Some("0.4.0".into()),
        };
        assert_eq!(
            resolve_release(&q(Some("suse-desktop"), None, None), &rpm_addon)
                .unwrap()
                .0,
            "suse-desktop"
        );
    }
}
