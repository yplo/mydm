// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Content uploads, the Android app catalog, agent releases and QR provisioning
//! (PLAN.md "Offline content", "App lifecycle and internal app store",
//! "Android kiosk mode and QR provisioning").

use crate::app_updates::PolicyRef;
use crate::handlers::{issue_token, issue_token_as, CreateToken, TokenForm};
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
pub(crate) async fn ingest(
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
    /// The stored file the setting uses: the signed copy when MyDM signed the upload.
    blob: apps::Blob,
    info: mdm_pkginfo::PkgInfo,
    /// Authenticode signing of an EXE or MSI that came unsigned (docs/design/code-signing.md).
    signature: crate::codesign::SignOutcome,
    /// The icon found in the package (a PNG in the content store), which an App Store offer of it
    /// shows; null without one.
    icon_sha256: Option<String>,
    /// The type of `setting`: `desktop.applications@1`, or `windows.msix_app@1` for an MSIX or
    /// APPX package.
    setting_type: &'static str,
    /// A ready value for a policy that installs this package. For an EXE
    /// the installer isn't recognised (`info.installer` empty), add the silent switches and check
    /// the installed name before publishing.
    pub(crate) setting: Value,
}

/// Import options for `POST /api/v1/apps/desktop` (query string, all optional).
#[derive(Deserialize)]
pub struct DesktopUploadOptions {
    /// `machine` (default: all users) or `package` (as the package is built).
    #[serde(default)]
    pub(crate) scope: Option<String>,
    /// Delete the desktop shortcuts the installer adds (default off).
    #[serde(default)]
    pub(crate) remove_desktop_shortcuts: Option<bool>,
}

impl DesktopUploadOptions {
    fn all_users(&self) -> ApiResult<bool> {
        match self.scope.as_deref() {
            None | Some("machine") => Ok(true),
            Some("package") => Ok(false),
            Some(_) => Err(ApiError::BadRequest(
                "scope must be machine or package".into(),
            )),
        }
    }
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

/// `POST /api/v1/apps/desktop`: upload an MSI, EXE, MSIX, .deb or .rpm (raw bytes, optional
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
    opt.all_users()?;
    let blob = ingest(&st, &headers, body, "application/octet-stream").await?;
    let filename = headers
        .get("x-filename")
        .and_then(|v| v.to_str().ok())
        .map(|f| f.chars().take(100).collect::<String>());
    Ok((
        StatusCode::CREATED,
        Json(desktop_from_blob(&st, blob, filename, &opt).await?),
    ))
}

/// A desktop package that is in the content store: read, signed when it has no signature, its
/// icon found, with the setting to use it. For an upload and for a file staging downloaded
/// (`app_downloads.rs`).
pub(crate) async fn desktop_from_blob(
    st: &AppState,
    blob: apps::Blob,
    filename: Option<String>,
    opt: &DesktopUploadOptions,
) -> ApiResult<UploadedDesktopPackage> {
    let all_users = opt.all_users()?;
    let path = store(st)?.path(&blob.sha256).ok_or(ApiError::NotFound)?;
    let info = tokio::task::spawn_blocking(move || {
        mdm_pkginfo::inspect_path(&path)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
    })
    .await
    .map_err(|e| ApiError::Internal(e.into()))?
    .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    // An EXE or MSI without a signature is signed, and the setting uses the signed copy.
    let signature = match info.format {
        "msi" | "exe" => crate::codesign::sign_upload(st, &blob, info.name.as_deref()).await?,
        _ => crate::codesign::SignOutcome::not_applicable(&blob),
    };
    let blob = if signature.source_sha256.is_some() {
        apps::blob(&st.pool, st.tenant_id, &signature.sha256)
            .await?
            .ok_or(ApiError::NotFound)?
    } else {
        blob
    };
    // Read in the background when it is a new package: `GET /package-jobs/{package}` has it then.
    let icon_sha256 = crate::package_icons::icon_of(st, &blob.sha256).await;
    let (setting_type, setting) = match &info.msix {
        Some(m) => (
            mdm_core::msix_app::SETTING_TYPE,
            crate::msix_apps::suggested(m, &blob.sha256, blob.size),
        ),
        None => (
            "desktop.applications@1",
            suggested_setting(
                &info,
                &blob,
                filename,
                all_users,
                opt.remove_desktop_shortcuts.unwrap_or(false),
            ),
        ),
    };
    Ok(UploadedDesktopPackage {
        blob,
        info,
        signature,
        icon_sha256,
        setting_type,
        setting,
    })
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
    pub(crate) app: apps::App,
    version: apps::AppVersion,
    /// A ready `android.applications@1` value for a policy that requires this version.
    pub(crate) setting: Value,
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
    let name = headers.get("x-app-name").and_then(|v| v.to_str().ok());
    let (new, app) = android_from_blob(&st, blob, name).await?;
    let status = if new {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(app)))
}

/// An APK that is in the content store becomes a version of a catalog app. For an upload and for
/// a file staging downloaded (`app_downloads.rs`). `true` for a version that is new.
pub(crate) async fn android_from_blob(
    st: &AppState,
    blob: apps::Blob,
    name: Option<&str>,
) -> ApiResult<(bool, UploadedApp)> {
    let info = parse_apk(st, &blob.sha256).await?;
    let name = name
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
    let (new, version) = match apps::version(&mut tx, st.tenant_id, app.id, info.version_code)
        .await?
    {
        Some(v) if v.sha256 == blob.sha256 => (false, v),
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
            (true, v)
        }
    };
    tx.commit().await?;
    // Read in the background; the app shows it as soon as it is there.
    crate::package_icons::icon_of(st, &version.sha256).await;
    let app = apps::get_app(&st.pool, st.tenant_id, app.id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let setting = application_setting(&app, &version, "FORCE_INSTALLED");
    if new {
        crate::app_approve::after_add(st).await;
    }
    Ok((
        new,
        UploadedApp {
            app,
            version,
            setting,
        },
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

/// Which policies use which app, from each policy's newest version: a setting naming the app in
/// `mdm.app_id` (apps tracked from feeds, any setting type), or an Android app setting naming an
/// uploaded app's package (`packageName`). Keyed by app ID.
pub(crate) async fn policies_by_app(
    st: &AppState,
    catalog: &[apps::App],
) -> ApiResult<std::collections::HashMap<Uuid, Vec<PolicyRef>>> {
    fn walk(
        v: &Value,
        ids: &mut std::collections::BTreeSet<String>,
        pkgs: &mut std::collections::BTreeSet<String>,
    ) {
        match v {
            Value::Object(m) => {
                if let Some(id) = m
                    .get("mdm")
                    .and_then(|x| x.get("app_id"))
                    .and_then(Value::as_str)
                {
                    ids.insert(id.to_ascii_lowercase());
                }
                if let Some(p) = m.get("packageName").and_then(Value::as_str) {
                    pkgs.insert(p.to_string());
                }
                m.values().for_each(|x| walk(x, ids, pkgs));
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, ids, pkgs)),
            _ => {}
        }
    }
    let android: std::collections::HashMap<&str, Uuid> = catalog
        .iter()
        .filter(|a| a.platform == "android")
        .map(|a| (a.identifier.as_str(), a.id))
        .collect();
    // The apps settings name: by ID, and Android apps by their package.
    let apps_in = |values: &mut dyn Iterator<Item = &Value>| {
        let (mut ids, mut pkgs) = (Default::default(), Default::default());
        values.for_each(|v| walk(v, &mut ids, &mut pkgs));
        let mut found: std::collections::BTreeSet<Uuid> =
            ids.iter().filter_map(|i| Uuid::parse_str(i).ok()).collect();
        found.extend(pkgs.iter().filter_map(|p| android.get(p.as_str()).copied()));
        found
    };
    // A stacked draft holds only the policy's own settings, so what it lacks says nothing.
    let drafts: std::collections::HashMap<Uuid, std::collections::BTreeSet<Uuid>> =
        mdm_db::policies::draft_bodies(&st.pool, st.tenant_id)
            .await?
            .into_iter()
            .filter(|(_, b)| b.get("stack").is_none())
            .map(|(id, b)| {
                let values = b["settings"].as_array().into_iter().flatten();
                (id, apps_in(&mut values.map(|s| &s["value"])))
            })
            .collect();
    let mut out: std::collections::HashMap<Uuid, Vec<PolicyRef>> = Default::default();
    for (policy_id, name, version, envelope) in
        mdm_db::policies::latest_envelopes(&st.pool, st.tenant_id).await?
    {
        let Ok(payload) = crate::app_updates::payload_of(&envelope) else {
            continue;
        };
        for a in apps_in(&mut payload.settings.iter().map(|s| &s.value)) {
            out.entry(a).or_default().push(PolicyRef {
                id: policy_id,
                name: name.clone(),
                version,
                removed_in_draft: drafts.get(&policy_id).is_some_and(|d| !d.contains(&a)),
            });
        }
    }
    Ok(out)
}

#[derive(Serialize)]
pub struct AppView {
    #[serde(flatten)]
    app: apps::App,
    /// Feeds the app is tracked from.
    sources: Vec<mdm_db::app_updates::Source>,
    /// Policies whose newest version has the app.
    policies: Vec<PolicyRef>,
    /// Block lists that have it.
    blocked: Vec<crate::app_block::BlockedBy>,
    /// Allow lists that have it because it is in the catalog.
    approved: Vec<Value>,
    /// Allow lists an admin took it off.
    approval_removed: Vec<Value>,
    /// Policies it is added to once a version is approved, and those adding it failed for.
    waiting_policies: Vec<mdm_db::app_updates::PolicyAdd>,
    /// The same app on other platforms or from other feeds shares this.
    family: Option<crate::app_family::Family>,
}

/// `GET /api/v1/apps`: the app catalog (uploaded apps and apps tracked from feeds), each with the
/// feeds it is kept up to date from (`sources`, the tracked apps of `/app-updates/sources`) and the
/// policies whose newest version uses it (`policies`), the block lists it is on (`blocked`), the allow
/// lists that approve it (`approved`) or had that removed (`approval_removed`), and the
/// policies it waits to go into once a version is approved (`waiting_policies`). `family` is the
/// group of the same app from other platforms and feeds (`app_family`). An app no longer tracked
/// (`untracked_at`) is listed only while a policy uses it or a list blocks it.
pub async fn list_apps(State(st): State<AppState>) -> ApiResult<Json<Vec<AppView>>> {
    let catalog = apps::list_apps(&st.pool, st.tenant_id).await?;
    let mut used = policies_by_app(&st, &catalog).await?;
    let mut by_app: std::collections::HashMap<Uuid, Vec<mdm_db::app_updates::Source>> =
        Default::default();
    let mut source_ids: std::collections::HashMap<Uuid, Vec<Uuid>> = Default::default();
    let all = mdm_db::app_updates::all_sources(&st.pool, st.tenant_id).await?;
    let mut blocked = crate::app_block::blocked_by_app(&st, &catalog, &all).await?;
    let (mut approved, mut approval_removed) = crate::app_approve::approvals_by_app(&st).await?;
    for s in &all {
        source_ids.entry(s.app_id).or_default().push(s.id);
        if s.untracked_at.is_some() {
            continue;
        }
        by_app.entry(s.app_id).or_default().push(s.clone());
    }
    let facts = crate::app_family::facts(&st.pool, st.tenant_id, &catalog, &all).await?;
    let families = crate::app_family::of(&catalog, &all, &facts);
    let mut waiting: std::collections::HashMap<Uuid, Vec<mdm_db::app_updates::PolicyAdd>> =
        Default::default();
    for mut w in mdm_db::app_updates::policy_adds(&st.pool, st.tenant_id, None).await? {
        // The end of a quarantine that still runs isn't stored: work it out as the app's page does.
        if let (None, Some(first_seen_at), Some(src)) = (
            w.ready_at,
            w.first_seen_at,
            all.iter().find(|s| s.id == w.source_id),
        ) {
            w.ready_at = Some(mdm_feeds::hold::ready_at(
                &mdm_feeds::hold::Seen {
                    published_at: w.published_at,
                    first_seen_at,
                    baseline: w.baseline.unwrap_or_default(),
                },
                &crate::app_updates::hold_of(src),
            ));
        }
        if let Some((app, _)) = source_ids.iter().find(|(_, s)| s.contains(&w.source_id)) {
            waiting.entry(*app).or_default().push(w);
        }
    }
    Ok(Json(
        catalog
            .into_iter()
            .map(|a| AppView {
                sources: by_app.remove(&a.id).unwrap_or_default(),
                policies: used.remove(&a.id).unwrap_or_default(),
                blocked: blocked.remove(&a.id).unwrap_or_default(),
                approved: approved.remove(&a.id).unwrap_or_default(),
                approval_removed: approval_removed.remove(&a.id).unwrap_or_default(),
                waiting_policies: waiting.remove(&a.id).unwrap_or_default(),
                family: families.get(&a.id).cloned(),
                app: a,
            })
            .filter(|v| {
                v.app.untracked_at.is_none() || !v.policies.is_empty() || !v.blocked.is_empty()
            })
            .collect(),
    ))
}

#[derive(Serialize)]
pub struct AppDetail {
    app: apps::App,
    versions: Vec<apps::AppVersion>,
    sources: Vec<mdm_db::app_updates::Source>,
    policies: Vec<PolicyRef>,
    approved: Vec<Value>,
    approval_removed: Vec<Value>,
    installs: Vec<mdm_db::inventory::Installs>,
}

/// `GET /api/v1/apps/{id}`: one app with its uploaded versions, the feeds it is tracked from, the
/// policies that use it, its approval on allow lists and how devices got it (`installs`).
pub async fn get_app(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<AppDetail>> {
    let app = apps::get_app(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let versions = apps::versions(&st.pool, st.tenant_id, id).await?;
    let sources: Vec<_> = mdm_db::app_updates::sources(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .filter(|s| s.app_id == id)
        .collect();
    let policies = policies_by_app(&st, std::slice::from_ref(&app))
        .await?
        .remove(&id)
        .unwrap_or_default();
    let (mut approved, mut removed) = crate::app_approve::approvals_by_app(&st).await?;
    let installs =
        mdm_db::inventory::installs_of(&st.pool, st.tenant_id, id, caller_groups().as_deref())
            .await?;
    Ok(Json(AppDetail {
        app,
        versions,
        sources,
        policies,
        approved: approved.remove(&id).unwrap_or_default(),
        approval_removed: removed.remove(&id).unwrap_or_default(),
        installs,
    }))
}

/// Body of `PATCH /api/v1/apps/{id}`: the details to change; a missing field stays as it is and
/// an empty string clears an optional one (the name can't be cleared).
#[derive(Deserialize)]
pub struct EditApp {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub publisher: Option<String>,
}

/// Trim a detail; `Some("")` stays (it clears the field).
fn trimmed(v: &Option<String>) -> Option<String> {
    v.as_deref().map(|x| x.trim().to_string())
}

#[derive(Serialize)]
pub struct AppOut {
    app: apps::App,
}

/// `PATCH /api/v1/apps/{id}`: change the app's details (docs/design/app-lifecycle-and-internal-app-store.md,
/// "App details"). Policies that name the app take them at their next publish; feed refreshes
/// no longer change them. Audited as `app.details_changed`.
pub async fn edit_app(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(req): Json<EditApp>,
) -> ApiResult<Json<AppOut>> {
    let (name, description, category, publisher) = (
        trimmed(&req.name),
        trimmed(&req.description),
        trimmed(&req.category),
        trimmed(&req.publisher),
    );
    if name.as_deref() == Some("") {
        return Err(ApiError::BadRequest("`name` can't be empty".into()));
    }
    check_len("name", name.as_deref(), 100)?;
    check_len(
        "description",
        description.as_deref(),
        mdm_core::store::MAX_DESCRIPTION,
    )?;
    check_len("category", category.as_deref(), 60)?;
    check_len("publisher", publisher.as_deref(), 100)?;
    if [&name, &description, &category, &publisher]
        .iter()
        .all(|f| f.is_none())
    {
        return Err(ApiError::BadRequest("nothing to change".into()));
    }
    let before = apps::get_app(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let me = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let edit = apps::DetailsEdit {
        name: name.as_deref(),
        description: description.as_deref(),
        category: category.as_deref(),
        publisher: publisher.as_deref(),
    };
    if !apps::set_details(&mut tx, st.tenant_id, id, &edit, &me).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "app.details_changed",
        &format!("app:{id}"),
        json!({
            "before": {"name": before.name, "description": before.description,
                       "category": before.category, "publisher": before.publisher},
            "name": name, "description": description, "category": category, "publisher": publisher,
        }),
    )
    .await?;
    tx.commit().await?;
    let app = apps::get_app(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(Json(AppOut { app }))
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
    /// status window), or `<deb|rpm>-desktop-<gnome|kde|xfce>` for a desktop's own app. Read from
    /// the file when left out (`rpm` for an RPM; `suse` must be given).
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
    // Package names: mydm-agent, mydm-agent-desktop and one per desktop with its own app.
    let part = match info.package_name.as_deref() {
        None | Some("mydm-agent") => "",
        Some(name) => name
            .strip_prefix("mydm-agent-")
            .filter(|p| *p == "desktop" || mdm_core::install::DESKTOP_APPS.contains(p))
            .ok_or_else(|| {
                format!("the package is {name}, not mydm-agent or mydm-agent-desktop")
            })?,
    };
    let package = match (info.format, part) {
        ("msi", "") => "msi",
        ("deb", "") => "deb",
        ("rpm", "") => "rpm",
        ("deb", "desktop") => "deb-desktop",
        ("rpm", "desktop") => "rpm-desktop",
        ("deb", "gnome") => "deb-desktop-gnome",
        ("rpm", "gnome") => "rpm-desktop-gnome",
        ("deb", "kde") => "deb-desktop-kde",
        ("rpm", "kde") => "rpm-desktop-kde",
        ("deb", "xfce") => "deb-desktop-xfce",
        ("rpm", "xfce") => "rpm-desktop-xfce",
        (other, _) => return Err(format!("a {other} file is not an agent package")),
    };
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
    match package.split('-').next().unwrap_or_default() {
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
        // `deb-desktop-gnome` and the like (`mdm_core::install::is_desktop_app`).
        None | Some("") if package.contains("-desktop-") => format!("{package}_{arch}"),
        None | Some("") => format!("{package}-{arch}"),
        Some("win7") if package == "msi" => format!("msi-win7_{arch}"),
        Some(_) => {
            return Err(ApiError::BadRequest(
                "`variant` can only be win7, and only for an msi".into(),
            ))
        }
    };
    if !mdm_core::install::is_package_key(&key) && !mdm_core::install::is_desktop_app(&key) {
        return Err(ApiError::BadRequest(
            "`package` must be deb, rpm, suse, static, msi, pkg, deb-desktop, rpm-desktop, suse-desktop or `<deb|rpm>-desktop-<gnome|kde|xfce>` and `arch` x86_64, aarch64 or i686".into(),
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

#[derive(Deserialize, Default)]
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
    /// Set by the server for a waiting device: the token is a pairing code.
    #[serde(skip)]
    pairing: bool,
}

/// Holds the enrollment token, shown once. Never `Debug`: it must not be logged.
#[derive(Serialize)]
pub struct AndroidQrOut {
    pub(crate) enrollment_token: mdm_db::tokens::EnrollmentToken,
    pub(crate) token: String,
    /// What the QR code holds, as Android's provisioning extras.
    provisioning: Value,
    pub(crate) qr_svg: String,
    secret: bool,
}

impl AndroidQr {
    /// The QR of a waiting device: one use, its group and mode, a pairing code as the token.
    pub(crate) fn for_pairing(
        device_group_id: Option<Uuid>,
        description: String,
        ttl_hours: i64,
        management_mode: Option<String>,
    ) -> AndroidQr {
        AndroidQr {
            pairing: true,
            ..AndroidQr::for_replacement(
                device_group_id,
                description,
                ttl_hours,
                management_mode,
                None,
            )
        }
    }

    /// The QR of a replacement (contract §43.2): one use, the old phone's group and mode.
    pub(crate) fn for_replacement(
        device_group_id: Option<Uuid>,
        description: String,
        ttl_hours: i64,
        management_mode: Option<String>,
        wifi: Option<Wifi>,
    ) -> AndroidQr {
        AndroidQr {
            device_group_id,
            description: Some(description),
            ttl_hours: Some(ttl_hours),
            max_uses: Some(1),
            management_mode,
            wifi,
            ..Default::default()
        }
    }
}

/// The SSID as Android's managed provisioning wants it: in double quotes, the form of
/// `WifiConfiguration.SSID`. Provisioning hands the value to the Wi-Fi service unchanged, and
/// Android 15 refuses an unquoted name ("validateSsid failed: malformed string"; QR spike,
/// docs/design/android-kiosk-mode-and-qr-provisioning.md "Spike results"). The password needs no
/// quotes: provisioning adds them itself. A name an admin already put in quotes is kept as it is.
fn provisioning_ssid(ssid: &str) -> String {
    if ssid.len() >= 2 && ssid.starts_with('"') && ssid.ends_with('"') {
        ssid.to_string()
    } else {
        format!("\"{ssid}\"")
    }
}

/// `POST /api/v1/enrollment/android-qr`: an enrollment token plus the Android provisioning JSON
/// and its QR code (SVG). The QR is a secret: it holds the token and the Wi-Fi password.
pub async fn android_qr(
    State(st): State<AppState>,
    Json(body): Json<AndroidQr>,
) -> ApiResult<(StatusCode, Json<AndroidQrOut>)> {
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
    if let Some(pin) = &st.ca_pin().await? {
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
        prov["android.app.extra.PROVISIONING_WIFI_SSID"] = json!(provisioning_ssid(&w.ssid));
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
        require_signin: false,
    };
    let (token, row) = issue_token_as(
        &st,
        &req,
        None,
        24 * 30,
        json!({"via": if body.pairing { "waiting_device" } else { "android_qr" }, "management_mode": mode, "wifi_ssid": wifi_ssid}),
        if body.pairing {
            TokenForm::PairingCode
        } else {
            TokenForm::Short
        },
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
        Json(AndroidQrOut {
            enrollment_token: row,
            token,
            provisioning: prov,
            qr_svg: svg,
            secret: true,
        }),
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
    /// The person signs in at the identity provider before the phone enrolls (part 5 of
    /// docs/design/android-work-profile-follow-ups.md); the link alone then enrolls nothing.
    #[serde(default)]
    require_signin: bool,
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
/// which browsers never send, so they can't land in a web server or proxy log. For a device address
/// `mydm-device.<console name>` the link names the console and carries `d=1`; the page puts the
/// label back before it opens the app, so every version of the app understands it.
pub(crate) fn byod_link(
    bootstrap_url: &str,
    server_url: &str,
    token: &str,
    pin: Option<&str>,
) -> String {
    let console = mdm_core::device_address::console_address(server_url);
    let mut link = format!(
        "{}/mdm/byod#s={}&t={}",
        bootstrap_url.trim_end_matches('/'),
        fragment_value(console.as_deref().unwrap_or(server_url)),
        fragment_value(token)
    );
    if console.is_some() {
        link.push_str("&d=1");
    }
    if let Some(p) = pin {
        link.push_str("&p=");
        link.push_str(&fragment_value(p));
    }
    link
}

/// Holds the enrollment token, shown once. Never `Debug`: it must not be logged.
#[derive(Serialize)]
pub struct AndroidByodOut {
    enrollment_token: mdm_db::tokens::EnrollmentToken,
    token: String,
    link: String,
    qr_svg: String,
    apk_url: String,
    secret: bool,
}

/// `POST /api/v1/enrollment/android-byod`: an enrollment link for personal phones, which get a
/// work profile (docs/design/android-management-modes.md, "Build spec: work profiles"). The token
/// enrolls only `byod_work_profile` devices. The link and its QR are secrets: they hold the token.
pub async fn android_byod(
    State(st): State<AppState>,
    Json(body): Json<AndroidByod>,
) -> ApiResult<(StatusCode, Json<AndroidByodOut>)> {
    let install = st
        .install
        .clone()
        .ok_or_else(|| ApiError::Unavailable("MDM_PUBLIC_URL is not set".into()))?;
    apps::current_release(&st.pool, st.tenant_id, "android", "offline")
        .await?
        .ok_or_else(|| {
            ApiError::Conflict("upload an Android agent release (offline) first".into())
        })?;
    let pin = match &st.ca_pin().await? {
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
        require_signin: body.require_signin,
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
        Json(AndroidByodOut {
            enrollment_token: row,
            token,
            link,
            qr_svg: svg,
            apk_url,
            secret: true,
        }),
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
    /// Only apps the catalog doesn't hold yet (the catalog's "Seen on devices" filter).
    #[serde(default)]
    not_in_catalog: bool,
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
/// their device groups. System packages are left out without `include_os`.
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
            q.not_in_catalog,
            crate::app_family::known_linux_packages(),
            crate::app_icons::on(&st).await?,
            q.limit.unwrap_or(2000).clamp(1, 10_000),
        )
        .await?,
    ))
}

/// Body of `POST /api/v1/installed-apps/catalog`: one app as devices report it.
#[derive(Deserialize)]
pub struct FromDevice {
    platform: Platform,
    app_key: String,
}

/// The catalog identifier of an app devices report: its package on Linux, Android and FreeBSD;
/// on Windows its name, since the uninstall key changes with each version.
pub fn device_app_identifier(platform: &str, app_key: &str, name: &str) -> String {
    if platform == "windows" {
        name.trim().chars().take(200).collect()
    } else {
        app_key.trim().to_string()
    }
}

/// `POST /api/v1/installed-apps/catalog`: put an app devices report into the catalog without a
/// feed (docs/design/app-lifecycle-and-internal-app-store.md, "Console flow"), so it can be
/// blocked, linked or given details. Answers the catalog app (`201`, or `200` when it was there).
pub async fn add_installed_to_catalog(
    State(st): State<AppState>,
    Json(b): Json<FromDevice>,
) -> ApiResult<(StatusCode, Json<AppOut>)> {
    check_len("app_key", Some(&b.app_key), 500)?;
    let platform = b.platform.as_str();
    if !["windows", "linux", "android", "freebsd"].contains(&platform) {
        return Err(ApiError::BadRequest("unknown platform".into()));
    }
    let groups = caller_groups();
    let seen: Option<(String, Option<String>)> = sqlx::query_as(
        "SELECT max(a.name), max(a.publisher) FROM device_apps a JOIN devices d ON d.id = a.device_id
          WHERE d.tenant_id = $1 AND d.platform = $2 AND a.app_key = $3 AND d.status <> 'retired'
            AND ($4::uuid[] IS NULL OR d.device_group_id = ANY($4))
         HAVING count(*) > 0",
    )
    .bind(st.tenant_id)
    .bind(platform)
    .bind(&b.app_key)
    .bind(groups.as_deref())
    .fetch_optional(&st.pool)
    .await?;
    let (name, publisher) = seen.ok_or(ApiError::NotFound)?;
    let name: String = name.trim().chars().take(200).collect();
    let identifier = device_app_identifier(platform, &b.app_key, &name);
    if identifier.is_empty() {
        return Err(ApiError::BadRequest(
            "the app has no name to file it under".into(),
        ));
    }
    let me = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let existed = apps::find_app(&mut tx, st.tenant_id, platform, &identifier)
        .await?
        .is_some();
    let app = apps::upsert_app(&mut tx, st.tenant_id, platform, &identifier, &name, &me).await?;
    if let Some(p) = publisher
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        sqlx::query(
            "UPDATE apps SET publisher = $3 WHERE tenant_id = $1 AND id = $2 AND publisher IS NULL",
        )
        .bind(st.tenant_id)
        .bind(app.id)
        .bind(p.chars().take(100).collect::<String>())
        .execute(&mut *tx)
        .await?;
    }
    if !existed {
        audit::append(
            &mut tx,
            st.tenant_id,
            &me,
            "app.added_from_device",
            &format!("app:{}", app.id),
            json!({"platform": platform, "app_key": b.app_key, "identifier": identifier, "name": name}),
        )
        .await?;
    }
    tx.commit().await?;
    let app = apps::get_app(&st.pool, st.tenant_id, app.id)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok((
        if existed {
            StatusCode::OK
        } else {
            StatusCode::CREATED
        },
        Json(AppOut { app }),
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

#[derive(Deserialize)]
pub struct IconSize {
    /// Pixels the icon is shown with: the answer is the smallest size with as many, else the
    /// largest there is. Left out: the largest.
    px: Option<i32>,
}

/// `GET /api/v1/apps/{id}/icon`: the app's icon (copied from its feed by staging, PLAN.md
/// "Installed apps linked to feed packages", or read from its package), else the one for its
/// category or its well-known name from the App Store's icon set for its platform, as devices show it. Only raster images
/// are stored; sent with `nosniff` and a CSP that allows nothing, so a file can't act as a page.
pub async fn app_icon(
    State(st): State<AppState>,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
    Query(q): Query<IconSize>,
) -> ApiResult<axum::response::Response> {
    use axum::http::header;
    use axum::response::IntoResponse;
    use tokio::io::AsyncReadExt;
    let own = mdm_db::app_updates::app_icon(&st.pool, st.tenant_id, id).await?;
    let (tag, kind, bytes) = if let Some((sha, kind)) = own {
        let px = q.px.unwrap_or(i32::MAX);
        let kept = mdm_db::package_jobs::picture(&st.pool, st.tenant_id, &sha, px).await?;
        if let Some((px, kind, bytes)) = kept {
            (format!("{sha}-{px}"), kind, bytes)
        } else {
            let mut f = store(&st)?.open(&sha).await.ok_or(ApiError::NotFound)?;
            let mut bytes = Vec::new();
            f.read_to_end(&mut bytes)
                .await
                .map_err(|e| ApiError::Internal(e.into()))?;
            (sha, kind, bytes)
        }
    } else {
        let app = apps::get_app(&st.pool, st.tenant_id, id)
            .await?
            .ok_or(ApiError::NotFound)?;
        let (set, kind, png) = generic_icon(&app.platform, &app.name, app.category.as_deref());
        (
            format!("{set}-{kind}"),
            "image/png".to_string(),
            png.to_vec(),
        )
    };
    Ok((
        [
            (header::CONTENT_TYPE, kind),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'".to_string(),
            ),
            (header::CACHE_CONTROL, "private, max-age=86400".to_string()),
            (header::ETAG, format!("\"{tag}\"")),
        ],
        bytes,
    )
        .into_response())
}

/// The icon for an app without its own: (set, kind, PNG).
pub(crate) fn generic_icon(
    platform: &str,
    name: &str,
    category: Option<&str>,
) -> (&'static str, &'static str, &'static [u8]) {
    use mdm_core::store_icons;
    let platform = match platform {
        "android" => Platform::Android,
        "linux" | "freebsd" => Platform::Linux,
        _ => Platform::Windows,
    };
    let set = store_icons::resolve("auto", platform, 0);
    let kind = store_icons::kind_for_app(name, category);
    (set, kind, store_icons::png_in(set, kind))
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
        // The devices' name needs no DNS record, so the link names the console; the page knows.
        let l = super::byod_link(
            "https://mdm.example.org",
            "https://mydm-device.mdm.example.org",
            "t",
            None,
        );
        assert_eq!(
            l,
            "https://mdm.example.org/mdm/byod#s=https%3A%2F%2Fmdm.example.org&t=t&d=1"
        );
        assert!(include_str!("../../mdm-device/src/byod.html").contains("://mydm-device."));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provisioning_ssid_is_quoted_once() {
        assert_eq!(provisioning_ssid("AndroidWifi"), "\"AndroidWifi\"");
        assert_eq!(provisioning_ssid("\"Lab\""), "\"Lab\"");
        assert_eq!(provisioning_ssid("Café \"5G\""), "\"Café \"5G\"\"");
        assert_eq!(provisioning_ssid("\""), "\"\"\"");
    }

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
        // mydm-agent, mydm-agent-desktop and the desktops' own apps are the agent packages.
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
        for d in mdm_core::install::DESKTOP_APPS {
            let name = format!("mydm-agent-{d}");
            let app = desktop_meta(&mdm_pkginfo::build::deb(&name, "0.4.0", "amd64")).unwrap();
            assert_eq!(app.package, Some(format!("deb-desktop-{d}").as_str()));
            let (package, arch, _) = resolve_release(&q(None, None, None), &app).unwrap();
            let key = format!("{package}_{arch}");
            assert!(mdm_core::install::is_desktop_app(&key), "{key}");
            assert!(looks_like(&package, b"!<arch>\n"));
            assert!(resolve_release(&q(Some("deb-desktop"), None, None), &app).is_err());
        }
        let other = mdm_pkginfo::build::deb("mydm-agent-mate", "0.4.0", "amd64");
        assert!(desktop_meta(&other).is_err());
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

/// Whether a tracked app has an approved version that can go into a policy.
pub(crate) async fn has_approved(st: &AppState, source_id: Uuid) -> ApiResult<bool> {
    Ok(
        mdm_db::app_updates::upstream_versions(&st.pool, st.tenant_id, source_id)
            .await?
            .iter()
            .any(|u| u.status == "approved" && u.setting.is_some()),
    )
}

/// Run by the app-update engine: add the apps that waited for their first approved version to
/// their policies. Returns how many were added.
pub async fn add_waiting(st: &AppState) -> ApiResult<usize> {
    let mut added = 0;
    for w in mdm_db::app_updates::policy_adds(&st.pool, st.tenant_id, None).await? {
        if w.status != "waiting" || !has_approved(st, w.source_id).await? {
            continue;
        }
        let res = crate::app_discovery::add_app_setting(
            st,
            w.source_id,
            w.policy_id,
            &w.mode,
            None,
            None,
            None,
            w.leave_manual_copies,
            &w.choices,
            &w.requested_by,
        )
        .await;
        let mut conn = st.pool.acquire().await?;
        match res {
            // Already in the policy (added by hand meanwhile): done all the same.
            Ok(_) | Err(ApiError::Conflict(_)) => {
                mdm_db::app_updates::mark_policy_add(
                    &mut conn,
                    st.tenant_id,
                    w.source_id,
                    w.policy_id,
                    "added",
                    None,
                )
                .await?;
                added += 1;
            }
            Err(e) => {
                let why = match &e {
                    ApiError::BadRequest(m) => m.clone(),
                    _ => "the policy could not be published".to_string(),
                };
                tracing::warn!(error = %format!("{e:?}"), source = %w.source_id, policy = %w.policy_id, "waiting app not added to its policy");
                mdm_db::app_updates::mark_policy_add(
                    &mut conn,
                    st.tenant_id,
                    w.source_id,
                    w.policy_id,
                    "failed",
                    Some(&why),
                )
                .await?;
            }
        }
    }
    Ok(added)
}

/// `DELETE /api/v1/apps/{id}/waiting-policies/{policy_id}`: the app no longer waits to go into the
/// policy. `404` when it doesn't wait there (it may have gone in meanwhile).
pub async fn cancel_waiting(
    State(st): State<AppState>,
    Path((id, policy_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let mut tx = st.pool.begin().await?;
    if !mdm_db::app_updates::cancel_policy_add(&mut tx, st.tenant_id, id, policy_id).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &crate::rbac::actor(),
        "app.add_to_policy_cancelled",
        &format!("app:{id}"),
        json!({"policy_id": policy_id}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct AddToPolicy {
    policy_id: Uuid,
    /// Apps tracked from a feed: `install`, `upgrade` or `store` as
    /// `/app-updates/sources/{id}/add-to-policy` takes them. Uploaded Android apps: `install`
    /// (`FORCE_INSTALLED`) or `store` (`AVAILABLE`, offered in the app store).
    #[serde(default)]
    mode: Option<String>,
    /// An app tracked from a feed with no approved version yet: wait and add it when its first
    /// version is approved (`202`), instead of refusing (`409`).
    #[serde(default)]
    when_approved: bool,
    /// Apps tracked from a feed, `install` and `upgrade`: copies on devices that MyDM didn't
    /// install stay as they are.
    #[serde(default)]
    leave_manual_copies: bool,
    /// What happens with an older version, a newer version and an uninstalled copy; what is left
    /// out is the mode's default (docs/design/app-version-choices.md).
    #[serde(flatten)]
    choices: mdm_core::app_choices::AppChoices,
}

/// The setting that puts an uploaded Android app's newest upload, or a Google Play app, into a
/// policy.
pub(crate) async fn uploaded_setting(
    st: &AppState,
    app: &apps::App,
    mode: &str,
    choices: &mdm_core::app_choices::AppChoices,
) -> ApiResult<crate::app_discovery::AppSetting> {
    choices
        .check_for(!app.identifier.starts_with(crate::play::PREFIX))
        .map_err(ApiError::BadRequest)?;
    if app.platform != "android" {
        return Err(ApiError::BadRequest(
            "only uploaded Android apps and apps tracked from a feed can be added this way".into(),
        ));
    }
    let install_type = crate::app_discovery::android_install_type(mode)?;
    // Google Play apps have no file here: phones get them from the Play Store.
    if let Some(package) = app.identifier.strip_prefix(crate::play::PREFIX) {
        let mut value = crate::play::suggested_setting(app);
        value["installType"] = json!(install_type);
        crate::app_discovery::only_where_installed(mode, &mut value);
        choices.put(mode, crate::play::SETTING_TYPE, &mut value);
        return Ok(crate::app_discovery::AppSetting {
            setting: mdm_core::policy::Setting {
                setting_type: crate::play::SETTING_TYPE.into(),
                id: package.chars().take(100).collect(),
                platforms: vec![Platform::Android],
                scope: Default::default(),
                value,
            },
            package_version: String::new(),
            missing: vec![],
        });
    }
    let newest = apps::versions(&st.pool, st.tenant_id, app.id)
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| ApiError::Conflict("the app has no uploaded version".into()))?;
    let mut value = application_setting(app, &newest, install_type);
    crate::app_discovery::only_where_installed(mode, &mut value);
    choices.put(mode, "android.applications@1", &mut value);
    let slug: String = app
        .identifier
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    Ok(crate::app_discovery::AppSetting {
        setting: mdm_core::policy::Setting {
            setting_type: "android.applications@1".into(),
            id: format!("app-{slug}").chars().take(100).collect(),
            platforms: vec![Platform::Android],
            scope: Default::default(),
            value,
        },
        package_version: newest
            .version_name
            .clone()
            .unwrap_or_else(|| newest.version_code.to_string()),
        missing: vec![],
    })
}

/// `POST /api/v1/apps/{id}/add-to-policy`: publish the policy's next version with the app in it,
/// in one step from the catalog. An app tracked from a feed gets its newest approved version (as
/// `/app-updates/sources/{id}/add-to-policy`); an uploaded Android app its newest upload as an
/// `android.applications@1` setting. `409` when the policy has the app already.
pub async fn add_to_policy(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<AddToPolicy>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let actor = crate::rbac::actor();
    let app = apps::get_app(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let mode = b.mode.as_deref().unwrap_or("install");
    if let Some(src) = mdm_db::app_updates::sources(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .find(|s| s.app_id == id)
    {
        if b.when_approved && !has_approved(&st, src.id).await? {
            crate::app_discovery::check_waiting(
                &src.feed_kind,
                mode,
                b.leave_manual_copies,
                &b.choices,
            )?;
            let policy = mdm_db::policies::get(&st.pool, st.tenant_id, b.policy_id)
                .await?
                .ok_or(ApiError::NotFound)?;
            let mut tx = st.pool.begin().await?;
            mdm_db::app_updates::queue_policy_add(
                &mut tx,
                st.tenant_id,
                src.id,
                b.policy_id,
                mode,
                b.leave_manual_copies,
                &b.choices,
                &actor,
            )
            .await?;
            let out = json!({"policy_id": b.policy_id, "policy_name": policy.name,
                             "mode": mode, "leave_manual_copies": b.leave_manual_copies,
                             "choices": b.choices, "waiting": true});
            audit::append(
                &mut tx,
                st.tenant_id,
                &actor,
                "app.add_to_policy_queued",
                &format!("app:{id}"),
                out.clone(),
            )
            .await?;
            tx.commit().await?;
            return Ok((StatusCode::ACCEPTED, Json(out)));
        }
        let out = crate::app_discovery::add_app_setting(
            &st,
            src.id,
            b.policy_id,
            mode,
            None,
            None,
            None,
            b.leave_manual_copies,
            &b.choices,
            &actor,
        )
        .await?;
        return Ok((StatusCode::CREATED, Json(json!(out))));
    }
    let new = uploaded_setting(&st, &app, mode, &b.choices).await?;
    let mut tx = st.pool.begin().await?;
    mdm_db::policies::get(&st.pool, st.tenant_id, b.policy_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let latest = mdm_db::policies::versions(&st.pool, st.tenant_id, b.policy_id)
        .await?
        .into_iter()
        .next();
    let mut settings = match latest {
        Some(v) => crate::app_updates::payload_of(&v.envelope)?.settings,
        None => vec![],
    };
    if let Some(why) = crate::app_discovery::refused(&settings, app.id, &new.setting) {
        return Err(ApiError::Conflict(why.to_string()));
    }
    let setting_id = new.setting.id.clone();
    let setting_type = new.setting.setting_type.clone();
    settings.push(new.setting);
    let published =
        crate::policy::sign_policy_version(&st, &mut tx, b.policy_id, settings, &actor).await?;
    let out = json!({"policy_id": b.policy_id, "version": published.version,
                     "type": setting_type, "setting_id": setting_id,
                     "package_version": new.package_version});
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "app.add_to_policy",
        &format!("app:{id}"),
        out.clone(),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(out)))
}
