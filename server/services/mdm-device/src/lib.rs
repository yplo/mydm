// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Device API, `/device/v1` (PLAN.md, REST API: "Devices use a separate path").
//!
//! Scaffold scope: enrollment with a one-time token, check-in, and inventory
//! reports. Devices authenticate with an interim bearer credential issued at
//! enrollment. That is replaced by mTLS with a certificate from `mdm-pki`
//! (checked by `mdm-gateway`) before any real deployment. Credentials can be
//! rotated at any time with `POST /device/v1/credential/rotate`.
//!
//! Versioning: each major version is its own router nested under
//! `/device/v<N>`. `GET /device/discovery` (unversioned) lists the supported
//! versions so agents pick the highest shared one and fall back on
//! 404/410/426 (see `mdm_core::versions`). Enrollment, recovery and unenroll
//! stay served on every device API version ever released.

mod admin_access;
mod app_control;
mod app_icons;
pub mod audit_only;
pub mod boot;
pub mod busy;
mod byod;
pub mod catalog_icons;
pub mod certs;
mod compliance;
mod content;
mod discovery;
mod edge;
mod erase;
mod factors;
pub mod ingest;
mod install_plans;
mod locations;
mod network_certs;
mod network_reports;
pub mod ntp;
pub mod pacing;
pub mod pass_through;
pub mod password_resets;
mod ports;
pub mod proxy_tls;
mod ransomware;
pub mod recover;
pub mod removal;
mod scripts;
mod signin;
mod sso;
mod staging;
mod store;
mod sync;
mod time;
pub mod tls;
mod tsa;
mod usb_control;
pub mod user_signin;
pub mod user_sync;
mod vault;
pub mod work_profile;
pub mod wsus;

use axum::{
    extract::{FromRequestParts, State},
    http::{request::Parts, StatusCode},
    middleware,
    routing::{get, post},
    Json, Router,
};
use chrono::{Duration, Utc};
use mdm_core::device_setup::{self, SetupReport};
use mdm_core::{
    api::{
        CheckinResponse, EnrollRequest, EnrollResponse, InventoryReport, InventoryReportResponse,
        RotateCredentialResponse,
    },
    secrets, DeviceStatus,
};
use mdm_db::{audit, devices, inventory, keys, replacements, tokens};
use mdm_http::{bearer, check_len, version_header, ApiError, ApiResult};
use serde_json::{json, Value};
use sqlx::{PgConnection, PgPool};
use std::collections::BTreeMap;
use uuid::Uuid;

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    /// Key-encryption key for sealing offline secrets at enrollment. `None`
    /// when `MDM_KEK` is unset: devices then enroll without offline unlock.
    pub kek: Option<mdm_signer::Kek>,
    /// Content store devices download from (`MDM_CONTENT_DIR`).
    pub content: Option<mdm_content::ContentStore>,
    /// Credential vault history kept per account, as an explicit override (tests): days and the
    /// newest versions always kept. `None`: the `vault.retention_days` and `vault.keep_min`
    /// settings (locked by `MDM_VAULT_RETENTION_DAYS` / `MDM_VAULT_KEEP_MIN` when set).
    pub vault_retention: Option<(i32, i64)>,
    /// Network boot (`/boot/v1`); `None` when `MDM_NETBOOT_URL` is unset.
    pub boot: Option<boot::BootConfig>,
    /// Global server settings, cached per process (`mdm_db::settings`).
    pub settings: mdm_db::settings::Cache,
    /// Built-in WSUS endpoint: loaded catalogs.
    pub wsus: std::sync::Arc<wsus::WsusState>,
    /// Base URL for WSUS file locations (`MDM_WSUS_URL`); default: the address the client used.
    pub wsus_url: Option<String>,
    /// Quiet answers, rate limits and bans (`mdm_http::guard`).
    pub shield: std::sync::Arc<mdm_http::guard::Shield>,
    /// Pass-through downloads through staging (`MDM_STAGING_FETCH_URL`); `None`: upstream blobs
    /// are not served.
    pub pass_through: Option<std::sync::Arc<pass_through::PassThrough>>,
    /// Address of the console as browsers reach it (`MDM_CONSOLE_URL`, else `MDM_PUBLIC_URL`):
    /// sign-in requests point people at `<it>/s/<code>`. `None`: no sign-in requests.
    pub signin_url: Option<String>,
    /// Device certificates passed on by a reverse proxy (`MDM_DEVICE_PROXY_KEYS`); default none.
    pub proxy_certs: std::sync::Arc<mdm_http::proxy_cert::ProxyCerts>,
    /// Ingest queue: how full it is, and the worker's wake-up.
    pub ingest: std::sync::Arc<ingest::IngestState>,
    /// Package downloads running now, per group.
    pub pacer: pacing::Pacer,
    /// Icons for unapproved apps in the store (`MDM_APP_LOGOS_DIR`); default none.
    pub catalog_icons: std::sync::Arc<catalog_icons::CatalogIcons>,
}

impl AppState {
    pub fn new(pool: PgPool) -> Self {
        let shield = mdm_http::guard::Shield::new(pool.clone(), mdm_core::DEFAULT_TENANT_ID);
        AppState {
            shield: std::sync::Arc::new(shield),
            pool,
            kek: None,
            content: None,
            vault_retention: None,
            boot: None,
            settings: Default::default(),
            wsus: Default::default(),
            wsus_url: None,
            pass_through: None,
            signin_url: None,
            proxy_certs: Default::default(),
            ingest: Default::default(),
            pacer: Default::default(),
            catalog_icons: Default::default(),
        }
    }
    pub fn with_pass_through(mut self, p: pass_through::PassThrough) -> Self {
        self.pass_through = Some(std::sync::Arc::new(p));
        self
    }
    /// Credential vault history retention: days and minimum versions kept per account.
    pub fn with_vault_retention(mut self, days: i32, keep_min: i64) -> Self {
        self.vault_retention = Some((days.max(1), keep_min.max(1)));
        self
    }
    pub fn with_content(mut self, store: mdm_content::ContentStore) -> Self {
        self.content = Some(store);
        self
    }
    pub fn with_boot(mut self, cfg: boot::BootConfig) -> Self {
        self.boot = Some(cfg);
        self
    }
    pub fn with_wsus_url(mut self, url: String) -> Self {
        self.wsus_url = Some(url);
        self
    }
    /// Use this shield (main: `Shield::from_env`).
    pub fn with_shield(mut self, shield: mdm_http::guard::Shield) -> Self {
        self.shield = std::sync::Arc::new(shield);
        self
    }
    /// Where people open sign-in requests (`<url>/s/<code>`).
    pub fn with_signin_url(mut self, url: &str) -> Self {
        self.signin_url = Some(url.trim_end_matches('/').to_string());
        self
    }
    /// Believe device certificates passed on by this reverse proxy.
    pub fn with_proxy_certs(mut self, p: mdm_http::proxy_cert::ProxyCerts) -> Self {
        self.proxy_certs = std::sync::Arc::new(p);
        self
    }
    /// The icons that come with MyDM for well-known apps.
    pub fn with_app_logos(mut self, set: mdm_app_logos::Set) -> Self {
        self.catalog_icons = std::sync::Arc::new(catalog_icons::CatalogIcons::new(set));
        self
    }
    pub fn with_kek(mut self, kek: mdm_signer::Kek) -> Self {
        self.kek = Some(kek);
        self
    }
}

/// Default HTTPS poll interval while MQTT is down (PLAN.md settings table); the effective value
/// is the `devices.poll_secs` setting ([`poll_secs`]).
pub const DEFAULT_POLL_SECS: u32 = 300;

/// The tenant's check-in interval (`devices.poll_secs`).
pub async fn poll_secs(st: &AppState, tenant_id: Uuid) -> ApiResult<u32> {
    let v = st.settings.get(&st.pool, tenant_id).await?;
    Ok(u32::try_from(v.int("devices.poll_secs")).unwrap_or(DEFAULT_POLL_SECS))
}

/// How long a rotated-out credential keeps working if the device never
/// picks up its new one (for example the rotate response was lost).
pub const CREDENTIAL_GRACE: Duration = Duration::days(7);

pub fn router(state: AppState) -> Router {
    let routes = Router::new()
        .nest("/device/v1", v1(state.clone()))
        // Branch-site edges (docs/design/network-edge-and-staging-sites.md).
        .nest("/edge/v1", edge::router(state.clone()))
        // Paired remote staging machines (staging.rs).
        .nest("/staging/v1", staging::router(state.clone()))
        .route(
            "/device/discovery",
            get(discovery::discovery).layer(middleware::from_fn(mdm_http::guard::limit_public)),
        )
        .merge(bootstrap())
        // Built-in WSUS endpoint: at the root (WUServer = the server's address) and versioned.
        .merge(wsus::routes())
        .nest("/wsus/v1", wsus::routes())
        .route("/healthz", get(|| async { "ok" }))
        .fallback(mdm_http::guard::unrecognised_fallback);
    // The guards wrap the whole router as one service (`Router::layer` would wrap each route
    // inside axum's method routing, which adds `Allow` after them).
    Router::new()
        .fallback_service(routes.with_state(state.clone()))
        .layer(middleware::from_fn(mdm_http::guard::hide_405))
        .layer(middleware::from_fn_with_state(state.clone(), shield))
        .layer(middleware::from_fn_with_state(state, proxy_cert))
}

/// Before everything else: a device certificate passed on by the reverse proxy
/// (`mdm_http::proxy_cert`), and its headers removed from every request.
async fn proxy_cert(
    State(st): State<AppState>,
    mut req: axum::extract::Request,
    next: middleware::Next,
) -> axum::response::Response {
    st.proxy_certs.apply(&mut req);
    next.run(req).await
}

/// Then: bans, diagnostics keys and strikes (`mdm_http::guard::shield`), with the
/// default tenant's `protection.*` settings (bans are decided before any tenant is known).
async fn shield(
    State(st): State<AppState>,
    req: axum::extract::Request,
    next: middleware::Next,
) -> axum::response::Response {
    let p = match st.settings.get(&st.pool, mdm_core::DEFAULT_TENANT_ID).await {
        Ok(v) => mdm_http::guard::Protection::from_settings(&v),
        Err(e) => {
            tracing::warn!(error = %e, "reading the protection settings failed; using defaults");
            mdm_http::guard::Protection::default()
        }
    };
    mdm_http::guard::shield(st.shield.clone(), p, req, next).await
}

/// The device the gate in front of `/device/v1` resolved (request extension).
#[derive(Clone)]
struct GatedDevice(devices::DeviceIdentity);

/// Gate in front of `/device/v1`, before routing (PLAN.md, "Quiet answers to unrecognised
/// traffic"): enrollment is open; certificate recovery needs a client certificate (checked by its
/// handlers, which accept expired ones); everything else needs a device credential. A caller with
/// neither a bearer credential nor a client certificate gets the bare 404 whether the route exists
/// or not; a wrong credential or certificate gets 401 as before, which agents use to start
/// certificate recovery. Both count as probes.
async fn device_gate(
    State(st): State<AppState>,
    mut req: axum::extract::Request,
    next: middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let path = req.uri().path();
    let path = path.strip_prefix("/device/v1").unwrap_or(path).to_string();
    // Enrollment and the sign-in requests made before it (their handlers check the token or
    // poll key) are open.
    if path == "/enroll" || path.starts_with("/enroll/") {
        return next.run(req).await;
    }
    // A work profile's personal side, with its profile notice key only (work_profile.rs): no key
    // is the bare 404, a wrong one 401, both counted.
    if path == "/work-profile/notice" {
        return match bearer(req.headers()) {
            Some(k) if k.starts_with(work_profile::KEY_PREFIX) => {
                let resp = next.run(req).await;
                if resp.status() == axum::http::StatusCode::UNAUTHORIZED {
                    mdm_http::guard::as_probe(resp)
                } else {
                    resp
                }
            }
            _ if mdm_http::guard::diagnostics(&req) => {
                mdm_http::guard::as_probe(ApiError::Unauthorized.into_response())
            }
            _ => mdm_http::guard::unrecognised(),
        };
    }
    let cert = req.extensions().get::<certs::PeerCertSha256>().cloned();
    if path.starts_with("/recover/") {
        return match cert {
            Some(_) => next.run(req).await,
            None if mdm_http::guard::diagnostics(&req) => {
                mdm_http::guard::as_probe(ApiError::Unauthorized.into_response())
            }
            None => mdm_http::guard::unrecognised(),
        };
    }
    // Owned before any await: a request body isn't `Sync`.
    let credential = bearer(req.headers()).map(str::to_string);
    let diag = mdm_http::guard::diagnostics(&req);
    // Full: say so before the database is asked who this is (busy.rs). The limit is the process's,
    // so it comes from the default tenant, like the shield's; nobody is known yet. A caller
    // without any credential still gets the bare 404 below, which asks nothing of the database.
    let looking_up = if busy::deferrable(&path) && (cert.is_some() || credential.is_some()) {
        let values = match st.settings.get(&st.pool, mdm_core::DEFAULT_TENANT_ID).await {
            Ok(v) => v,
            Err(e) => return ApiError::from(e).into_response(),
        };
        match busy::enter(values.int("devices.max_concurrent").max(0) as u64) {
            Some(l) => Some(l),
            None => {
                let retry = values.int("devices.busy_retry_secs").max(1) as u64;
                return busy::busy_response(retry, rand::random::<f64>());
            }
        }
    } else {
        None
    };
    let found = async {
        if let Some(c) = &cert {
            if let Some(d) = certs::device_by_cert(&st, &c.0).await? {
                return Ok(Some(d));
            }
            // Revoked: was this computer being erased? It stays refused either way.
            erase::notice(&st, &c.0).await?;
        }
        match &credential {
            Some(credential) => Ok(devices::find_by_credential(
                &st.pool,
                &secrets::hash_secret_all(credential),
            )
            .await?),
            None => Ok::<_, ApiError>(None),
        }
    }
    .await;
    match found {
        Ok(Some(d)) => {
            // Row-level security: the device's own tenant, from its credential.
            let tenant = d.tenant_id;
            // Back-pressure (contract §37): scheduled rounds wait their turn when the process
            // is full; the device keeps its held policy and comes back after `Retry-After`.
            let mut next_check_in = None;
            let _slot = if busy::deferrable(&path) {
                let values = match st.settings.get(&st.pool, tenant).await {
                    Ok(v) => v,
                    Err(e) => return ApiError::from(e).into_response(),
                };
                let max = values.int("devices.max_concurrent").max(0) as u64;
                let retry = values.int("devices.busy_retry_secs").max(1) as u64;
                match busy::take(max) {
                    Some(slot) => {
                        next_check_in = busy::next_check_in(retry, max);
                        Some(slot)
                    }
                    None => {
                        tracing::debug!(max, "device API busy");
                        return busy::busy_response(retry, rand::random::<f64>());
                    }
                }
            } else {
                None
            };
            drop(looking_up);
            req.extensions_mut().insert(GatedDevice(d));
            let mut resp = mdm_db::tenant_scope::scope(tenant, next.run(req)).await;
            if let Some(secs) = next_check_in {
                resp.headers_mut().insert(
                    busy::NEXT_CHECK_IN,
                    secs.to_string().parse().expect("digits"),
                );
            }
            resp
        }
        Ok(None) if cert.is_none() && credential.is_none() && !diag => {
            mdm_http::guard::unrecognised()
        }
        Ok(None) => mdm_http::guard::as_probe(ApiError::Unauthorized.into_response()),
        Err(e) => e.into_response(),
    }
}

/// Bootstrap scripts behind the console's one-line commands
/// (`mdm_core::install`). Readable fixed paths serve the current release;
/// `/mdm/v1/…` copies are for pinned automation. Unauthenticated on purpose:
/// they hold no secrets and take the server and token as arguments, and the
/// one-liner checks their SHA-256 before running them.
fn bootstrap() -> Router<AppState> {
    use mdm_core::install::*;
    let public = || middleware::from_fn(mdm_http::guard::limit_public);
    Router::new()
        .route(LINUX_PATH, get(linux_script).layer(public()))
        .route(LINUX_PATH_V1, get(linux_script).layer(public()))
        .route(WINDOWS_PATH, get(windows_script).layer(public()))
        .route(WINDOWS_PATH_V1, get(windows_script).layer(public()))
        .route(LINUX_PATH_V2, get(linux_script_v2).layer(public()))
        .route(WINDOWS_PATH_V2, get(windows_script_v2).layer(public()))
        .route("/mdm/agent/android/{file}", get(content::agent_apk))
        .route("/mdm/a/{prefix}", get(content::agent_apk_short))
        .route("/mdm/byod", get(byod::page).layer(public()))
        .route("/mdm/byod/app.apk", get(byod::apk).layer(public()))
        // Windows and Linux agent packages, by hash (the install scripts check it).
        .route("/mdm/agent/{sha256}", get(content::agent_package))
        .route("/pki/crl/{ca_id}", get(recover::crl))
        .route(
            "/pki/ca/{ca_id}",
            get(recover::ca_certificate).layer(public()),
        )
        .route("/pki/tsa", post(tsa::stamp).layer(public()))
        .merge(boot::routes())
}

/// The scripts with the current agent package hashes written in (single tenant until phase 11:
/// the default tenant's releases).
async fn scripts(st: &AppState) -> ApiResult<mdm_core::install::Scripts> {
    Ok(mdm_db::apps::install_scripts(&st.pool, mdm_core::DEFAULT_TENANT_ID).await?)
}

type Script = ([(axum::http::HeaderName, &'static str); 2], String);

fn script(kind: &'static str, body: String) -> Script {
    use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
    ([(CONTENT_TYPE, kind), (CACHE_CONTROL, "no-store")], body)
}

const SH: &str = "text/x-shellscript; charset=utf-8";
const PS1: &str = "text/plain; charset=utf-8";

async fn linux_script(State(st): State<AppState>) -> ApiResult<Script> {
    Ok(script(SH, scripts(&st).await?.linux))
}

async fn windows_script(State(st): State<AppState>) -> ApiResult<Script> {
    Ok(script(PS1, scripts(&st).await?.windows))
}

/// For commands that name the console where devices use `mydm-device.<console name>`.
async fn linux_script_v2(State(st): State<AppState>) -> ApiResult<Script> {
    Ok(script(SH, scripts(&st).await?.for_device_name().linux))
}

/// As `linux_script_v2`, for Windows.
async fn windows_script_v2(State(st): State<AppState>) -> ApiResult<Script> {
    Ok(script(PS1, scripts(&st).await?.for_device_name().windows))
}

fn v1(state: AppState) -> Router<AppState> {
    let enroll_limit = || middleware::from_fn(mdm_http::guard::limit_enroll);
    Router::new()
        .route("/enroll", post(enroll).layer(enroll_limit()))
        // Sign-in broker (contract §34): before enrollment with a token, after it as the device.
        .route(
            "/enroll/signin-requests",
            post(signin::create_for_enrollment).layer(enroll_limit()),
        )
        .route(
            "/enroll/signin-requests/{id}",
            get(signin::poll_for_enrollment).layer(enroll_limit()),
        )
        .route("/signin-requests", post(signin::create))
        .route("/signin-requests/{id}", get(signin::poll))
        .route("/signin-tickets", post(signin::use_ticket))
        // Second factors at the OS sign-in (contract §35).
        .route("/factors", get(factors::list).post(factors::start))
        .route("/factors/usage", post(factors::usage))
        .route("/factors/{id}", axum::routing::delete(factors::remove))
        .route("/factors/{id}/confirm", post(factors::confirm))
        // Work profile notices (docs/design/android-work-profile-follow-ups.md, parts 1 and 3).
        .route("/work-profile/notice-key", post(work_profile::notice_key))
        .route(
            "/work-profile/notice",
            post(work_profile::notice).layer(enroll_limit()),
        )
        .route("/checkin", post(checkin))
        .route("/credential/rotate", post(rotate_credential))
        .route("/inventory", post(report_inventory))
        .route("/inventory/hashes", get(inventory_hashes))
        // Icons of installed apps the server asked for (crate::app_icons).
        .route("/app-icons", get(app_icons::list))
        .route(
            "/app-icons/{sha256}",
            axum::routing::put(app_icons::put).layer(axum::extract::DefaultBodyLimit::max(
                mdm_core::app_icon::MAX_BYTES,
            )),
        )
        .route("/sync", get(sync::sync))
        .route("/acks", post(sync::acks))
        .route("/reports", post(sync::reports))
        .route("/key-manifests", get(sync::key_manifests))
        .route("/agent-release", get(sync::agent_release))
        .route("/content/{sha256}", get(content::device_download))
        // Devices report misbehaving branch edges (edge.rs).
        .route("/edge-reports", post(edge::device_reports))
        .route("/offline-secret/rotate", post(sync::rotate_offline_secret))
        .route("/certificate/renew", post(certs::renew))
        // Certificates for company Wi-Fi (docs/contracts/v1.md §54).
        .route(
            "/network-certificate",
            get(network_certs::status).post(network_certs::issue),
        )
        // Credential vault: escrow before change, outcome, per-round state (rollback detection).
        .route("/credentials/escrow", post(vault::escrow))
        .route("/credentials/applied", post(vault::applied))
        .route("/credentials/status", post(vault::status))
        // Temporary admin rights: requests, grants and removals; answers pending requests.
        .route("/admin-access/report", post(admin_access::report))
        // Remote password reset: what became of a temporary password (contract §40).
        .route("/password-resets/report", post(password_resets::report))
        .route("/script-runs", post(scripts::report))
        // App control: what training and audit saw, blocks and users' approval requests.
        .route(
            "/app-control/observations",
            post(app_control::observations)
                .layer(axum::extract::DefaultBodyLimit::max(app_control::MAX_BODY)),
        )
        .route(
            "/app-control/events",
            post(app_control::events)
                .layer(axum::extract::DefaultBodyLimit::max(app_control::MAX_BODY)),
        )
        // USB control: devices plugged in, blocks and users' requests (contract §59.5).
        .route(
            "/usb/events",
            post(usb_control::events)
                .layer(axum::extract::DefaultBodyLimit::max(usb_control::MAX_BODY)),
        )
        // Incoming connections counted while training or closing ports (docs/design/listening-ports.md).
        .route(
            "/ports/observations",
            post(ports::observations).layer(axum::extract::DefaultBodyLimit::max(4 * 1024 * 1024)),
        )
        // The app store's unapproved apps: catalogue search and requests (crate::store).
        .route("/store/catalog", get(store::catalog))
        .route("/store/requests", post(store::request))
        // How the apps of the device's own policies are described to people.
        .route("/store/details", post(store::details))
        // Device users signing in with their MyDM account (PLAN.md, User sign-in on enrolled devices).
        .route("/user-signin", post(user_signin::signin))
        .route("/user-signin/ticket", post(user_signin::signin_with_ticket))
        .route("/user-password", post(user_signin::change_password))
        // Silent single sign-on on managed devices (docs/contracts/v1.md §41).
        .route("/sso/session", post(sso::session))
        .route("/sso/session/end", post(sso::end))
        .route("/sso/certificate", post(sso::certificate))
        .route("/sso/challenge", post(sso::challenge))
        .route("/sso/factor", post(sso::factor))
        // Settings sync, end-to-end encrypted (docs/contracts/v1.md §36).
        .route(
            "/user-sync/link",
            post(user_sync::link).delete(user_sync::unlink),
        )
        .route(
            "/user-sync/vault",
            get(user_sync::get_vault)
                .put(user_sync::put_vault)
                .delete(user_sync::reset_vault),
        )
        .route(
            "/user-sync/items",
            get(user_sync::pull)
                .post(user_sync::push)
                .layer(axum::extract::DefaultBodyLimit::max(user_sync::MAX_BODY)),
        )
        // Compliance profiles: per-rule results (docs/contracts/v1.md §20).
        .route(
            "/compliance/results",
            post(compliance::results)
                .layer(axum::extract::DefaultBodyLimit::max(compliance::MAX_BODY)),
        )
        // Expired certificates: renew within the grace window, collect unenroll and wipe.
        .route("/recover/renew", post(recover::renew).layer(enroll_limit()))
        .route(
            "/recover/commands",
            get(recover::commands_).layer(enroll_limit()),
        )
        .route("/recover/acks", post(recover::acks).layer(enroll_limit()))
        .route(
            "/recover/erase/start",
            post(erase::recover_start).layer(enroll_limit()),
        )
        .route(
            "/recover/erase/{command_id}/{file}",
            get(erase::recover_file).layer(enroll_limit()),
        )
        // Signed server time for wrong device clocks (docs/contracts/v1.md §33).
        .route("/time", post(time::time))
        // Install plans and short-lived approvals (docs/contracts/v1.md §38).
        .route("/install-plans", post(install_plans::plan))
        // A computer about to erase itself (docs/contracts/v1.md §53.3).
        .route("/erase/start", post(erase::start))
        .route("/erase/{command_id}/{file}", get(erase::file))
        // A person asks to take the device out of management (docs/design/removal-requests.md).
        .route(
            "/removal-request",
            get(removal::get)
                .post(removal::request)
                .delete(removal::withdraw),
        )
        // Location reports (docs/contracts/v1.md §42.3).
        .route("/locations", post(locations::report))
        // Ransomware incidents (docs/contracts/v1.md §47.2).
        .route("/ransomware/incidents", post(ransomware::report))
        // Network troubleshooter reports (docs/design/network-troubleshooter.md).
        .route("/network-reports", post(network_reports::report))
        .route(
            "/recover/time",
            post(time::recover_time).layer(enroll_limit()),
        )
        // Its own fallback, so unknown paths pass the gate below like known ones.
        .fallback(mdm_http::guard::unrecognised_fallback)
        .layer(middleware::map_response(version_header::<1>))
        .layer(middleware::from_fn_with_state(state, device_gate))
}

/// Retire a device and revoke its certificates, audited (unenroll, wipe, re-enrollment).
pub async fn retire(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    actor: &str,
    why: Value,
) -> ApiResult<()> {
    if devices::retire(conn, tenant_id, id).await? {
        let revoked = mdm_db::pki::revoke_device(conn, id, "cessation_of_operation").await?;
        mdm_db::work_profile::revoke_keys(conn, id).await?;
        let mut detail = why;
        detail["certificates_revoked"] = json!(revoked);
        audit::append(
            conn,
            tenant_id,
            actor,
            "device.retire",
            &format!("device:{id}"),
            detail,
        )
        .await?;
    }
    Ok(())
}

/// The new record of re-enrolled or reinstalled hardware keeps the old record's device user
/// (PLAN.md, Device users), audited. Enrollment itself never names a user.
async fn keep_user(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    new: Uuid,
    old: Uuid,
) -> ApiResult<()> {
    keep_name(conn, tenant_id, new, old).await?;
    if let Some(user) = devices::inherit_primary_user(conn, tenant_id, new, old).await? {
        audit::append(
            conn,
            tenant_id,
            &format!("device:{new}"),
            "device.assign_user",
            &format!("device:{new}"),
            json!({"primary_user_id": user, "reason": "replaces", "replaces": old}),
        )
        .await?;
    }
    Ok(())
}

/// The new record keeps the name an admin chose for the one it takes the place of.
async fn keep_name(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    new: Uuid,
    old: Uuid,
) -> ApiResult<()> {
    if let Some(name) = devices::inherit_name(conn, tenant_id, new, old).await? {
        mdm_db::naming::inherit(conn, tenant_id, new, old).await?;
        audit::append(
            conn,
            tenant_id,
            &format!("device:{new}"),
            "device.rename",
            &format!("device:{new}"),
            json!({"name": name, "reason": "replaces", "replaces": old}),
        )
        .await?;
    }
    Ok(())
}

/// Link a new enrollment to the replacement it fulfils (contract §43.3): carry the group, user and
/// management mode over, log the hardware change, retire the old record now when the admin chose
/// `retire`, and audit `device.replaced`. Wipes are sent by mdm-api's replacement step, which
/// holds the command key.
async fn link_replacement(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    r: &replacements::Replacement,
    device: &devices::Device,
) -> ApiResult<()> {
    let actor = format!("device:{}", device.id);
    replacements::mark_enrolled(conn, tenant_id, r.id, device.id).await?;
    replacements::carry_over(conn, tenant_id, device.id, r.old_device_id).await?;
    keep_name(conn, tenant_id, device.id, r.old_device_id).await?;
    // The replaced device's user wins, like its group: reused hardware may bring the user of its
    // own earlier record (taken over above as a re-enrollment).
    if let Some(user) =
        devices::take_primary_user(conn, tenant_id, device.id, r.old_device_id).await?
    {
        audit::append(
            conn,
            tenant_id,
            &actor,
            "device.assign_user",
            &actor,
            json!({"primary_user_id": user, "reason": "replaces", "replaces": r.old_device_id}),
        )
        .await?;
    }
    replacements::log_hardware_change(
        conn,
        tenant_id,
        device.id,
        json!({"device_id": r.old_device_id, "serial": r.old_serial, "hostname": r.old_hostname}),
        json!({"device_id": device.id, "serial": device.serial, "hostname": device.hostname}),
    )
    .await?;
    audit::append(
        conn,
        tenant_id,
        &actor,
        "device.replaced",
        &format!("device:{}", r.old_device_id),
        json!({"replacement_id": r.id, "old_device_id": r.old_device_id, "new_device_id": device.id,
               "old_serial": r.old_serial, "new_serial": device.serial, "method": r.method, "retire_old": r.retire_old}),
    )
    .await?;
    if r.retire_old == "retire" {
        retire(
            conn,
            tenant_id,
            r.old_device_id,
            &actor,
            json!({"reason": "replaced", "replaced_by": device.id, "replacement_id": r.id}),
        )
        .await?;
        replacements::finish(conn, tenant_id, r.id, "done").await?;
    }
    Ok(())
}

/// The device enrolled with a waiting device's pairing code
/// (docs/design/waiting-devices-and-pairing-codes.md): it takes the prepared name as its asset tag
/// and the prepared device user, who wins over the user of an earlier record of the hardware.
async fn take_waiting(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    token_id: Uuid,
    device_id: Uuid,
) -> ApiResult<()> {
    let Some(w) = mdm_db::waiting_devices::pair(&mut *conn, tenant_id, token_id, device_id).await?
    else {
        return Ok(());
    };
    let device = format!("device:{device_id}");
    devices::set_asset_tag(&mut *conn, tenant_id, device_id, &w.name).await?;
    if let Some(user) = w.primary_user_id {
        devices::set_primary_user(&mut *conn, tenant_id, device_id, Some(user)).await?;
        audit::append(
            &mut *conn,
            tenant_id,
            &device,
            "device.assign_user",
            &device,
            json!({"primary_user_id": user, "reason": "waiting_device", "waiting_device_id": w.id}),
        )
        .await?;
    }
    audit::append(
        conn,
        tenant_id,
        &device,
        "waiting_device.paired",
        &format!("waiting_device:{}", w.id),
        json!({"name": w.name, "device_id": device_id}),
    )
    .await?;
    Ok(())
}

/// A retired device came back whose work profile a notice called removed: the notice was wrong or
/// its key stolen, so the admin sees it once (docs/design/android-work-profile-follow-ups.md, part 3).
async fn removal_disputed(st: &AppState, id: Uuid) -> ApiResult<()> {
    if let Some(tenant) = mdm_db::work_profile::dispute_removal(&st.pool, id).await? {
        let mut tx = st.pool.begin().await?;
        audit::append(
            &mut tx,
            tenant,
            &format!("device:{id}"),
            "work_profile.removal_disputed",
            &format!("device:{id}"),
            json!({ "reason": "the work side synced after a removed notice" }),
        )
        .await?;
        tx.commit().await?;
    }
    Ok(())
}

/// An authenticated, non-retired device.
pub struct AuthedDevice(pub devices::DeviceIdentity);

impl FromRequestParts<AppState> for AuthedDevice {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        // A TLS client certificate from the device identity CA wins; the bearer credential is the
        // interim path for agents enrolled before the CA existed (removed once mTLS is mandatory).
        // Resolved once by the gate in front of /device/v1.
        if let Some(GatedDevice(d)) = parts.extensions.get::<GatedDevice>() {
            if d.status == DeviceStatus::Retired.as_str() {
                removal_disputed(state, d.id).await?;
                return Err(ApiError::Forbidden {
                    code: "device_retired",
                    message: "this device has been retired",
                });
            }
            return Ok(AuthedDevice(d.clone()));
        }
        let by_cert = match parts.extensions.get::<certs::PeerCertSha256>() {
            Some(c) => certs::device_by_cert(state, &c.0).await?,
            None => None,
        };
        let device = match by_cert {
            Some(d) => d,
            None => {
                let credential = bearer(&parts.headers).ok_or(ApiError::Unauthorized)?;
                devices::find_by_credential(&state.pool, &secrets::hash_secret_all(credential))
                    .await?
                    .ok_or(ApiError::Unauthorized)?
            }
        };
        if device.status == DeviceStatus::Retired.as_str() {
            removal_disputed(state, device.id).await?;
            return Err(ApiError::Forbidden {
                code: "device_retired",
                message: "this device has been retired",
            });
        }
        Ok(AuthedDevice(device))
    }
}

/// The group an Android device joins when its token names none: the group set for its management
/// mode in `enrollment.android_group.<mode>` (docs/design/android-work-profile-follow-ups.md, part 2).
/// A setting that is empty, not a group ID or names a deleted group means no group, as before.
async fn mode_group(
    st: &AppState,
    tx: &mut PgConnection,
    tenant: Uuid,
    req: &EnrollRequest,
) -> ApiResult<Option<Uuid>> {
    if req.platform.as_str() != "android" {
        return Ok(None);
    }
    let mode = req
        .management_mode
        .as_deref()
        .unwrap_or(mdm_core::android_privacy::FULLY_MANAGED);
    if !mdm_core::android_privacy::MODES.contains(&mode) {
        return Ok(None);
    }
    let key = format!("enrollment.android_group.{mode}");
    let values = st.settings.get(&st.pool, tenant).await?;
    let Ok(id) = Uuid::parse_str(values.str(&key).trim()) else {
        return Ok(None);
    };
    Ok(mdm_db::groups::exists(tx, tenant, id).await?.then_some(id))
}

async fn enroll(
    State(st): State<AppState>,
    Json(mut req): Json<EnrollRequest>,
) -> ApiResult<(StatusCode, Json<EnrollResponse>)> {
    if req.platform == mdm_core::Platform::Unknown {
        return Err(ApiError::BadRequest(
            "`platform` must be windows, linux, android or freebsd".into(),
        ));
    }
    let ticket = req.signin_ticket.as_deref().filter(|t| !t.is_empty());
    if ticket.is_none() && (req.token.is_empty() || req.token.len() > 200) {
        return Err(ApiError::BadRequest("`token` is required".into()));
    }
    check_len("hostname", req.hostname.as_deref(), 255)?;
    check_len("serial", req.serial.as_deref(), 255)?;
    check_len("os_version", req.os_version.as_deref(), 255)?;
    check_len("agent_version", req.agent_version.as_deref(), 100)?;
    if let Some(report) = &req.inventory {
        inventory::validate(report).map_err(ApiError::BadRequest)?;
    }
    if let Some(mode) = req.management_mode.as_deref() {
        if !mdm_core::android_privacy::is_mode(mode) {
            return Err(ApiError::BadRequest("unknown `management_mode`".into()));
        }
    }
    // A personal phone's hardware IDs and networks are never kept (contract §31), whatever the
    // agent sent: drop them before anything is stored or audited.
    if mdm_core::android_privacy::is_personal(req.management_mode.as_deref()) {
        req.serial = None;
        if let Some(report) = req.inventory.as_mut() {
            mdm_core::android_privacy::strip_inventory(req.management_mode.as_deref(), report);
        }
    }

    check_len("detected", req.detected.as_deref(), 1000)?;
    let detected = req
        .detected
        .as_deref()
        .map(|d| Value::Object(mdm_core::install::parse_detected(d)));

    let mut tx = st.pool.begin().await?;
    // Enrollment by sign-in ticket (contract §34): the ticket names the request, which names the
    // token it was made with; that token is used now. Otherwise the token itself.
    let signed_in = match ticket {
        Some(t) => {
            let r = signin::take_ticket(&mut tx, t).await?;
            signin::ticket_fits_enrollment(
                &r,
                req.platform.as_str(),
                req.serial.as_deref(),
                req.hostname.as_deref(),
            )?;
            Some(r)
        }
        None => None,
    };
    let token = match &signed_in {
        Some(r) => match r.enrollment_token_id {
            Some(id) => tokens::consume_by_id(&mut tx, id, req.platform.as_str()).await?,
            None => None,
        },
        None => {
            tokens::consume(
                &mut tx,
                &secrets::hash_secret_all(&mdm_core::pairing::token_as_stored(&req.token)),
                req.platform.as_str(),
            )
            .await?
        }
    }
    .ok_or(ApiError::Forbidden {
        code: "enrollment_denied",
        message: "the enrollment token is not valid for this device",
    })?;
    // A link that needs a sign-in enrolls only with a ticket (follow-ups part 5): a forwarded link
    // alone enrolls nothing. The transaction is dropped, so the token use is not spent.
    if token.require_signin && signed_in.is_none() {
        return Err(ApiError::Forbidden {
            code: "signin_required",
            message: "this enrollment link needs a sign-in first: update the MyDM app to a version that signs in",
        });
    }
    // A token made for one Android management mode enrolls only that mode (contract §31).
    if !mdm_core::android_privacy::token_allows(
        token.management_mode.as_deref(),
        req.management_mode.as_deref(),
    ) {
        return Err(ApiError::Forbidden {
            code: "enrollment_denied",
            message: "the enrollment token is not valid for this device",
        });
    }
    // A network-install token works only for the hardware that booted (PLAN.md, Network boot
    // installs and recovery): the enrolling device must report the same serial.
    if let Some(bound) = token.bound_serial.as_deref() {
        if req.serial.as_deref().map(str::trim) != Some(bound) {
            return Err(ApiError::Forbidden {
                code: "enrollment_denied",
                message: "the enrollment token is not valid for this device",
            });
        }
    }

    // A token that names no group: on Android the group set for the management mode, otherwise
    // (and when none is set) the platform's default group with its built-in default policy
    // (docs/design/default-agent-policies.md), once it exists; otherwise no group, as before.
    let group = match token.device_group_id {
        Some(g) => Some(g),
        None => match mode_group(&st, &mut tx, token.tenant_id, &req).await? {
            Some(g) => Some(g),
            None => {
                mdm_db::default_policies::group_for(&mut tx, token.tenant_id, req.platform.as_str())
                    .await?
            }
        },
    };
    let credential = secrets::generate_secret("mdmdev");
    let serial_source = serial_source(req.inventory.as_ref(), req.serial.as_deref());
    let device = devices::insert(
        &mut tx,
        &devices::NewDevice {
            tenant_id: token.tenant_id,
            platform: req.platform.as_str(),
            hostname: req.hostname.as_deref(),
            // A maker's placeholder is no serial number.
            serial: req
                .serial
                .as_deref()
                .filter(|s| !mdm_core::firmware::is_placeholder_serial(s)),
            serial_source: serial_source.as_deref(),
            os_version: req.os_version.as_deref(),
            agent_version: req.agent_version.as_deref(),
            device_group_id: group,
            enrollment_token_id: token.id,
            credential_hash: &secrets::hash_secret(&credential),
            enrollment_detected: detected.clone(),
        },
    )
    .await?;

    // The same hardware enrolling again (reinstall, re-enrollment, reimage) replaces its old record
    // instead of showing twice: the old one is retired and its certificates revoked.
    if let Some(serial) = req
        .serial
        .as_deref()
        .filter(|s| devices::meaningful_serial(s))
    {
        for old in devices::earlier_records(
            &mut tx,
            token.tenant_id,
            req.platform.as_str(),
            serial,
            serial_source.as_deref(),
            device.id,
        )
        .await?
        {
            keep_user(&mut tx, token.tenant_id, device.id, old).await?;
            retire(
                &mut tx,
                token.tenant_id,
                old,
                &format!("device:{}", device.id),
                json!({"reason": "re-enrolled", "replaced_by": device.id}),
            )
            .await?;
        }
    }
    // A network reinstall replaces the device it was armed for, even without a matching serial.
    if let Some(old) = token.replaces_device_id.filter(|o| *o != device.id) {
        keep_user(&mut tx, token.tenant_id, device.id, old).await?;
        retire(
            &mut tx,
            token.tenant_id,
            old,
            &format!("device:{}", device.id),
            json!({"reason": "reinstalled", "replaced_by": device.id}),
        )
        .await?;
    }
    // An admin's replacement (contract §43): by its token, or a `serial` replacement naming this
    // hardware. The new record inherits from the old one; the old one is retired now or later.
    let meaningful = req
        .serial
        .as_deref()
        .filter(|s| devices::meaningful_serial(s));
    if let Some(r) = replacements::take_for_enrollment(
        &mut tx,
        token.tenant_id,
        token.id,
        req.platform.as_str(),
        meaningful,
    )
    .await?
    .filter(|r| r.old_device_id != device.id)
    {
        link_replacement(&mut tx, token.tenant_id, &r, &device).await?;
    }
    // A pairing code: the device takes over what an admin prepared for it.
    take_waiting(&mut tx, token.tenant_id, token.id, device.id).await?;
    if let Some(session_id) = token.boot_session_id {
        boot::enrolled(&mut tx, token.tenant_id, session_id, device.id).await?;
    }
    if let Some(report) = &req.inventory {
        inventory::apply_report(&mut tx, token.tenant_id, device.id, report).await?;
        update_device_facts(&mut tx, device.id, report).await?;
    }
    if let Some(mode) = req.management_mode.as_deref() {
        devices::set_management_mode(&mut tx, device.id, mode).await?;
    }
    // The person who signed in becomes the device's user (after any user taken over from an
    // earlier record of the same hardware).
    let user = match &signed_in {
        Some(r) => Some(signin::assign_user(&mut tx, token.tenant_id, device.id, r).await?),
        None => None,
    };
    // Device identity certificate from the device's own key, when it sent a CSR.
    let issued = match req.csr.as_deref() {
        Some(csr) => certs::issue(&st, &mut tx, token.tenant_id, device.id, csr).await?,
        None => None,
    };
    // Per-device offline secret (contract §10), sealed under the KEK.
    let offline_secret = match &st.kek {
        Some(kek) => {
            let mut secret = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut secret);
            let sealed = kek.seal(&format!("offline_secret:{}", device.id), &secret);
            devices::set_offline_secret(&mut tx, device.id, &sealed).await?;
            Some(mdm_core::envelope::b64(&secret))
        }
        None => None,
    };
    audit::append(
        &mut tx,
        token.tenant_id,
        &format!("device:{}", device.id),
        "device.enroll",
        &format!("device:{}", device.id),
        json!({ "enrollment_token_id": token.id, "platform": device.platform, "serial": device.serial, "hostname": device.hostname, "detected": detected,
            "signin_request_id": signed_in.as_ref().map(|r| r.id) }),
    )
    .await?;
    tx.commit().await?;
    tracing::info!(device_id = %device.id, platform = %device.platform, "device enrolled");
    let (trust_roots, key_manifest) = sync::trust_bundle(&st.pool, token.tenant_id).await?;

    Ok((
        StatusCode::CREATED,
        Json(EnrollResponse {
            device_id: device.id,
            tenant_id: token.tenant_id,
            status: DeviceStatus::Active,
            device_credential: credential,
            trust_roots,
            key_manifest,
            offline_secret,
            poll_interval_secs: Some(poll_secs(&st, token.tenant_id).await?),
            certificate_chain: issued.map(|(c, _)| c).unwrap_or_default(),
            root_cas: certs::root_pems(&st, token.tenant_id).await?,
            user,
        }),
    ))
}

async fn checkin(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
) -> ApiResult<Json<CheckinResponse>> {
    let mut conn = st.pool.acquire().await?;
    devices::touch(&mut conn, dev.id).await?;
    let inventory_hashes = inventory::hashes(&mut conn, dev.id).await?;
    let key_manifest_version = keys::latest_manifest_version(&mut conn, dev.tenant_id).await?;
    Ok(Json(CheckinResponse {
        device_id: dev.id,
        status: dev.status.parse().unwrap_or(DeviceStatus::Unknown),
        server_time: Utc::now(),
        inventory_hashes,
        key_manifest_version,
        rotate_credential: false,
    }))
}

async fn rotate_credential(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
) -> ApiResult<Json<RotateCredentialResponse>> {
    let credential = secrets::generate_secret("mdmdev");
    let grace_until = Utc::now() + CREDENTIAL_GRACE;
    let mut tx = st.pool.begin().await?;
    devices::rotate_credential(
        &mut tx,
        dev.id,
        &secrets::hash_secret(&credential),
        grace_until,
    )
    .await?;
    audit::append(
        &mut tx,
        dev.tenant_id,
        &format!("device:{}", dev.id),
        "device.credential_rotate",
        &format!("device:{}", dev.id),
        json!({ "previous_valid_until": grace_until }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(RotateCredentialResponse {
        device_credential: credential,
        previous_valid_until: grace_until,
    }))
}

async fn inventory_hashes(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
) -> ApiResult<Json<BTreeMap<String, String>>> {
    let mut conn = st.pool.acquire().await?;
    Ok(Json(inventory::hashes(&mut conn, dev.id).await?))
}

/// What a device sent, without NUL characters: JSON allows them, PostgreSQL's `jsonb` and `text`
/// don't. Agents up to 26.12.19 pass on what Windows Installer says about a failed install in
/// UTF-16, read as a NUL after every letter, and every report of theirs then ended in a 500.
pub(crate) fn without_nul<T>(sent: T) -> ApiResult<T>
where
    T: serde::Serialize + serde::de::DeserializeOwned,
{
    fn clean(v: &mut Value) {
        match v {
            Value::String(s) if s.contains('\0') => *s = s.replace('\0', ""),
            Value::Array(a) => a.iter_mut().for_each(clean),
            Value::Object(o) => {
                if o.keys().any(|k| k.contains('\0')) {
                    *o = std::mem::take(o)
                        .into_iter()
                        .map(|(k, v)| (k.replace('\0', ""), v))
                        .collect();
                }
                o.values_mut().for_each(clean);
            }
            _ => {}
        }
    }
    let internal = |e: serde_json::Error| ApiError::Internal(e.into());
    let text = serde_json::to_string(&sent).map_err(internal)?;
    if !text.contains("\\u0000") {
        return Ok(sent);
    }
    let mut v: Value = serde_json::from_str(&text).map_err(internal)?;
    clean(&mut v);
    serde_json::from_value(v).map_err(internal)
}

async fn report_inventory(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Json(report): Json<InventoryReport>,
) -> ApiResult<Json<InventoryReportResponse>> {
    let mut report = without_nul(report)?;
    inventory::validate(&report).map_err(ApiError::BadRequest)?;
    // Personal phones: hardware IDs and networks are never kept (contract §31), so they go before
    // the report can be queued.
    let mode = {
        let mut conn = st.pool.acquire().await?;
        devices::management_mode(&mut conn, dev.id).await?
    };
    mdm_core::android_privacy::strip_inventory(mode.as_deref(), &mut report);
    let kind = mdm_db::ingest::Kind::Inventory;
    match ingest::admit(&st, &dev, kind, None, &report, false).await? {
        ingest::Admit::Now(mut tx) => {
            let mut resp = apply_inventory(&mut tx, dev.tenant_id, dev.id, &report).await?;
            resp.icons_wanted = app_icons::wanted(&st, &mut tx, dev.tenant_id, dev.id).await?;
            devices::touch(&mut tx, dev.id).await?;
            tx.commit().await?;
            Ok(Json(resp))
        }
        // The hashes stored so far: the device sends what differs again with its next inventory.
        ingest::Admit::Queued(_) => {
            let mut conn = st.pool.acquire().await?;
            Ok(Json(InventoryReportResponse {
                changed: vec![],
                unchanged: vec![],
                hashes: inventory::hashes(&mut conn, dev.id).await?,
                ignored: report
                    .sections
                    .keys()
                    .filter(|n| !mdm_core::inventory::is_known_section(n))
                    .map(|n| n.chars().take(64).collect())
                    .collect(),
                // Asked for with the next inventory.
                icons_wanted: vec![],
            }))
        }
    }
}

/// Store a checked and stripped inventory report and what the device record takes from it.
async fn apply_inventory(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    report: &InventoryReport,
) -> ApiResult<InventoryReportResponse> {
    let before = setup_before(conn, device_id, report).await?;
    let resp = inventory::apply_report(conn, tenant_id, device_id, report).await?;
    audit_setup_done(conn, tenant_id, device_id, report, &before).await?;
    update_device_facts(conn, device_id, report).await?;
    Ok(resp)
}

/// The device's last report about automatic setup, when this one carries a new one.
async fn setup_before(
    conn: &mut PgConnection,
    device_id: Uuid,
    report: &InventoryReport,
) -> sqlx::Result<SetupReport> {
    if !report.sections.contains_key(device_setup::SECTION) {
        return Ok(SetupReport::default());
    }
    let data: Option<Value> = sqlx::query_scalar(
        "SELECT data FROM device_inventory WHERE device_id = $1 AND section = $2 FOR UPDATE",
    )
    .bind(device_id)
    .bind(device_setup::SECTION)
    .fetch_optional(conn)
    .await?;
    Ok(data
        .map(|d| SetupReport::from_value(&d))
        .unwrap_or_default())
}

/// Audit what the agent installed by itself since its last report (contract §48.5).
async fn audit_setup_done(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    report: &InventoryReport,
    before: &SetupReport,
) -> ApiResult<()> {
    let Some(now) = report.sections.get(device_setup::SECTION) else {
        return Ok(());
    };
    let now = SetupReport::from_value(now);
    // Only recipes this server knows, with their own package names: never a device's free text.
    for (r, x) in now
        .newly_installed(before)
        .into_iter()
        .filter_map(|x| device_setup::recipe(&x.id).map(|r| (r, x)))
    {
        let packages: Vec<&String> = x.packages.iter().filter(|p| r.is_package(p)).collect();
        audit::append(
            conn,
            tenant_id,
            &format!("device:{device_id}"),
            "device.setup_done",
            &format!("device:{device_id}"),
            json!({"recipe": r.id, "packages": packages}),
        )
        .await?;
    }
    Ok(())
}

/// Where the device says this serial comes from (`hardware.serial_source`, contract §44.7). `None`
/// is the system serial number, which is also what agents without the field send.
fn serial_source(report: Option<&InventoryReport>, serial: Option<&str>) -> Option<String> {
    let hw = report?.sections.get("hardware")?;
    let same = hw.get("serial").and_then(Value::as_str).map(str::trim) == serial.map(str::trim);
    hw.get("serial_source")
        .and_then(Value::as_str)
        .filter(|s| same && !s.is_empty())
        .map(|s| s.chars().take(32).collect())
}

/// Keep the device record's headline fields in step with inventory:
/// `os.hostname`, `os.version` and `mdm.agent_version`.
async fn update_device_facts(
    conn: &mut PgConnection,
    id: Uuid,
    report: &InventoryReport,
) -> sqlx::Result<()> {
    let field = |section: &str, key: &str| -> Option<String> {
        report
            .sections
            .get(section)?
            .get(key)
            .and_then(Value::as_str)
            .map(|s| s.chars().take(255).collect())
    };
    // Identity: serial, asset tag (BIOS/chassis tag) and IMEIs from the hardware section.
    let hw = report.sections.get("hardware");
    let imeis: Option<Vec<String>> = hw
        .and_then(|h| h.get("imeis"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(|s| s.trim().chars().take(20).collect::<String>())
                .filter(|s| s.len() >= 14 && s.chars().all(|c| c.is_ascii_digit()))
                .take(8)
                .collect()
        });
    let serial = field("hardware", "serial").filter(|s| devices::meaningful_serial(s));
    let source = serial_source(Some(report), serial.as_deref());
    let asset_tag = field("hardware", "asset_tag").filter(|s| devices::meaningful_serial(s));
    if serial.is_some() || imeis.is_some() || asset_tag.is_some() {
        devices::update_identity(
            conn,
            id,
            serial.as_deref().map(|s| (s, source.as_deref())),
            imeis.as_deref(),
            asset_tag.as_deref(),
        )
        .await?;
    }
    let hostname = field("os", "hostname");
    let os_version = field("os", "version");
    let agent_version = field("mdm", "agent_version");
    if hostname.is_none() && os_version.is_none() && agent_version.is_none() {
        return Ok(());
    }
    devices::update_facts(
        conn,
        id,
        hostname.as_deref(),
        os_version.as_deref(),
        agent_version.as_deref(),
    )
    .await
}
