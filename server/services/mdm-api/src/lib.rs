// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Admin REST API, `/api/v1` (PLAN.md, REST API and webhooks).
//!
//! Scaffold scope: device groups, enrollment tokens, the device registry and
//! device inventory. Admin auth is a bootstrap token for now (several can be
//! configured at once, so the token can be rolled without downtime); OIDC
//! bearer tokens, API tokens and RBAC replace it in phase 1.
//!
//! Versioning: each major version is its own router nested under
//! `/api/v<N>`, and `GET /api/versions` lists them (see `mdm_core::versions`).

pub mod accounts;
pub mod admin_access;
pub mod admx;
pub mod agent_settings;
pub mod agent_updates;
pub mod all_groups;
pub mod allowed_files;
pub mod answers;
pub mod app_approve;
pub mod app_arch;
pub mod app_block;
pub mod app_bulk;
pub mod app_control;
pub mod app_dependencies;
pub mod app_descriptions;
pub mod app_details;
pub mod app_discovery;
pub mod app_downloads;
pub mod app_elevation;
pub mod app_family;
pub mod app_force;
pub mod app_icon_publish;
pub mod app_icons;
mod app_outcomes;
pub mod app_paths;
pub mod app_removal;
pub mod app_templates;
pub mod app_updates;
pub mod apps;
pub mod archive_apps;
pub mod backups;
mod bans;
pub mod baselines;
mod boot;
mod boot_folder;
mod boot_import;
pub mod branding;
mod break_glass;
pub mod catalog_policies;
pub mod cert_names;
pub mod cert_trust;
pub mod cleanup;
pub mod cli_signin;
pub mod codesign;
pub mod codesign_block;
pub mod codesign_sides;
pub mod company_admin;
pub mod compliance;
pub mod compliance_actions;
pub mod compliance_trend;
pub mod container_images;
pub mod dashboard;
pub mod default_policies;
pub mod demo_traces;
pub mod deployments;
pub mod device_names;
pub mod device_setup;
pub mod directory_groups;
pub mod driver_cleanup;
pub mod driver_packages;
pub mod drivers;
pub mod effective;
pub mod end_users;
pub mod environment_keys;
pub mod erase;
pub mod evidence;
pub mod feed_order;
pub mod firmware;
mod games;
mod handlers;
pub mod helm_apps;
pub mod impersonate;
pub mod ingest;
pub mod installed_match;
pub mod kek_rewrap;
pub mod key_approval;
pub mod key_setup;
pub mod locations;
pub mod msix_apps;
pub mod name_template;
pub mod naming;
pub mod network_certs;
pub mod oidc;
pub mod oidc_client_key;
pub mod os_catalog;
pub mod os_update_files;
pub mod os_updates;
pub mod otp;
pub mod own_app_templates;
pub mod pacing;
pub mod package_icons;
pub mod package_jobs;
pub mod pass_through;
pub mod password_resets;
mod pdf;
pub mod pki;
pub mod play;
pub mod policy;
pub mod policy_drafts;
pub mod portable;
mod ports;
pub mod provenance;
pub mod ransomware;
pub mod rbac;
pub mod readiness;
pub mod reconnect;
pub mod releases;
pub mod removal_requests;
pub mod removal_tools;
pub mod replace;
pub mod resign;
pub mod restored;
pub mod role_approval;
pub mod roles;
pub mod saml;
pub mod scripts;
pub mod security_tools;
pub mod self_update;
pub mod server_access;
pub mod server_load;
pub mod server_trust;
pub mod services;
pub mod setting_support;
pub mod settings;
pub mod setup;
pub mod sharper_icons;
pub mod short_model;
pub mod signin_factors;
pub mod signin_page;
pub mod signin_tokens;
pub mod sites;
pub mod sso;
pub mod stacks;
pub mod staging_machines;
pub mod storage;
pub mod store_requests;
pub mod substitute_icons;
pub mod syslog;
pub mod token_import;
mod tokens;
pub mod trace_learning;
pub mod training;
pub mod unpublished;
pub mod update_approvals;
pub mod updates;
pub mod upgrade;
pub mod usb_control;
pub mod user_copies;
pub mod user_groups;
pub mod user_sync;
pub mod user_sync_apps;
pub mod vault;
pub mod version_groups;
pub mod waiting_devices;
pub mod way_in;
pub mod web_app_detect;
mod web_app_icons;
pub mod web_apps;
pub mod webauthn;
pub mod windows_agent;
pub mod windows_update;
pub mod wizard;
pub mod work_profile_sweep;

use axum::{
    extract::{DefaultBodyLimit, MatchedPath, Request, State},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, patch, post, put},
    Json, Router,
};
use mdm_core::{
    secrets::{hash_secret, verify_secret},
    versions::{versions_response, VersionsResponse, ADMIN_API_VERSIONS},
};
use mdm_http::{bearer, version_header, ApiError};
use sqlx::PgPool;
use std::sync::Arc;
use uuid::Uuid;

/// Actor name written to the audit log for the bootstrap admin token.
pub const BOOTSTRAP_ACTOR: &str = "admin:bootstrap-token";

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub tenant_id: Uuid,
    admin_token_hashes: Arc<[String]>,
    /// Addresses and CA pin for one-line enrollment commands.
    pub install: Option<InstallConfig>,
    /// This server's address as Windows Update can use it, where that isn't the address devices
    /// enroll with ([`windows_update::own_address`]).
    pub windows_update_url: Option<String>,
    /// Online signer (policy and command keys) and the KEK. `None` when
    /// `MDM_KEK` is unset: signing endpoints then answer 503.
    pub signer: Option<mdm_signer::Signer>,
    /// Content store for uploads (`MDM_CONTENT_DIR`). `None` disables uploads.
    pub content: Option<mdm_content::ContentStore>,
    /// Sharp icons for well-known apps (`MDM_APP_LOGOS_DIR`); empty = none.
    pub app_logos: Arc<substitute_icons::Set>,
    /// Folder with installation ISOs the server's admin mounted (`MDM_BOOT_IMAGE_DIR`), read only.
    pub boot_image_dir: Option<std::path::PathBuf>,
    /// Address machines reach network boot at (`MDM_NETBOOT_URL`): in the kernel options of a
    /// Linux computer that erases itself (`erase.rs`).
    pub netboot_url: Option<String>,
    /// Built web console (`MDM_CONSOLE_DIR`), served at `/` with SPA fallback.
    pub console_dir: Option<std::path::PathBuf>,
    /// The console's own address (`MDM_CONSOLE_URL`): WebAuthn origin and relying party.
    pub webauthn_rp: Option<webauthn::Rp>,
    /// Where browsers of managed devices show their certificate (`MDM_SSO_DEVICE_URL`; §41).
    pub sso_device_origin: Option<String>,
    /// Four-eyes: viewing a vault password needs a second admin's approval
    /// (`MDM_VAULT_APPROVAL=required`).
    pub vault_approval: bool,
    /// Global server settings, cached per process (`mdm_db::settings`).
    pub settings: mdm_db::settings::Cache,
    /// Public half of the feed-credential key (`MDM_FEED_SEAL_KEY`, `kid:<base64url>`): feed
    /// credentials are sealed to it and only `mdm-staging` can open them.
    pub feed_seal_key: Option<(String, [u8; 32])>,
    /// Roots driver files must be signed under (Microsoft's; tests use their own).
    pub driver_roots: mdm_feeds::authenticode::Roots,
    /// Who may sign uploaded firmware: the Linux Vendor Firmware Service.
    pub firmware_roots: mdm_feeds::authenticode::Roots,
    /// Quiet answers, rate limits and bans (`mdm_http::guard`).
    pub shield: Arc<mdm_http::guard::Shield>,
    /// Application templates instead of the embedded ones (tests).
    pub app_templates: Option<Arc<Vec<app_templates::AppTemplate>>>,
    /// The first-run wizard: open with this start's setup code on a new installation.
    pub wizard: Arc<wizard::Wizard>,
    /// How many feed packages are in each category, until a list changes.
    pub(crate) feed_categories: app_discovery::CategoryCache,
    pub(crate) portable: portable::Cache,
    /// The last round of moving stored secrets to the newest key-encryption key.
    pub(crate) kek_round: Arc<std::sync::Mutex<kek_rewrap::Round>>,
}

#[derive(Clone, Debug)]
pub struct InstallConfig {
    /// Where devices fetch `/mdm/install.*` (plain HTTP on the LAN is fine:
    /// the one-liner checks the script's hash).
    pub bootstrap_url: String,
    /// HTTPS address the agent enrolls with.
    pub server_url: String,
    pub ca_sha256: Option<String>,
}

impl AppState {
    /// `admin_tokens`: every bootstrap token currently accepted. To roll the
    /// token, start with old and new, move clients to the new one, then drop the old.
    pub fn new(pool: PgPool, tenant_id: Uuid, admin_tokens: &[String]) -> Self {
        let pool_for_shield = pool.clone();
        Self {
            pool,
            tenant_id,
            admin_token_hashes: admin_tokens.iter().map(|t| hash_secret(t)).collect(),
            install: None,
            windows_update_url: None,
            signer: None,
            content: None,
            app_logos: Default::default(),
            boot_image_dir: None,
            netboot_url: None,
            console_dir: None,
            webauthn_rp: None,
            sso_device_origin: None,
            vault_approval: false,
            settings: Default::default(),
            feed_seal_key: None,
            driver_roots: mdm_feeds::authenticode::Roots::microsoft(),
            firmware_roots: mdm_feeds::lvfs::roots(),
            shield: Arc::new(mdm_http::guard::Shield::new(pool_for_shield, tenant_id)),
            app_templates: None,
            wizard: Default::default(),
            feed_categories: Default::default(),
            portable: Default::default(),
            kek_round: Default::default(),
        }
    }

    /// Offer these application templates instead of the embedded ones (tests).
    pub fn with_app_templates(mut self, t: Vec<app_templates::AppTemplate>) -> Self {
        self.app_templates = Some(Arc::new(t));
        self
    }

    /// Trust these roots for driver files instead of Microsoft's (tests).
    pub fn with_firmware_roots(mut self, roots: mdm_feeds::authenticode::Roots) -> Self {
        self.firmware_roots = roots;
        self
    }
    pub fn with_driver_roots(mut self, roots: mdm_feeds::authenticode::Roots) -> Self {
        self.driver_roots = roots;
        self
    }

    /// Use this shield (main: `Shield::from_env`, with the trusted proxies, the supervisor's
    /// internal key and the diagnostics keys).
    pub fn with_shield(mut self, shield: mdm_http::guard::Shield) -> Self {
        self.shield = Arc::new(shield);
        self
    }

    /// Store feed credentials sealed to this public key (`kid:<base64url 32 bytes>`).
    pub fn with_feed_seal_key(mut self, spec: &str) -> Result<Self, String> {
        let keys = mdm_db::app_updates::parse_feed_keys(spec)?;
        if keys.len() != 1 {
            return Err("MDM_FEED_SEAL_KEY is one key: kid:<base64url public key>".into());
        }
        self.feed_seal_key = keys.into_iter().next();
        Ok(self)
    }

    /// Require a second admin's approval before a vault password is shown.
    pub fn with_vault_approval(mut self, required: bool) -> Self {
        self.vault_approval = required;
        self
    }

    /// Offer these icons to well-known apps whose own is small or missing.
    pub fn with_app_logos(mut self, set: substitute_icons::Set) -> Self {
        self.app_logos = Arc::new(set);
        self
    }

    /// Enable uploads into this content store.
    pub fn with_content(mut self, store: mdm_content::ContentStore) -> Self {
        self.content = Some(store);
        self
    }

    /// The folder whose ISOs can be added as boot images (`MDM_BOOT_IMAGE_DIR`).
    pub fn with_boot_image_dir(mut self, dir: impl Into<std::path::PathBuf>) -> Self {
        self.boot_image_dir = Some(dir.into());
        self
    }

    /// Where machines reach network boot (`MDM_NETBOOT_URL`).
    pub fn with_netboot_url(mut self, url: &str) -> Self {
        self.netboot_url = Some(url.trim_end_matches('/').to_string());
        self
    }

    /// Enable security keys (WebAuthn) for the console at this address, e.g. `https://mdm.example`.
    pub fn with_console_url(mut self, url: &str) -> Result<Self, String> {
        self.webauthn_rp = Some(
            webauthn::Rp::from_url(url)
                .ok_or("MDM_CONSOLE_URL must be a URL with a host name (not an IP address)")?,
        );
        Ok(self)
    }

    /// The certificate address of silent sign-on on managed devices, e.g.
    /// `https://sso-device.mdm.example` (contract §41). After `with_console_url`.
    pub fn with_sso_device_url(mut self, url: &str) -> Result<Self, String> {
        let origin = mdm_core::device_sso::origin(url)
            .ok_or("MDM_SSO_DEVICE_URL must be an https:// address without a path")?;
        if self
            .webauthn_rp
            .as_ref()
            .is_some_and(|rp| rp.origin == origin)
        {
            return Err("MDM_SSO_DEVICE_URL must differ from MDM_CONSOLE_URL".into());
        }
        self.sso_device_origin = Some(origin);
        Ok(self)
    }

    /// Enable signing with this key-encryption key.
    pub fn with_kek(mut self, kek: mdm_signer::Kek) -> Self {
        self.signer = Some(mdm_signer::Signer::new(self.pool.clone(), kek));
        self
    }

    /// The root CA hash devices pin (one-liners, QR codes, staging setup files): `MDM_CA_SHA256`
    /// when set, else the root that signed the server TLS CA, from the database
    /// (docs/design/key-setup-and-upgrade-wizards.md, "Server changes"). Read at each use: the
    /// callers are rare and the root may have been registered a moment ago.
    pub async fn ca_pin(&self) -> sqlx::Result<Option<String>> {
        if let Some(p) = self.install.as_ref().and_then(|i| i.ca_sha256.clone()) {
            return Ok(Some(p));
        }
        mdm_http::tls::root_pin(&self.pool, self.tenant_id).await
    }

    /// Enable `POST /api/v1/enrollment/one-liners`. Validated here, once.
    pub fn with_install(
        mut self,
        bootstrap_url: &str,
        server_url: &str,
        ca_sha256: Option<&str>,
    ) -> Result<Self, String> {
        mdm_core::install::install_commands(
            bootstrap_url,
            server_url,
            "check",
            ca_sha256,
            &mdm_core::install::render(&Default::default(), false),
        )?;
        self.install = Some(InstallConfig {
            bootstrap_url: bootstrap_url.trim_end_matches('/').to_string(),
            server_url: server_url.trim_end_matches('/').to_string(),
            ca_sha256: ca_sha256.map(str::to_string),
        });
        Ok(self)
    }
}

pub fn router(state: AppState) -> Router {
    use mdm_http::guard::{limit_login, limit_public};
    let console = state.console_dir.clone();
    let login = || middleware::from_fn(limit_login);
    let public = || middleware::from_fn(limit_public);
    let r = Router::new()
        .nest("/api/v1", v1(state.clone()))
        .route("/api/versions", get(versions).layer(public()))
        // Public sign-in endpoints (no admin token yet). Failed sign-ins are rate limited per
        // address and lead to a ban (PLAN.md, "Quiet answers to unrecognised traffic").
        .route("/api/v1/auth/oidc", get(oidc::status).layer(public()))
        .route("/api/v1/auth/oidc/login", get(oidc::login).layer(public()))
        .route(
            "/api/v1/auth/oidc/callback",
            get(oidc::callback).layer(login()),
        )
        // SAML 2.0 (docs/design/identity-sso-and-sign-in-security.md, "SAML 2.0"): the login
        // redirect, the identity provider's POST and MyDM's SP metadata are public.
        .route("/api/v1/auth/saml/login", get(saml::login).layer(public()))
        .route("/api/v1/saml/acs", post(saml::acs).layer(login()))
        .route("/api/v1/saml/metadata", get(saml::metadata).layer(public()))
        // The sign-in broker's page for devices (/s/<code>); wrong codes count as failed
        // sign-ins (docs/design/identity-sso-and-sign-in-security.md).
        .merge(signin_page::routes().route_layer(login()))
        // MyDM as an OpenID Connect provider for web apps (/sso/...), answering only while
        // `sso.mode` is `mydm`; failed sign-ins and client authentications count like console
        // sign-ins (docs/design/identity-sso-and-sign-in-security.md).
        .merge(sso::gated(state.clone()).route_layer(login()))
        .route("/api/v1/auth/logout", post(oidc::logout))
        // `mydmctl login --sso`: ask, and collect the session once a signed-in person approved.
        .route(
            "/api/v1/auth/command-line",
            post(cli_signin::start).layer(public()),
        )
        .route(
            "/api/v1/auth/command-line/token",
            post(cli_signin::collect).layer(login()),
        )
        .route("/api/v1/auth/login", post(accounts::login).layer(login()))
        .route(
            "/api/v1/auth/login/verify",
            post(accounts::verify).layer(login()),
        )
        // The first-run wizard (wizard.rs): public only while a new installation waits for it,
        // a bare 404 afterwards. Wrong setup codes count as failed sign-ins.
        .route("/api/v1/setup/wizard", get(wizard::status).layer(public()))
        .route("/api/v1/setup/wizard", post(wizard::apply).layer(login()))
        .route(
            "/api/v1/setup/wizard/code",
            post(wizard::check_code).layer(login()),
        )
        .route(
            "/api/v1/setup/wizard/internet",
            post(wizard::internet).layer(login()),
        )
        .route(
            "/api/v1/auth/branding",
            get(settings::branding).layer(public()),
        )
        // The API description: public routes only for callers without a valid credential, every
        // route for signed-in callers (owner, 5 Dec 2026).
        .route("/api/v1/openapi.json", get(openapi).layer(public()))
        .route("/healthz", get(|| async { "ok" }));
    // The web console is static files that call /api/v1 like any other client (PLAN.md, REST API).
    let r = match console {
        Some(dir) => {
            let index = dir.join("index.html");
            r.fallback_service(
                tower_http::services::ServeDir::new(dir)
                    .fallback(tower_http::services::ServeFile::new(index)),
            )
        }
        None => r.fallback(mdm_http::guard::unrecognised_fallback),
    };
    // The guards wrap the whole router as one service (`Router::layer` would wrap each route
    // inside axum's method routing, which adds `Allow` after them).
    Router::new()
        .fallback_service(r.with_state(state.clone()))
        .layer(middleware::from_fn(mdm_http::guard::hide_405))
        .layer(middleware::from_fn_with_state(state, shield))
}

/// Outermost layer: bans, the supervisor's internal key, diagnostics keys and strikes
/// (`mdm_http::guard::shield`), with this tenant's `protection.*` settings.
pub(crate) async fn shield(State(st): State<AppState>, req: Request, next: Next) -> Response {
    let p = match st.settings.get(&st.pool, st.tenant_id).await {
        Ok(v) => mdm_http::guard::Protection::from_settings(&v),
        Err(e) => {
            tracing::warn!(error = %e, "reading the protection settings failed; using defaults");
            mdm_http::guard::Protection::default()
        }
    };
    mdm_http::guard::shield(st.shield.clone(), p, req, next).await
}

async fn versions() -> Json<VersionsResponse> {
    Json(versions_response("/api", ADMIN_API_VERSIONS, &[]))
}

fn v1(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/enrollment/one-liners", post(handlers::create_one_liners))
        .route(
            "/device-groups",
            get(handlers::list_groups).post(handlers::create_group),
        )
        .route("/device-groups/{id}", delete(handlers::delete_group))
        // Sites and their edges (docs/design/network-edge-and-staging-sites.md).
        .route("/sites", get(sites::list).post(sites::create))
        .route("/sites/{id}", patch(sites::update).delete(sites::delete))
        .route("/sites/{id}/edges", post(sites::add_edge))
        .route("/edges/{id}", delete(sites::revoke))
        .route("/edges/{id}/join-token", post(sites::new_join_token))
        // Paired remote staging machines (phase 2 of the same design).
        .route(
            "/staging-machines",
            get(staging_machines::list).post(staging_machines::create),
        )
        .route("/staging-machines/{id}", delete(staging_machines::revoke))
        .route(
            "/staging-machines/{id}/keys/{kid}",
            delete(staging_machines::revoke_key),
        )
        .route(
            "/staging-machines/{id}/join-token",
            post(staging_machines::new_join_token),
        )
        .route(
            "/staging-machines/{id}/join",
            post(staging_machines::offline_join),
        )
        .route(
            "/staging-machines/{id}/work",
            post(staging_machines::export_work),
        )
        .route(
            "/staging-machines/{id}/results",
            post(staging_machines::import_results).layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/staging-machines/{id}/bundles",
            get(staging_machines::list_bundles),
        )
        .route(
            "/staging-machines/{id}/results/uploads",
            get(staging_machines::list_uploads).post(staging_machines::start_upload),
        )
        .route(
            "/staging-machines/{id}/results/uploads/{upload}",
            get(staging_machines::get_upload).delete(staging_machines::discard_upload),
        )
        .route(
            "/staging-machines/{id}/results/uploads/{upload}/parts/{n}",
            put(staging_machines::put_part).layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/staging-machines/{id}/results/uploads/{upload}/complete",
            post(staging_machines::complete_upload),
        )
        .route(
            "/enrollment-tokens",
            get(handlers::list_tokens).post(handlers::create_token),
        )
        .route("/enrollment-tokens/{id}", delete(handlers::revoke_token))
        .route("/devices", get(handlers::list_devices))
        .route(
            "/devices/{id}",
            get(handlers::get_device).patch(handlers::patch_device),
        )
        .route("/end-users", get(end_users::list).post(end_users::create))
        .route("/end-users/import", post(end_users::import))
        .route("/end-users/{id}/user-groups", get(user_groups::of_user))
        .route(
            "/user-groups",
            get(user_groups::list).post(user_groups::create),
        )
        .route(
            "/user-groups/{id}",
            get(user_groups::get)
                .patch(user_groups::patch)
                .delete(user_groups::delete),
        )
        .route("/user-groups/{id}/members", put(user_groups::put_members))
        .route("/user-groups/{id}/mappings", put(user_groups::put_mappings))
        .route(
            "/user-groups/{id}/policies",
            get(user_groups::get_policies).put(user_groups::put_policies),
        )
        .route(
            "/user-groups/{id}/effective-policy",
            get(user_groups::effective),
        )
        .route("/identity-groups", get(user_groups::identity_groups))
        .route(
            "/directory-groups/check",
            get(directory_groups::get).post(directory_groups::start),
        )
        .route(
            "/end-users/{id}/password",
            get(end_users::password_state)
                .post(end_users::set_password)
                .delete(end_users::clear_password),
        )
        .route("/devices/{id}/user-signin", get(end_users::device_signin))
        .route("/end-users/{id}/signin-factors", get(signin_factors::list))
        .route("/signin-tokens", get(signin_tokens::list))
        .route("/signin-tokens/import", post(signin_tokens::import))
        .route("/signin-tokens/{id}/assign", post(signin_tokens::assign))
        .route(
            "/signin-tokens/{id}/unassign",
            post(signin_tokens::unassign),
        )
        .route("/signin-tokens/{id}/retire", post(signin_tokens::retire))
        .route(
            "/devices/{id}/password-resets",
            get(password_resets::list).post(password_resets::create),
        )
        .route(
            "/devices/{id}/password-resets/{rid}/approve",
            post(password_resets::approve),
        )
        .route(
            "/devices/{id}/password-resets/{rid}/deny",
            post(password_resets::deny),
        )
        .route(
            "/devices/{id}/signin-factors",
            get(signin_factors::device_list),
        )
        .route(
            "/devices/{id}/signin-factors/reset",
            post(signin_factors::device_reset),
        )
        .route(
            "/end-users/{id}/signin-factors/reset",
            post(signin_factors::reset),
        )
        // Settings sync (docs/design/user-settings-sync.md).
        .route("/user-sync", get(user_sync::list))
        .route(
            "/user-sync/apps",
            get(user_sync_apps::list).post(user_sync_apps::upload),
        )
        .route(
            "/user-sync/apps/{id}",
            get(user_sync_apps::get).delete(user_sync_apps::remove),
        )
        .route(
            "/end-users/{id}/user-sync",
            get(user_sync::get_user).delete(user_sync::reset),
        )
        .route(
            "/end-users/{id}/user-sync/limit",
            put(user_sync::set_user_limit),
        )
        .route(
            "/end-users/{id}/user-sync/link-codes",
            post(user_sync::link_code),
        )
        .route(
            "/device-groups/{id}/pacing",
            get(pacing::get_group).put(pacing::put_group),
        )
        .route(
            "/device-groups/{id}/user-sync/limit",
            put(user_sync::set_group_limit),
        )
        .route(
            "/devices/{id}/user-sync/links",
            get(user_sync::device_links)
                .post(user_sync::add_link)
                .delete(user_sync::remove_link),
        )
        .route(
            "/end-users/{id}",
            get(end_users::get)
                .patch(end_users::patch)
                .delete(end_users::delete),
        )
        .route("/devices/{id}/inventory", get(handlers::get_inventory))
        .route(
            "/devices/{id}/inventory/changes",
            get(handlers::list_changes),
        )
        .route("/devices/{id}/apps", get(handlers::list_apps))
        .route("/devices/{id}/hardware", get(handlers::list_hardware))
        .route("/devices/{id}/timeline", get(handlers::timeline))
        .route("/inventory/changes", get(handlers::fleet_changes))
        .route(
            "/devices/{id}/reconnect",
            get(reconnect::get)
                .post(reconnect::allow)
                .delete(reconnect::withdraw),
        )
        // Replace device (docs/contracts/v1.md §43).
        .route("/devices/{id}/erase", get(erase::view))
        .route("/devices/{id}/replace", post(replace::create))
        .route("/devices/{id}/replace/preview", get(replace::preview))
        .route(
            "/waiting-devices",
            get(waiting_devices::list).post(waiting_devices::create),
        )
        .route("/naming-rules", get(naming::list).put(naming::save))
        .route("/naming-rules/{id}/apply", post(naming::apply))
        .route("/naming-rules/example", post(naming::example))
        .route("/naming-rules/preview", post(naming::preview))
        .route("/waiting-devices/{id}", delete(waiting_devices::remove))
        .route(
            "/waiting-devices/{id}/code",
            post(waiting_devices::new_code),
        )
        .route("/replacements", get(replace::list))
        .route("/replacements/{id}", axum::routing::delete(replace::cancel))
        .route("/replacements/{id}/approve", post(replace::approve))
        .route("/replacements/{id}/deny", post(replace::deny))
        .route("/replacements/{id}/start", post(replace::start))
        // Location and lost mode (docs/contracts/v1.md §42).
        .route("/devices/{id}/locations", get(locations::for_device))
        .route(
            "/devices/{id}/network-reports",
            get(server_access::device_network_reports),
        )
        .route("/devices/{id}/locate", post(locations::locate))
        .route(
            "/devices/{id}/lost-mode",
            post(locations::start_lost_mode).delete(locations::stop_lost_mode),
        )
        .route("/locations/latest", get(locations::latest))
        // Ransomware protection (docs/contracts/v1.md §47).
        .route("/ransomware/incidents", get(ransomware::list))
        .route(
            "/devices/{id}/ransomware/incidents/{incident_id}/resolve",
            post(ransomware::resolve),
        )
        .route(
            "/devices/{id}/ransomware/incidents/{incident_id}/reopen",
            post(ransomware::reopen),
        )
        .route("/devices/{id}/ransomware/actions", post(ransomware::act))
        .route(
            "/location-sites",
            get(locations::list_sites).post(locations::create_site),
        )
        .route(
            "/location-sites/{id}",
            patch(locations::update_site).delete(locations::delete_site),
        )
        .route(
            "/devices/{id}/commands",
            get(policy::list_commands).post(policy::create_command),
        )
        .route("/devices/{id}/reports", get(policy::list_reports))
        .route(
            "/devices/{id}/effective-policy",
            get(effective::device_effective),
        )
        .route(
            "/devices/{id}/install-plan",
            get(effective::device_install_plan),
        )
        .route("/devices/{id}/readiness", get(readiness::device_readiness))
        .route("/devices/{id}/setup", post(device_setup::approve))
        .route("/devices/{id}/driver-cleanup", post(driver_cleanup::remove))
        .route("/devices/{id}/helm-apps", get(helm_apps::list))
        .route(
            "/devices/{id}/container-images",
            get(container_images::list),
        )
        .route("/devices/{id}/helm-apps/manage", post(helm_apps::manage))
        .route(
            "/devices/{id}/container-images/manage",
            post(container_images::manage),
        )
        .route("/devices/{id}/rename", post(device_names::rename))
        .route("/devices/{id}/unlock-codes", post(policy::unlock_code))
        .route("/devices/{id}/credentials", get(vault::list))
        .route("/recovery-keys", get(vault::find_keys))
        .route(
            "/devices/{id}/credentials/{account}/view",
            post(vault::view),
        )
        .route(
            "/devices/{id}/credentials/{account}/rotate",
            post(vault::rotate),
        )
        .route(
            "/devices/{id}/credentials/{account}/checkin",
            post(vault::checkin),
        )
        .route(
            "/devices/{id}/credentials/{account}/requests",
            post(vault::request_view),
        )
        .route("/scripts", get(scripts::list).post(scripts::create))
        .route("/scripts/pending-approvals", get(scripts::pending))
        .route("/scripts/runs", get(scripts::runs))
        .route("/scripts/runs/{run_id}", get(scripts::get_run))
        .route("/scripts/runs/{run_id}/cancel", post(scripts::cancel_run))
        .route(
            "/scripts/{id}",
            get(scripts::get)
                .patch(scripts::patch)
                .delete(scripts::archive),
        )
        .route("/scripts/{id}/versions", post(scripts::add_version))
        .route(
            "/scripts/{id}/versions/{version}",
            get(scripts::get_version),
        )
        .route(
            "/scripts/{id}/versions/{version}/approve",
            post(scripts::approve),
        )
        .route(
            "/scripts/{id}/versions/{version}/reject",
            post(scripts::reject),
        )
        .route("/scripts/{id}/run", post(scripts::run))
        .route("/devices/{id}/run-command", post(scripts::device_command))
        .route(
            "/device-groups/{id}/run-command",
            post(scripts::group_command),
        )
        .route("/admin-access", get(admin_access::list))
        .route("/admin-access/{rid}/approve", post(admin_access::approve))
        .route("/admin-access/{rid}/deny", post(admin_access::deny))
        .route("/admin-access/{rid}/revoke", post(admin_access::revoke))
        .route("/devices/{id}/admin-access", post(admin_access::grant))
        // App control: allow and block lists, training, events, requests.
        .route(
            "/app-lists",
            get(app_control::list_lists).post(app_control::create_list),
        )
        .route(
            "/app-lists/{id}",
            get(app_control::get_list)
                .patch(app_control::edit_list)
                .delete(app_control::delete_list),
        )
        .route("/app-lists/{id}/entries", post(app_control::add_entry))
        .route(
            "/app-lists/{id}/entries/{eid}",
            axum::routing::patch(app_control::edit_entry).delete(app_control::remove_entry),
        )
        .route(
            "/app-lists/{id}/entries/{eid}/link",
            post(app_control::link_entry),
        )
        .route(
            "/app-lists/{id}/entries/{eid}/feed",
            post(app_control::feed_link),
        )
        .route("/app-lists/{id}/publish", post(app_control::publish))
        .route(
            "/app-lists/{id}/versions/{version}",
            get(app_control::get_version),
        )
        .route("/app-lists/{id}/rules", post(app_control::add_rule))
        .route(
            "/app-lists/{id}/rules/{rid}",
            axum::routing::delete(app_control::remove_rule),
        )
        .route("/app-lists/{id}/decisions", post(app_control::decide))
        .route(
            "/app-lists/{id}/files",
            get(allowed_files::list).post(allowed_files::decide),
        )
        .route("/app-lists/{id}/learnt", get(trace_learning::list))
        .route("/app-lists/{id}/learnt/{vid}", post(trace_learning::decide))
        .route(
            "/app-lists/{id}/auto-approve",
            post(app_control::auto_approve_now),
        )
        .route("/app-control/catalog", get(app_control::catalog))
        .route("/app-control/suggest", get(app_control::suggestions))
        .route("/app-control/replay", get(app_control::replay))
        .route("/app-control/quiet", get(app_control::quiet))
        .route("/app-control/events", get(app_control::events))
        .route("/app-control/training", get(app_control::training_runs))
        .route("/app-control/requests", get(app_control::requests))
        .route("/removal-requests", get(removal_requests::list))
        .route(
            "/removal-requests/{id}/approve",
            post(removal_requests::approve),
        )
        .route(
            "/removal-requests/{id}/decline",
            post(removal_requests::decline),
        )
        .route(
            "/removal-requests/{id}/cancel",
            post(removal_requests::cancel),
        )
        .route("/store-requests", get(store_requests::list))
        .route(
            "/store-requests/{id}/approve",
            post(store_requests::approve),
        )
        .route("/store-requests/{id}/deny", post(store_requests::deny))
        .route(
            "/app-control/requests/{rid}/approve",
            post(app_control::approve_request),
        )
        .route(
            "/app-control/requests/{rid}/deny",
            post(app_control::deny_request),
        )
        // USB control on Windows and Linux (contract §59).
        .route("/ports", get(ports::list))
        .route("/ports/groups", get(ports::groups))
        .route("/ports/devices", get(ports::holders))
        .route("/ports/review", post(ports::review))
        .route("/ports/suggestions", get(ports::suggestions))
        .route("/devices/{id}/ports", get(ports::device))
        .route("/usb/events", get(usb_control::events))
        .route("/usb/models", get(usb_control::models))
        .route("/usb/requests", get(usb_control::requests))
        .route(
            "/usb/requests/{rid}/approve",
            post(usb_control::approve_request),
        )
        .route("/usb/requests/{rid}/deny", post(usb_control::deny_request))
        .route("/devices/{id}/usb/allow", post(usb_control::allow))
        .route("/devices/{id}/usb/suspend", post(usb_control::suspend))
        .route("/devices/{id}/app-control", get(app_control::device_view))
        .route(
            "/devices/{id}/app-control/training",
            post(app_control::start_training).delete(app_control::stop_training),
        )
        .route(
            "/devices/{id}/app-control/suspend",
            post(app_control::suspend),
        )
        .route("/credential-requests", get(vault::list_requests))
        .route("/credential-requests/{rid}/approve", post(vault::approve))
        .route("/credential-requests/{rid}/deny", post(vault::deny))
        .route("/me/step-up", post(accounts::start_step_up))
        .route("/web-apps", get(web_apps::list).post(web_apps::create))
        // Single sign-on for web apps (MyDM as an identity provider).
        .route("/sso/status", get(sso::admin::status))
        .route("/sso/templates", get(sso::admin::list_templates))
        .route(
            "/sso/apps",
            get(sso::admin::list_apps).post(sso::admin::create_app),
        )
        .route(
            "/sso/apps/{id}",
            get(sso::admin::get_app)
                .put(sso::admin::update_app)
                .delete(sso::admin::delete_app),
        )
        .route("/sso/apps/{id}/secrets", post(sso::admin::add_secret))
        .route(
            "/sso/apps/{id}/secrets/{secret}",
            delete(sso::admin::revoke_secret),
        )
        .route(
            "/sso/apps/{id}/revoke-tokens",
            post(sso::admin::revoke_tokens),
        )
        .route("/sso/sessions", get(sso::admin::sessions))
        .route("/sso/sessions/{id}", delete(sso::admin::end_session))
        .route(
            "/end-users/{id}/sso/signout",
            post(sso::admin::signout_person),
        )
        .route("/sso/keys", get(sso::admin::list_keys))
        .route("/sso/keys/{key}/next", post(sso::admin::key_next))
        .route("/sso/keys/{key}/emergency", post(sso::admin::key_emergency))
        .route("/sso/keys/{key}/activate", post(sso::admin::key_activate))
        .route("/sso/keys/{key}/retire", post(sso::admin::key_retire))
        .route(
            "/web-apps/{id}",
            get(web_apps::get)
                .patch(web_apps::update)
                .delete(web_apps::delete),
        )
        .route("/web-apps/{id}/icon", post(web_apps::upload_icon))
        .route("/web-apps/{id}/icon/detect", post(web_app_detect::detect))
        .route("/web-apps/{id}/manifest", get(web_apps::manifest))
        .route(
            "/policies",
            get(policy::list_policies).post(policy::create_policy),
        )
        .route(
            "/policies/{id}",
            get(policy::get_policy)
                .patch(policy::update_policy)
                .delete(policy::delete_policy),
        )
        .route("/policies/{id}/versions", post(policy::publish_version))
        .route("/policies/{id}/unpublished", get(unpublished::get))
        .route(
            "/policies/{id}/draft",
            get(policy_drafts::get)
                .put(policy_drafts::save)
                .delete(policy_drafts::discard),
        )
        .route("/policies/{id}/draft/publish", post(policy_drafts::publish))
        .route(
            "/policies/{id}/all-groups",
            get(all_groups::get)
                .put(all_groups::set)
                .delete(all_groups::remove),
        )
        .route(
            "/policies/{id}/setting-history",
            get(effective::setting_history),
        )
        .route(
            "/policies/{id}/dependencies",
            get(stacks::policy_dependencies),
        )
        .route(
            "/policies/{id}/refresh-dependents",
            post(stacks::refresh_policy),
        )
        .route("/policy-stacks/resolve", post(stacks::preview))
        .route(
            "/policies/{id}/versions/{version}",
            get(policy::get_version),
        )
        .route(
            "/device-groups/{id}/policies",
            get(policy::get_group_policies).put(policy::put_group_policies),
        )
        .route(
            "/device-groups/{id}/effective-policy",
            get(effective::group_effective),
        )
        .route("/key-setup", get(key_setup::get_state))
        .route("/key-encryption", get(kek_rewrap::get_state))
        .route("/upgrade", get(upgrade::get_state))
        .route("/upgrade/acknowledge", post(upgrade::acknowledge))
        .route(
            "/upgrade/company-admin",
            get(company_admin::review).post(company_admin::publish),
        )
        .route(
            "/upgrade/company-admin/not-now",
            post(company_admin::not_now),
        )
        .route("/key-requests", get(key_approval::requests))
        .route("/key-requests/{id}/approve", post(key_approval::approve))
        .route("/key-requests/{id}/deny", post(key_approval::deny))
        .route("/keys", get(policy::list_keys).post(policy::create_key))
        .route("/keys/unsigned", get(resign::unsigned))
        .route("/keys/{kid}/activate", post(policy::activate_key))
        .route("/keys/{kid}/retire", post(policy::retire_key))
        .route("/keys/{kid}/revoke", post(policy::revoke_key))
        .route(
            "/key-manifests",
            get(policy::latest_manifest).post(policy::publish_manifest),
        )
        .route("/key-manifests/draft", get(policy::draft_manifest))
        .route("/key-manifests/trust-roots", post(policy::add_trust_root))
        .route(
            "/key-manifests/offline-keys",
            post(releases::add_offline_key),
        )
        .route(
            "/key-manifests/publisher-keys",
            post(releases::add_publisher_keys),
        )
        .route(
            "/agent-releases/signed",
            get(releases::list_signed_releases).post(releases::add_signed_release),
        )
        .route(
            "/content",
            get(apps::list_content)
                .post(apps::upload_content)
                .layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/content/images",
            post(branding::upload_image).layer(DefaultBodyLimit::max(branding::MAX_IMAGE + 1024)),
        )
        .route("/content/images/{sha256}", get(branding::get_image))
        .route("/store-icons", get(branding::store_icon_sets))
        .route("/store-icons/{set}/{kind}", get(branding::store_icon))
        .route("/store-icons/packs/{set}", get(branding::store_icon_pack))
        .route("/content/pass-through", get(pass_through::status))
        .route("/content/{sha256}/store", post(pass_through::store))
        .route("/content/{sha256}/sign", post(codesign::sign_existing))
        .route("/apps", get(apps::list_apps))
        // Several apps at once, from the ticked rows of the catalogue.
        .route("/apps/add-to-policy", post(app_bulk::add))
        .route("/apps/remove-from-policies", post(app_bulk::remove))
        .route("/apps/approval-rule", post(app_bulk::approval_rule))
        .route("/apps/urgent", post(app_bulk::urgent))
        .route(
            "/app-feeds",
            get(app_updates::list_feeds).post(app_updates::create_feed),
        )
        .route(
            "/app-feeds/{id}",
            axum::routing::patch(app_updates::update_feed),
        )
        .route(
            "/app-feeds/{id}/packages",
            get(app_discovery::feed_packages),
        )
        .route("/app-feeds/{id}/refresh", post(app_discovery::refresh_feed))
        .route("/feed-packages", get(app_discovery::all_feed_packages))
        .route("/app-feeds/presets", get(app_discovery::feed_presets))
        .route(
            "/app-feeds/order",
            axum::routing::put(feed_order::set_order),
        )
        .route("/app-updates/suggest", get(app_discovery::suggest))
        .route(
            "/app-updates/sources",
            get(app_updates::list_sources).post(app_updates::create_source),
        )
        .route(
            "/app-updates/sources/{id}",
            get(app_updates::get_source)
                .patch(app_updates::update_source)
                .delete(app_updates::untrack_source),
        )
        .route(
            "/app-updates/sources/{id}/releases",
            post(app_discovery::request_releases),
        )
        .route(
            "/app-updates/sources/{id}/dependencies",
            get(app_dependencies::get),
        )
        .route(
            "/app-updates/sources/{id}/dependencies/track",
            post(app_dependencies::track),
        )
        .route(
            "/app-updates/sources/{id}/versions/{version}/approve",
            post(app_updates::approve),
        )
        .route(
            "/app-updates/sources/{id}/versions/{version}/packages",
            post(app_dependencies::rework_packages),
        )
        .route(
            "/app-updates/sources/{id}/versions/{version}/reject",
            post(app_updates::reject),
        )
        .route(
            "/app-updates/sources/{id}/rules/{group_id}",
            axum::routing::put(app_updates::put_rule).delete(app_updates::delete_rule),
        )
        .route(
            "/app-updates/sources/{id}/rollout",
            post(app_updates::rollout_now),
        )
        .route(
            "/app-updates/sources/{id}/versions/{version}/urgent",
            post(app_updates::urgent),
        )
        .route(
            "/app-updates/sources/{id}/versions/{version}/scans",
            get(app_updates::version_scans),
        )
        .route("/app-updates/run", post(app_updates::run_now))
        .route("/app-updates/outdated", get(app_updates::outdated))
        .route("/app-updates/update", post(app_updates::update_many))
        .route("/app-updates/sources/{id}/pause", post(app_updates::pause))
        .route(
            "/app-updates/sources/{id}/resume",
            post(app_updates::resume),
        )
        .route(
            "/app-updates/sources/{id}/versions/{version}/rollback",
            post(app_updates::rollback),
        )
        .route("/app-updates/versions", get(app_updates::list_versions))
        .route("/app-updates/versions/rescan", post(app_updates::rescan))
        .route(
            "/update-approvals",
            get(update_approvals::list).post(update_approvals::put),
        )
        .route("/update-approvals/{id}", delete(update_approvals::revoke))
        .route("/backups", get(backups::list))
        .route("/backups/run", post(backups::run_now))
        .route("/cleanup", get(cleanup::runs))
        .route("/cleanup/preview", get(cleanup::preview))
        .route("/cleanup/run", post(cleanup::run_now))
        .route("/ingest", get(ingest::get))
        .route("/ingest/{id}/retry", post(ingest::retry))
        .route("/storage", get(storage::get))
        .route("/storage/devices", get(storage::devices))
        .route("/storage/check", post(storage::check_now))
        .route("/syslog", get(syslog::get))
        .route("/syslog/test", post(syslog::test))
        .route("/syslog/resend", post(syslog::resend))
        .route("/firmware", get(firmware::list))
        .route("/firmware/approve", post(firmware::approve))
        .route("/firmware/files", post(firmware::add_file))
        .route("/firmware/{release_id}", get(firmware::get))
        .route("/drivers", get(drivers::list))
        .route("/drivers/lookups", get(drivers::lookups))
        .route("/drivers/packages", get(driver_packages::list))
        .route("/drivers/packages/approve", post(driver_packages::approve))
        .route(
            "/drivers/packages/links",
            get(driver_packages::links).post(driver_packages::add_link),
        )
        .route(
            "/drivers/packages/links/{id}",
            delete(driver_packages::remove_link),
        )
        .route("/drivers/manual", post(drivers::manual))
        .route("/drivers/inspect", post(drivers::inspect))
        .route(
            "/drivers/blocks",
            get(drivers::blocks).post(drivers::add_block),
        )
        .route("/drivers/blocks/{id}", delete(drivers::remove_block))
        .route(
            "/drivers/{update_id}",
            get(drivers::get).delete(drivers::remove),
        )
        .route("/drivers/{update_id}/approve", post(drivers::approve))
        .route("/os-updates", get(os_updates::list))
        .route("/os-updates/import", post(os_updates::import))
        .route("/os-updates/catalogs", get(os_updates::catalogs))
        .route(
            "/os-updates/catalog-sync",
            get(os_catalog::get).post(os_catalog::start),
        )
        .route(
            "/os-updates/file-downloads",
            get(os_update_files::get).post(os_update_files::retry),
        )
        .route(
            "/os-updates/catalog-policies",
            get(catalog_policies::list).post(catalog_policies::move_now),
        )
        .route("/os-updates/products", get(os_updates::products))
        .route("/os-updates/files", post(os_updates::set_file))
        .route("/os-updates/{update_id}", get(os_updates::get))
        .route(
            "/approval-rules",
            get(update_approvals::list_rules).post(update_approvals::create_rule),
        )
        .route(
            "/approval-rules/{id}",
            axum::routing::put(update_approvals::update_rule).delete(update_approvals::delete_rule),
        )
        .route(
            "/app-updates/versions/decide",
            post(app_updates::decide_many),
        )
        .route(
            "/apps/android",
            post(apps::upload_android_app).layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/apps/desktop",
            post(apps::upload_desktop_package).layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/app-downloads",
            get(app_downloads::list).post(app_downloads::queue),
        )
        .route("/app-downloads/{id}", get(app_downloads::get))
        .route("/app-downloads/{id}/cancel", post(app_downloads::cancel))
        .route("/app-downloads/{id}/add", post(app_downloads::add))
        .route(
            "/apps/archive",
            post(archive_apps::upload).layer(DefaultBodyLimit::disable()),
        )
        .route("/apps/play", get(play::list).post(play::add))
        .route("/apps/{id}", get(apps::get_app).patch(apps::edit_app))
        .route("/apps/{id}/icon", get(apps::app_icon))
        .route("/package-jobs", get(package_jobs::list))
        .route("/package-jobs/{package}", get(package_jobs::one))
        .route("/package-jobs/{package}/run", post(package_jobs::run))
        .route("/apps/{id}/outcomes", get(app_outcomes::show))
        .route("/apps/{id}/provenance", get(provenance::app))
        .route("/apps/{id}/provenance/paths", get(app_paths::list))
        .route(
            "/apps/{id}/provenance/paths/{key}/devices",
            get(app_paths::devices),
        )
        .route("/apps/{id}/usual-origin", get(provenance::usual_origin))
        .route("/apps/{id}/files", get(allowed_files::app))
        .route(
            "/apps/{id}/elevation-programs",
            get(app_elevation::programs),
        )
        .route("/devices/{id}/app-provenance", get(provenance::device))
        .route("/apps/{id}/family", put(app_family::set))
        .route("/app-updates/matches", get(app_family::matches))
        .route("/apps/{id}/add-to-policy", post(apps::add_to_policy))
        .route(
            "/apps/{id}/waiting-policies/{policy_id}",
            delete(apps::cancel_waiting),
        )
        .route(
            "/apps/{id}/block",
            post(app_block::block_app).delete(app_block::unblock_app),
        )
        .route(
            "/apps/{id}/force-install",
            get(app_force::show).post(app_force::force_install),
        )
        .route("/apps/{id}/force-install/end", post(app_force::end_force))
        .route(
            "/apps/{id}/approve",
            post(app_approve::approve_app).delete(app_approve::unapprove_app),
        )
        .route("/games", get(games::list))
        .route("/games/devices", get(games::devices))
        .route("/installed-apps", get(apps::installed_apps))
        .route("/installed-apps/devices", get(apps::installed_app_devices))
        .route("/installed-apps/icon", get(app_icons::installed_app_icon))
        .route(
            "/installed-apps/catalog",
            post(apps::add_installed_to_catalog),
        )
        .route(
            "/compliance/import",
            post(compliance::import).layer(DefaultBodyLimit::max(compliance::MAX_IMPORT_BODY)),
        )
        .route("/dashboard", get(dashboard::get))
        .route("/commands/failed", get(dashboard::commands_failed))
        .route("/compliance/summary", get(compliance::summary))
        .route("/compliance/trend", get(compliance_trend::get))
        .route("/compliance/results", get(compliance::results))
        .route("/compliance/history", get(compliance::history))
        .route("/compliance/failing-rules", get(compliance::failing_rules))
        .route(
            "/compliance/failing-rules/devices",
            get(compliance::failing_devices),
        )
        .route(
            "/compliance/baselines/import",
            post(baselines::import).layer(DefaultBodyLimit::max(baselines::MAX_IMPORT_BODY)),
        )
        .route("/compliance/frameworks", get(baselines::frameworks))
        .route("/compliance/evidence", post(evidence::create))
        .route("/compliance/actions", get(compliance_actions::list))
        .route("/compliance/actions/run", post(compliance_actions::run_now))
        .route(
            "/device-groups/{id}/compliance-actions",
            get(compliance_actions::get_plan)
                .put(compliance_actions::put_plan)
                .delete(compliance_actions::delete_plan),
        )
        .route(
            "/devices/{id}/quarantine",
            post(compliance_actions::quarantine).delete(compliance_actions::release),
        )
        .route("/nac/lookup", get(compliance_actions::lookup))
        .route("/nac/quarantined", get(compliance_actions::quarantined))
        .route(
            "/compliance/frameworks/{framework}",
            get(baselines::framework),
        )
        .route(
            "/installed-apps/links",
            get(app_discovery::list_links)
                .post(app_discovery::create_link)
                .delete(app_discovery::delete_link),
        )
        .route(
            "/app-updates/blocklist",
            get(app_discovery::list_blocks).post(app_discovery::add_block),
        )
        .route(
            "/app-updates/blocklist/{id}",
            delete(app_discovery::remove_block),
        )
        .route("/app-updates/sources/import", post(app_discovery::import))
        .route(
            "/app-updates/follow-approval",
            post(app_updates::follow_approval),
        )
        // Application templates: free apps by category, applied to a group.
        .route(
            "/app-templates",
            get(app_templates::list).post(own_app_templates::create),
        )
        .route("/app-templates/draft", post(own_app_templates::draft))
        .route("/app-templates/import", post(own_app_templates::import))
        .route(
            "/app-templates/{id}",
            get(app_templates::get)
                .put(own_app_templates::update)
                .delete(own_app_templates::delete),
        )
        .route("/app-templates/{id}/groups", get(own_app_templates::groups))
        .route("/app-templates/{id}/apply", post(app_templates::apply))
        .route(
            "/device-groups/{id}/app-templates",
            get(app_templates::group_items),
        )
        .route(
            "/app-updates/sources/{id}/add-to-policy",
            post(app_discovery::add_to_policy),
        )
        .route("/installed-apps/matches", post(installed_match::matches))
        .route(
            "/installed-apps/remove",
            post(app_removal::remove_installed),
        )
        .route("/removal-tools", get(removal_tools::list))
        .route("/removal-tools/{tool}", put(removal_tools::give))
        .route(
            "/installed-apps/lookups",
            post(app_discovery::request_lookup),
        )
        .route(
            "/installed-apps/lookups/{id}",
            get(app_discovery::get_lookup).delete(app_discovery::cancel_lookup),
        )
        .route("/services", get(services::fleet))
        .route("/services/{name}/devices", get(services::devices))
        .route("/service-catalog", get(services::catalog))
        .route("/security-tools", get(security_tools::overview))
        .route("/security-tools/devices", get(security_tools::devices))
        .route("/security-tools/gaps", get(security_tools::gaps))
        .route("/deployments", get(deployments::list))
        .route(
            "/deployments/{kind}/{item}/promote",
            post(deployments::promote),
        )
        .route(
            "/deployments/{kind}/{item}/rollout-now",
            post(deployments::rollout_now),
        )
        .route("/agent-updates", get(agent_updates::overview))
        .route("/agent-updates/groups/{id}", put(agent_updates::put_group))
        .route("/agent-updates/now", post(agent_updates::update_now))
        .route(
            "/agent-updates/releases/{version}/halt",
            post(agent_updates::halt),
        )
        .route(
            "/agent-updates/releases/{version}/resume",
            post(agent_updates::resume),
        )
        .route(
            "/agent-updates/releases/{version}/promote",
            post(agent_updates::promote),
        )
        .route(
            "/agent-updates/releases/{version}/rollout-now",
            post(agent_updates::rollout_now),
        )
        .route("/agent-source/refresh", post(agent_updates::refresh_source))
        .route(
            "/agent-source/bundle",
            post(agent_updates::upload_bundle).layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/agent-source/packages/{sha256}/fetch",
            post(agent_updates::fetch_package),
        )
        .route(
            "/server-update",
            get(agent_updates::server_update).post(agent_updates::approve_server_update),
        )
        .route(
            "/server-update/{id}/cancel",
            post(agent_updates::cancel_server_update),
        )
        .route("/server-update/plan", get(agent_updates::plan))
        .route("/server-update/{id}/report", post(agent_updates::report))
        .route("/agent-releases", get(apps::list_releases))
        .route(
            "/agent-releases/android",
            post(apps::upload_android_release).layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/agent-releases/desktop",
            post(apps::upload_desktop_release).layer(DefaultBodyLimit::disable()),
        )
        .route("/enrollment/android-qr", post(apps::android_qr))
        .route("/enrollment/android-byod", post(apps::android_byod))
        .route("/setting-types", get(policy::list_setting_types))
        .route("/setting-types/support", get(setting_support::support))
        .route("/certificates/inspect", post(cert_names::inspect))
        .route("/readiness", post(readiness::readiness))
        .route("/policy-templates", get(policy::list_policy_templates))
        .route("/policy-templates/{id}", get(policy::get_policy_template))
        .route(
            "/policy-templates/{id}/dependencies",
            get(stacks::template_dependencies),
        )
        .route(
            "/policy-templates/{id}/refresh-dependents",
            post(stacks::refresh_template),
        )
        .route("/boot/image-presets", get(boot::list_image_presets))
        .route(
            "/boot/downloads",
            get(boot::list_downloads).post(boot::queue_download),
        )
        .route(
            "/boot/folder",
            get(boot_folder::list).post(boot_folder::add),
        )
        .route(
            "/boot/images",
            get(boot::list_images).post(boot::create_image),
        )
        .route(
            "/boot/images/{id}",
            delete(boot::retire_image).patch(boot::update_image),
        )
        .route(
            "/boot/profiles",
            get(boot::list_profiles).post(boot::create_profile),
        )
        .route("/boot/managed-admin", get(boot::managed_admin))
        .route(
            "/boot/profiles/{id}",
            put(boot::update_profile).delete(boot::retire_profile),
        )
        .route(
            "/boot/hosts",
            get(boot::list_hosts).post(boot::register_host),
        )
        .route("/boot/hosts/assign", post(boot::assign_profile))
        .route("/boot/hosts/import", post(boot_import::import))
        .route(
            "/boot/hosts/{id}",
            put(boot::update_host).delete(boot::delete_host),
        )
        .route("/boot/pairings", get(boot::list_pairings))
        .route("/boot/pairings/{id}/approve", post(boot::approve_pairing))
        .route("/boot/pairings/{id}/reject", post(boot::reject_pairing))
        .route("/boot/codes", get(boot::list_codes).post(boot::create_code))
        .route("/boot/codes/{id}", delete(boot::revoke_code))
        .route("/boot/sessions", get(boot::list_sessions))
        .route("/boot/sessions/{id}", get(boot::get_session))
        .route("/boot/sessions/{id}/cancel", post(boot::cancel_session))
        .route(
            "/devices/{id}/reinstall",
            get(boot::reinstall_view)
                .post(boot::arm_reinstall)
                .delete(boot::disarm_reinstall),
        )
        .route("/admx", get(admx::list_templates))
        .route(
            "/admx/{file}",
            axum::routing::put(admx::put_template)
                .delete(admx::delete_template)
                .layer(DefaultBodyLimit::max(32 << 20)),
        )
        .route("/admx/policies", get(admx::search))
        .route("/admx/policies/{id}", get(admx::policy))
        .route("/admx/categories", get(admx::categories))
        .route("/admx/resolve", post(admx::resolve))
        .route("/settings", get(settings::list).patch(settings::patch))
        .route("/settings/history", get(settings::history))
        .route("/setup", get(setup::list_steps))
        .route("/settings/export", get(settings::export))
        .route("/settings/import", post(settings::import))
        .route("/settings/requests", get(settings::requests))
        .route(
            "/settings/groups/{id}",
            get(agent_settings::get_group).patch(agent_settings::patch_group),
        )
        .route("/settings/devices/{id}", get(agent_settings::get_device))
        .route("/settings/requests/{id}/approve", post(settings::approve))
        .route("/settings/requests/{id}/deny", post(settings::deny))
        .route("/me", get(tokens::me))
        .route("/me/roles", get(roles::rights))
        .route("/me/preferences", put(tokens::put_preferences))
        .route("/audit", get(tokens::audit))
        .route("/api-tokens", get(tokens::list).post(tokens::create))
        .route("/api-tokens/{id}", delete(tokens::revoke))
        .route("/roles", get(roles::list).post(roles::create))
        .route(
            "/roles/{key}",
            get(roles::get).patch(roles::update).delete(roles::delete),
        )
        .route("/roles/{key}/history", get(roles::history))
        .route("/permissions", get(roles::permissions))
        .route("/role-requests", get(role_approval::requests))
        .route("/role-requests/{id}/approve", post(role_approval::approve))
        .route("/role-requests/{id}/deny", post(role_approval::deny))
        .route("/oidc", get(oidc::get_provider).put(oidc::put_provider))
        .route("/oidc/client-keys", get(oidc_client_key::list))
        .route("/oidc/client-keys/next", post(oidc_client_key::next_key))
        .route(
            "/oidc/client-keys/{kid}/test",
            post(oidc_client_key::test_key),
        )
        .route(
            "/oidc/client-keys/{kid}/activate",
            post(oidc_client_key::activate_key),
        )
        .route(
            "/oidc/client-keys/{kid}/retire",
            post(oidc_client_key::retire_key),
        )
        .route("/saml", get(saml::get_provider).put(saml::put_provider))
        .route("/saml/refresh", post(saml::refresh))
        .route("/saml/sp-keys", get(saml::list_keys))
        .route("/saml/sp-keys/next", post(saml::next_key))
        .route("/saml/sp-keys/{kid}/activate", post(saml::activate_key))
        .route("/saml/sp-keys/{kid}/retire", post(saml::retire_key))
        .route("/users", get(accounts::list).post(accounts::create))
        .route("/users/import", post(accounts::import))
        .route(
            "/users/{id}",
            patch(accounts::update).delete(accounts::delete),
        )
        .route("/users/{id}/reset", post(accounts::reset))
        .route("/users/{id}/impersonate", post(impersonate::start))
        .route("/impersonation/accounts", get(impersonate::accounts))
        .route("/me/impersonation", delete(impersonate::end))
        .route("/me/command-line", get(cli_signin::sessions))
        .route(
            "/me/command-line/requests/{code}",
            get(cli_signin::request).post(cli_signin::decide),
        )
        .route("/me/command-line/sessions/{id}", delete(cli_signin::end))
        .route(
            "/break-glass",
            get(break_glass::get)
                .post(break_glass::create)
                .delete(break_glass::remove),
        )
        .route("/break-glass/password", post(break_glass::replace_password))
        .route("/break-glass/uses/{id}/confirm", post(break_glass::confirm))
        .route(
            "/me/factors",
            get(accounts::my_factors).post(accounts::add_factor),
        )
        .route("/me/factors/{id}", delete(accounts::delete_factor))
        .route("/me/factors/{id}/confirm", post(accounts::confirm_factor))
        .route("/pki", get(pki::overview))
        .route("/pki/health", get(pki::health))
        .route("/code-signing", get(codesign::status))
        .route("/code-signing/renew", post(codesign::renew))
        .route("/code-signing/files", get(codesign_sides::files))
        .route("/code-signing/sign-again", post(codesign_sides::sign_again))
        .route(
            "/code-signing/stop-trusting",
            post(codesign_sides::stop_trusting),
        )
        .route(
            "/code-signing/trust-again",
            post(codesign_sides::trust_again),
        )
        .route("/pki/roots", post(pki::add_root))
        .route("/pki/roots/{id}/activate", post(pki::activate_root))
        .route("/pki/roots/{id}/retire", post(pki::retire_root))
        .route("/pki/intermediates", post(pki::new_intermediate))
        .route(
            "/pki/intermediates/{id}/withdraw",
            post(pki::withdraw_intermediate),
        )
        .route("/pki/intermediates/{id}/block", post(codesign_block::block))
        .route(
            "/pki/intermediates/{id}/unblock",
            post(codesign_block::unblock),
        )
        .route(
            "/pki/intermediates/{id}/certificate",
            post(pki::upload_intermediate),
        )
        .route("/blocked-addresses", get(bans::list))
        .route("/blocked-addresses/{address}", delete(bans::lift))
        // Its own fallback, so unknown paths pass the gate below like known ones.
        .fallback(mdm_http::guard::unrecognised_fallback)
        .route_layer(middleware::from_fn_with_state(state.clone(), require_admin))
        .layer(middleware::map_response(version_header::<1>))
        // Outside the version header and before routing: a caller without a credential gets the
        // same bare 404 whether the route exists or not (PLAN.md, "Quiet answers to unrecognised
        // traffic").
        .layer(middleware::from_fn_with_state(state, authenticate))
}

/// Who called: resolves the bearer credential before routing, so unknown and known routes look
/// the same to a caller without one. No credential: bare 404 (counted as a probe); a wrong one:
/// 401 (also counted), which the console uses to go back to sign-in. With a valid diagnostics
/// key a missing credential is the normal 401 too.
async fn authenticate(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let diag = mdm_http::guard::diagnostics(&req);
    let headers = req.headers().clone();
    match resolve_principal(&state, &headers).await {
        Ok(Some(p)) => {
            let acting_as = p
                .impersonating
                .as_ref()
                .map(|i| format!("user:{}", i.username));
            req.extensions_mut().insert(p);
            // Row-level security: every query of the request sees only this tenant's rows.
            let run = mdm_db::tenant_scope::scope(state.tenant_id, next.run(req));
            match acting_as {
                Some(a) => mdm_db::audit::acting_as(a, run).await,
                None => run.await,
            }
        }
        Ok(None) if !diag => mdm_http::guard::unrecognised(),
        Ok(None) | Err(ApiError::Unauthorized) => {
            mdm_http::guard::as_probe(ApiError::Unauthorized.into_response())
        }
        Err(e) => e.into_response(),
    }
}

/// `X-MyDM-Idle`: seconds since the person last used the console (in any of its tabs). Requests
/// without it (API clients, older consoles) count as activity now. Capped at a day.
fn idle_secs(headers: &axum::http::HeaderMap) -> i64 {
    headers
        .get("x-mydm-idle")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<i64>().ok())
        .map_or(0, |v| v.clamp(0, 86_400))
}

/// The caller's principal; `Ok(None)` when the request carries no bearer credential at all.
async fn resolve_principal(
    state: &AppState,
    headers: &axum::http::HeaderMap,
) -> Result<Option<rbac::Principal>, ApiError> {
    let Some(token) = bearer(headers) else {
        return Ok(None);
    };
    // Bootstrap tokens: check every configured one (no early exit), so timing does not reveal which matched.
    let bootstrap = state
        .admin_token_hashes
        .iter()
        .fold(false, |acc, h| verify_secret(token, h) | acc);
    let principal = if bootstrap {
        rbac::Principal {
            actor: BOOTSTRAP_ACTOR.into(),
            role: rbac::Role::Owner.into(),
            device_groups: None,
            subject: None,
            session_id: None,
            impersonating: None,
        }
    } else if token.starts_with("mdmses_") {
        let s = mdm_db::oidc::live_session(&state.pool, &mdm_core::secrets::hash_secret_all(token))
            .await?
            .filter(|s| s.tenant_id == state.tenant_id)
            .ok_or(ApiError::Unauthorized)?;
        let role = roles::resolve(state, &s.role).await?;
        // Idle timeout from the global settings (0 = off).
        let idle = settings::idle_minutes(state).await?;
        let away = idle_secs(headers);
        if !mdm_db::oidc::touch_session(&state.pool, s.id, idle, away).await? {
            return Err(ApiError::Unauthorized);
        }
        // Work with another account's rights keeps the person's own session from idling out.
        if let Some(own) = s.own_session_id {
            if !mdm_db::oidc::touch_session(&state.pool, own, idle, away).await? {
                return Err(ApiError::Unauthorized);
            }
        }
        let impersonating = match (s.impersonated_user_id, s.impersonated) {
            (Some(user_id), Some(username)) => Some(impersonate::Impersonating {
                user_id,
                username,
                until: s.expires_at,
            }),
            _ => None,
        };
        rbac::Principal {
            actor: format!("user:{}", s.display),
            role,
            device_groups: s.device_group_ids,
            subject: Some(s.subject),
            session_id: Some(s.id),
            impersonating,
        }
    } else if token.starts_with("mdmapi_") {
        let t =
            mdm_db::api_tokens::find_live(&state.pool, &mdm_core::secrets::hash_secret_all(token))
                .await?
                .filter(|t| t.tenant_id == state.tenant_id)
                .ok_or(ApiError::Unauthorized)?;
        let role = roles::resolve(state, &t.role).await?;
        rbac::Principal {
            actor: format!("api_token:{}:{}", t.id, t.name),
            role,
            device_groups: t.device_group_ids,
            subject: None,
            session_id: None,
            impersonating: None,
        }
    } else {
        return Err(ApiError::Unauthorized);
    };
    Ok(Some(principal))
}

/// Permission and device-group scope of the matched route, for the principal [`authenticate`]
/// resolved.
async fn require_admin(
    State(state): State<AppState>,
    matched: Option<MatchedPath>,
    req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let principal = req
        .extensions()
        .get::<rbac::Principal>()
        .cloned()
        .ok_or(ApiError::Unauthorized)?;
    let path = matched.map(|m| m.as_str().to_string()).unwrap_or_default();
    // Every route must be in the permission table; an unlisted route is refused.
    let perm = rbac::required(req.method(), &path).ok_or(ApiError::Forbidden {
        code: "forbidden",
        message: "this endpoint has no permission mapping",
    })?;
    if perm != "session" && !principal.role.grants(perm) {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message: "your role does not allow this",
        });
    }
    if principal.impersonating.is_some() && impersonate::refused(req.method(), &path, perm) {
        return Err(ApiError::Forbidden {
            code: "impersonating",
            message: "you are signed in as another account: return to your own account for this",
        });
    }
    // Device-group scope: device routes only for devices in the caller's groups.
    // Inside the nested /api/v1 router the URI has the prefix stripped; put it back.
    let full = match req.uri().path() {
        p if p.starts_with("/api/") => p.to_string(),
        p => format!("/api/v1{p}"),
    };
    if let Some(groups) = &principal.device_groups {
        if let Some(rest) = full.strip_prefix("/api/v1/devices/") {
            let id: Uuid = rest
                .split('/')
                .next()
                .unwrap_or("")
                .parse()
                .map_err(|_| ApiError::NotFound)?;
            let dev = mdm_db::devices::get(&state.pool, state.tenant_id, id)
                .await?
                .ok_or(ApiError::NotFound)?;
            if !dev.device_group_id.is_some_and(|g| groups.contains(&g)) {
                return Err(ApiError::NotFound); // don't reveal devices outside the scope
            }
        } else if let Some(rest) = full.strip_prefix("/api/v1/device-groups/") {
            let id: Uuid = rest
                .split('/')
                .next()
                .unwrap_or("")
                .parse()
                .map_err(|_| ApiError::NotFound)?;
            if !groups.contains(&id) {
                return Err(ApiError::NotFound);
            }
        } else if path == "/api/v1/devices" {
            // Without a group the list holds every device of the caller's groups (the handler
            // filters by `rbac::scope`), so it counts what the home page counts; a named group
            // must be one of them.
            let q = req.uri().query().unwrap_or("");
            let named: Vec<&str> = q
                .split('&')
                .filter_map(|kv| kv.strip_prefix("device_group_id="))
                .collect();
            let ok = named
                .iter()
                .all(|g| g.parse::<Uuid>().is_ok_and(|g| groups.contains(&g)));
            if !ok {
                return Err(ApiError::Forbidden {
                    code: "scope",
                    message: "a scoped token can only filter devices by one of its device groups",
                });
            }
        }
    }
    Ok(rbac::PRINCIPAL.scope(principal, next.run(req)).await)
}

/// The OpenAPI 3.1 description of `/api/v1`, generated from the routers by
/// `scripts/doc-tables.py` (docs/design/rest-api-and-webhooks.md, "Spec"): for a caller with a
/// valid credential, the operations that caller's role may use (owner rule, 5 Dec 2026), plus
/// the public ones; the public part (sign-in, branding, this document) otherwise.
async fn openapi(State(st): State<AppState>, headers: axum::http::HeaderMap) -> Response {
    let body = match resolve_principal(&st, &headers).await {
        Ok(Some(p)) => openapi_for(&p.role),
        _ => OPENAPI_PUBLIC.to_string(),
    };
    (
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        body,
    )
        .into_response()
}

/// The full spec cut down to what `role` may call: each operation's permission comes from
/// `rbac::required` (the table the auth middleware enforces, not the copy in the document), and
/// public operations stay. Made once per built-in role; a custom role's permissions can change.
fn openapi_for(role: &rbac::CallerRole) -> String {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<Vec<(rbac::CallerRole, String)>>> =
        std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    if let Some((_, s)) = cache.lock().unwrap().iter().find(|(r, _)| r == role) {
        return s.clone();
    }
    let mut doc: serde_json::Value =
        serde_json::from_str(OPENAPI_FULL).expect("generated OpenAPI document");
    if let Some(paths) = doc["paths"].as_object_mut() {
        paths.retain(|path, item| {
            if let Some(ops) = item.as_object_mut() {
                ops.retain(|method, op| {
                    if op["x-mydm-permission"] == "public" {
                        return true;
                    }
                    let Ok(m) = method.to_ascii_uppercase().parse::<axum::http::Method>() else {
                        return false;
                    };
                    let Some(perm) = rbac::required(&m, path) else {
                        return false;
                    };
                    // This method's own permission, not the generated text for the whole path.
                    op["x-mydm-permission"] = perm.into();
                    perm == "session" || role.grants(perm)
                });
                !ops.is_empty()
            } else {
                false
            }
        });
    }
    prune_schemas(&mut doc);
    let s = serde_json::to_string_pretty(&doc).expect("JSON");
    if matches!(role, rbac::CallerRole::BuiltIn(_)) {
        cache.lock().unwrap().push((role.clone(), s.clone()));
    }
    s
}

/// Drop the component schemas no operation left in `doc` refers to, directly or through another
/// schema, so a caller doesn't see the types of operations they can't use.
fn prune_schemas(doc: &mut serde_json::Value) {
    use serde_json::Value;
    fn refs(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(m) => {
                if let Some(name) = m
                    .get("$ref")
                    .and_then(Value::as_str)
                    .and_then(|r| r.strip_prefix("#/components/schemas/"))
                {
                    out.push(name.to_string());
                }
                m.values().for_each(|v| refs(v, out));
            }
            Value::Array(a) => a.iter().for_each(|v| refs(v, out)),
            _ => {}
        }
    }
    let mut todo = vec![];
    refs(&doc["paths"], &mut todo);
    let mut used = std::collections::HashSet::new();
    while let Some(name) = todo.pop() {
        if !used.contains(&name) {
            refs(&doc["components"]["schemas"][&name], &mut todo);
            used.insert(name);
        }
    }
    if let Some(schemas) = doc["components"]["schemas"].as_object_mut() {
        schemas.retain(|name, _| used.contains(name));
    }
}

const OPENAPI_FULL: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../schema/openapi/api-v1.json"
));
const OPENAPI_PUBLIC: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../schema/openapi/api-v1-public.json"
));

#[cfg(test)]
mod openapi_tests {
    #[test]
    fn public_spec_lists_only_public_routes() {
        let full: serde_json::Value = serde_json::from_str(super::OPENAPI_FULL).unwrap();
        let public: serde_json::Value = serde_json::from_str(super::OPENAPI_PUBLIC).unwrap();
        let ops = |d: &serde_json::Value| -> Vec<(String, String)> {
            d["paths"]
                .as_object()
                .unwrap()
                .iter()
                .flat_map(|(p, i)| {
                    i.as_object().unwrap().iter().map(move |(m, o)| {
                        (
                            format!("{m} {p}"),
                            o["x-mydm-permission"].as_str().unwrap().to_string(),
                        )
                    })
                })
                .collect()
        };
        let (full, public) = (ops(&full), ops(&public));
        assert!(full.len() > 200 && !public.is_empty());
        assert!(
            public.iter().all(|(_, perm)| perm == "public"),
            "{public:?}"
        );
        assert!(public
            .iter()
            .any(|(op, _)| op == "get /api/v1/openapi.json"));
        assert!(!public.iter().any(|(op, _)| op.contains("/devices")));
    }

    fn op_count(doc: &str) -> usize {
        let v: serde_json::Value = serde_json::from_str(doc).unwrap();
        v["paths"]
            .as_object()
            .unwrap()
            .values()
            .map(|i| i.as_object().unwrap().len())
            .sum()
    }

    #[test]
    fn signed_in_spec_lists_what_the_role_may_use() {
        use crate::rbac::Role;
        let owner = super::openapi_for(&Role::Owner.into());
        let read_only = super::openapi_for(&Role::ReadOnly.into());
        let helpdesk = super::openapi_for(&Role::Helpdesk.into());
        // The owner sees every operation the permission table maps.
        assert!(op_count(&owner) > 200);
        assert!(op_count(&read_only) < op_count(&helpdesk));
        assert!(op_count(&helpdesk) < op_count(&owner));
        let ro: serde_json::Value = serde_json::from_str(&read_only).unwrap();
        // Read-only: device lists yes, policy edits and settings changes no; /me and sign-in stay.
        assert!(ro["paths"]["/api/v1/devices"]["get"].is_object());
        assert!(ro["paths"]["/api/v1/policies"].get("post").is_none());
        assert!(ro["paths"]["/api/v1/me"]["get"].is_object());
        assert!(ro["paths"]["/api/v1/openapi.json"]["get"].is_object());
        // Every operation left is one the role may call.
        for (path, item) in ro["paths"].as_object().unwrap() {
            for (m, op) in item.as_object().unwrap() {
                if op["x-mydm-permission"] == "public" {
                    continue;
                }
                let perm =
                    crate::rbac::required(&m.to_ascii_uppercase().parse().unwrap(), path).unwrap();
                assert!(
                    perm == "session" || Role::ReadOnly.grants(perm),
                    "{m} {path}"
                );
                assert_eq!(op["x-mydm-permission"], perm, "{m} {path}");
            }
        }
        // Only the types those operations use: not the body of a command, which the role cannot send.
        let names = |d: &serde_json::Value| -> std::collections::BTreeSet<String> {
            d["components"]["schemas"]
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect()
        };
        let own: serde_json::Value = serde_json::from_str(&owner).unwrap();
        let (ro_names, own_names) = (names(&ro), names(&own));
        assert!(ro_names.contains("db.devices.Device") && ro_names.contains("Error"));
        assert!(own_names.contains("api.policy.CreateCommand"));
        assert!(!ro_names.contains("api.policy.CreateCommand"));
        // Every reference still points at something.
        for text in [&owner, &read_only, &helpdesk, super::OPENAPI_PUBLIC] {
            let d: serde_json::Value = serde_json::from_str(text).unwrap();
            let known = names(&d);
            for r in text.split("\"#/components/schemas/").skip(1) {
                let r = r.split('"').next().unwrap();
                assert!(known.contains(r), "{r}");
            }
        }
        // Cached per role: the same text again.
        assert_eq!(super::openapi_for(&Role::ReadOnly.into()), read_only);
    }
}
