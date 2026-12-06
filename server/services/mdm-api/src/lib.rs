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
pub mod app_arch;
pub mod app_control;
pub mod app_discovery;
pub mod app_templates;
pub mod app_updates;
pub mod apps;
pub mod backups;
mod bans;
pub mod baselines;
mod boot;
pub mod branding;
pub mod cleanup;
pub mod compliance;
pub mod compliance_actions;
pub mod deployments;
pub mod drivers;
pub mod effective;
pub mod end_users;
pub mod evidence;
mod handlers;
pub mod oidc;
pub mod os_updates;
pub mod otp;
pub mod pass_through;
mod pdf;
pub mod pki;
pub mod play;
pub mod policy;
pub mod policy_drafts;
pub mod rbac;
pub mod releases;
pub mod scripts;
pub mod security_tools;
pub mod services;
pub mod setting_support;
pub mod settings;
pub mod setup;
pub mod signin_factors;
pub mod signin_page;
pub mod signin_tokens;
pub mod sites;
pub mod storage;
pub mod store_requests;
pub mod token_import;
mod tokens;
pub mod update_approvals;
pub mod updates;
pub mod user_sync;
pub mod user_sync_apps;
pub mod vault;
mod web_app_icons;
pub mod web_apps;
pub mod webauthn;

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
    /// Online signer (policy and command keys) and the KEK. `None` when
    /// `MDM_KEK` is unset: signing endpoints then answer 503.
    pub signer: Option<mdm_signer::Signer>,
    /// Content store for uploads (`MDM_CONTENT_DIR`). `None` disables uploads.
    pub content: Option<mdm_content::ContentStore>,
    /// Built web console (`MDM_CONSOLE_DIR`), served at `/` with SPA fallback.
    pub console_dir: Option<std::path::PathBuf>,
    /// The console's own address (`MDM_CONSOLE_URL`): WebAuthn origin and relying party.
    pub webauthn_rp: Option<webauthn::Rp>,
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
    /// Quiet answers, rate limits and bans (`mdm_http::guard`).
    pub shield: Arc<mdm_http::guard::Shield>,
    /// Application templates instead of the embedded ones (tests).
    pub app_templates: Option<Arc<Vec<app_templates::AppTemplate>>>,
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
            signer: None,
            content: None,
            console_dir: None,
            webauthn_rp: None,
            vault_approval: false,
            settings: Default::default(),
            feed_seal_key: None,
            driver_roots: mdm_feeds::authenticode::Roots::microsoft(),
            shield: Arc::new(mdm_http::guard::Shield::new(pool_for_shield, tenant_id)),
            app_templates: None,
        }
    }

    /// Offer these application templates instead of the embedded ones (tests).
    pub fn with_app_templates(mut self, t: Vec<app_templates::AppTemplate>) -> Self {
        self.app_templates = Some(Arc::new(t));
        self
    }

    /// Trust these roots for driver files instead of Microsoft's (tests).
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

    /// Enable uploads into this content store.
    pub fn with_content(mut self, store: mdm_content::ContentStore) -> Self {
        self.content = Some(store);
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

    /// Enable signing with this key-encryption key.
    pub fn with_kek(mut self, kek: mdm_signer::Kek) -> Self {
        self.signer = Some(mdm_signer::Signer::new(self.pool.clone(), kek));
        self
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
            &mdm_core::install::render(&Default::default()),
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
        // The sign-in broker's page for devices (/s/<code>); wrong codes count as failed
        // sign-ins (docs/design/identity-sso-and-sign-in-security.md).
        .merge(signin_page::routes().route_layer(login()))
        .route("/api/v1/auth/logout", post(oidc::logout))
        .route("/api/v1/auth/login", post(accounts::login).layer(login()))
        .route(
            "/api/v1/auth/login/verify",
            post(accounts::verify).layer(login()),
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
async fn shield(State(st): State<AppState>, req: Request, next: Next) -> Response {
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
        .route(
            "/web-apps/{id}",
            get(web_apps::get)
                .patch(web_apps::update)
                .delete(web_apps::delete),
        )
        .route("/web-apps/{id}/icon", post(web_apps::upload_icon))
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
        .route(
            "/policies/{id}/draft",
            get(policy_drafts::get)
                .put(policy_drafts::save)
                .delete(policy_drafts::discard),
        )
        .route("/policies/{id}/draft/publish", post(policy_drafts::publish))
        .route(
            "/policies/{id}/setting-history",
            get(effective::setting_history),
        )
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
        .route("/keys", get(policy::list_keys).post(policy::create_key))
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
        .route("/apps", get(apps::list_apps))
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
        .route("/app-feeds/presets", get(app_discovery::feed_presets))
        .route("/app-updates/suggest", get(app_discovery::suggest))
        .route(
            "/app-updates/sources",
            get(app_updates::list_sources).post(app_updates::create_source),
        )
        .route(
            "/app-updates/sources/{id}",
            get(app_updates::get_source).patch(app_updates::update_source),
        )
        .route(
            "/app-updates/sources/{id}/versions/{version}/approve",
            post(app_updates::approve),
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
        .route("/storage", get(storage::get))
        .route("/storage/check", post(storage::check_now))
        .route("/drivers", get(drivers::list))
        .route("/drivers/lookups", get(drivers::lookups))
        .route("/drivers/manual", post(drivers::manual))
        .route("/drivers/{update_id}", get(drivers::get))
        .route("/drivers/{update_id}/approve", post(drivers::approve))
        .route("/os-updates", get(os_updates::list))
        .route("/os-updates/import", post(os_updates::import))
        .route("/os-updates/catalogs", get(os_updates::catalogs))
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
        .route("/apps/play", get(play::list).post(play::add))
        .route("/apps/{id}", get(apps::get_app))
        .route("/apps/{id}/icon", get(apps::app_icon))
        .route("/installed-apps", get(apps::installed_apps))
        .route("/installed-apps/devices", get(apps::installed_app_devices))
        .route(
            "/compliance/import",
            post(compliance::import).layer(DefaultBodyLimit::max(compliance::MAX_IMPORT_BODY)),
        )
        .route("/compliance/summary", get(compliance::summary))
        .route("/compliance/results", get(compliance::results))
        .route("/compliance/failing-rules", get(compliance::failing_rules))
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
        // Application templates: free apps by category, applied to a group.
        .route("/app-templates", get(app_templates::list))
        .route("/app-templates/{id}", get(app_templates::get))
        .route("/app-templates/{id}/apply", post(app_templates::apply))
        .route(
            "/device-groups/{id}/app-templates",
            get(app_templates::group_items),
        )
        .route(
            "/app-updates/sources/{id}/add-to-policy",
            post(app_discovery::add_to_policy),
        )
        .route(
            "/installed-apps/lookups",
            post(app_discovery::request_lookup),
        )
        .route(
            "/installed-apps/lookups/{id}",
            get(app_discovery::get_lookup),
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
        .route("/policy-templates", get(policy::list_policy_templates))
        .route("/policy-templates/{id}", get(policy::get_policy_template))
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
        .route(
            "/boot/profiles/{id}",
            put(boot::update_profile).delete(boot::retire_profile),
        )
        .route(
            "/boot/hosts",
            get(boot::list_hosts).post(boot::register_host),
        )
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
            post(boot::arm_reinstall).delete(boot::disarm_reinstall),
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
        .route("/me/preferences", put(tokens::put_preferences))
        .route("/audit", get(tokens::audit))
        .route("/api-tokens", get(tokens::list).post(tokens::create))
        .route("/api-tokens/{id}", delete(tokens::revoke))
        .route("/oidc", get(oidc::get_provider).put(oidc::put_provider))
        .route("/users", get(accounts::list).post(accounts::create))
        .route("/users/import", post(accounts::import))
        .route(
            "/users/{id}",
            patch(accounts::update).delete(accounts::delete),
        )
        .route("/users/{id}/reset", post(accounts::reset))
        .route(
            "/me/factors",
            get(accounts::my_factors).post(accounts::add_factor),
        )
        .route("/me/factors/{id}", delete(accounts::delete_factor))
        .route("/me/factors/{id}/confirm", post(accounts::confirm_factor))
        .route("/pki", get(pki::overview))
        .route("/pki/roots", post(pki::add_root))
        .route("/pki/intermediates", post(pki::new_intermediate))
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
            req.extensions_mut().insert(p);
            // Row-level security: every query of the request sees only this tenant's rows.
            mdm_db::tenant_scope::scope(state.tenant_id, next.run(req)).await
        }
        Ok(None) if !diag => mdm_http::guard::unrecognised(),
        Ok(None) | Err(ApiError::Unauthorized) => {
            mdm_http::guard::as_probe(ApiError::Unauthorized.into_response())
        }
        Err(e) => e.into_response(),
    }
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
            role: rbac::Role::Owner,
            device_groups: None,
            subject: None,
            session_id: None,
        }
    } else if token.starts_with("mdmses_") {
        let s = mdm_db::oidc::live_session(&state.pool, &mdm_core::secrets::hash_secret_all(token))
            .await?
            .filter(|s| s.tenant_id == state.tenant_id)
            .ok_or(ApiError::Unauthorized)?;
        let role = rbac::Role::parse(&s.role).ok_or(ApiError::Unauthorized)?;
        // Idle timeout from the global settings (0 = off).
        let idle = settings::idle_minutes(state).await?;
        if !mdm_db::oidc::touch_session(&state.pool, s.id, idle).await? {
            return Err(ApiError::Unauthorized);
        }
        rbac::Principal {
            actor: format!("user:{}", s.display),
            role,
            device_groups: s.device_group_ids,
            subject: Some(s.subject),
            session_id: Some(s.id),
        }
    } else if token.starts_with("mdmapi_") {
        let t =
            mdm_db::api_tokens::find_live(&state.pool, &mdm_core::secrets::hash_secret_all(token))
                .await?
                .filter(|t| t.tenant_id == state.tenant_id)
                .ok_or(ApiError::Unauthorized)?;
        let role = rbac::Role::parse(&t.role).ok_or(ApiError::Unauthorized)?;
        rbac::Principal {
            actor: format!("api_token:{}:{}", t.id, t.name),
            role,
            device_groups: t.device_group_ids,
            subject: None,
            session_id: None,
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
            let q = req.uri().query().unwrap_or("");
            let ok = q
                .split('&')
                .filter_map(|kv| kv.strip_prefix("device_group_id="))
                .any(|g| g.parse::<Uuid>().is_ok_and(|g| groups.contains(&g)));
            if !ok {
                return Err(ApiError::Forbidden {
                    code: "scope",
                    message: "a scoped token must filter devices by one of its device groups",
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
        Ok(Some(p)) => openapi_for(p.role),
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
/// public operations stay. Made once per role.
fn openapi_for(role: rbac::Role) -> String {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<Vec<(rbac::Role, String)>>> =
        std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    if let Some((_, s)) = cache.lock().unwrap().iter().find(|(r, _)| *r == role) {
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
                    match rbac::required(&m, path) {
                        Some("session") => true,
                        Some(perm) => role.grants(perm),
                        None => false,
                    }
                });
                !ops.is_empty()
            } else {
                false
            }
        });
    }
    let s = serde_json::to_string_pretty(&doc).expect("JSON");
    cache.lock().unwrap().push((role, s.clone()));
    s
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
        let owner = super::openapi_for(Role::Owner);
        let read_only = super::openapi_for(Role::ReadOnly);
        let helpdesk = super::openapi_for(Role::Helpdesk);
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
            }
        }
        // Cached per role: the same text again.
        assert_eq!(super::openapi_for(Role::ReadOnly), read_only);
    }
}
