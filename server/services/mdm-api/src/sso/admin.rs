// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `/api/v1/sso/*`: the console's side of MyDM's single sign-on
//! (docs/design/identity-sso-and-sign-in-security.md, "MyDM as an identity provider (SSO for web
//! apps)"): status, app templates, SSO apps (client, redirect addresses, who may use it, claims,
//! consent, lifetimes), client secrets (shown once, two at a time while an app changes over),
//! sessions and the provider's signing keys.
//!
//! Permissions: `sso.apps.view`, `sso.apps.manage`, `sso.sessions.manage`; signing keys
//! `key.manage`. Every change is audited. Security path: review needed.

use super::{db, keys, provider};
use crate::answers::Items;
use crate::rbac::actor;
use crate::AppState;
use axum::{
    extract::{Path, Query, State},
    Json,
};
use chrono::{DateTime, Utc};
use mdm_db::audit;
use mdm_http::{check_len, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

/// A ready-made app: the console fills the form from it.
#[derive(Debug, Clone, Serialize)]
pub struct Template {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub client_type: &'static str,
    pub auth_method: &'static str,
    pub scopes: &'static [&'static str],
    /// Example redirect address, with `<host>` for the app's address.
    pub redirect_example: &'static str,
    pub post_logout_example: Option<&'static str>,
    pub backchannel_example: Option<&'static str>,
    pub claims: Value,
    /// How to set the app up on its side, in a few lines.
    pub app_side: &'static str,
}

pub fn templates() -> Vec<Template> {
    vec![
        Template {
            id: "grafana",
            name: "Grafana",
            description: "Dashboards; roles from the person's device groups (role_attribute_path).",
            client_type: "confidential",
            auth_method: "client_secret_basic",
            scopes: &["openid", "profile", "email", "groups"],
            redirect_example: "https://<host>/login/generic_oauth",
            post_logout_example: Some("https://<host>/login"),
            backchannel_example: None,
            claims: json!({"groups_as": "names", "roles": {}, "email_verified": true}),
            app_side: "[auth.generic_oauth] enabled = true, client_id and client_secret from MyDM, \
                       scopes = openid profile email groups, auth_url = <issuer>/authorize, \
                       token_url = <issuer>/token, api_url = <issuer>/userinfo, use_pkce = true, \
                       role_attribute_path = contains(roles[*], 'Admin') && 'Admin' || 'Viewer'",
        },
        Template {
            id: "gitlab",
            name: "GitLab",
            description: "OmniAuth openid_connect provider.",
            client_type: "confidential",
            auth_method: "client_secret_basic",
            scopes: &["openid", "profile", "email", "groups"],
            redirect_example: "https://<host>/users/auth/openid_connect/callback",
            post_logout_example: None,
            backchannel_example: None,
            claims: json!({"groups_as": "names", "email_verified": true}),
            app_side: "omniauth_providers: name openid_connect, issuer = <issuer>, discovery = true, \
                       pkce = true, client_auth_method = basic, uid_field = sub",
        },
        Template {
            id: "nextcloud",
            name: "Nextcloud",
            description: "user_oidc app.",
            client_type: "confidential",
            auth_method: "client_secret_post",
            scopes: &["openid", "profile", "email", "groups"],
            redirect_example: "https://<host>/apps/user_oidc/code",
            post_logout_example: Some("https://<host>/"),
            backchannel_example: Some("https://<host>/apps/user_oidc/backchannel-logout/MyDM"),
            claims: json!({"groups_as": "names", "email_verified": true}),
            app_side: "occ user_oidc:provider MyDM --clientid=... --clientsecret=... \
                       --discoveryuri=<issuer>/.well-known/openid-configuration",
        },
        Template {
            id: "oauth2-proxy",
            name: "oauth2-proxy (any web app behind it)",
            description: "Puts a sign-in in front of an app that has none.",
            client_type: "confidential",
            auth_method: "client_secret_basic",
            scopes: &["openid", "profile", "email", "groups"],
            redirect_example: "https://<host>/oauth2/callback",
            post_logout_example: None,
            backchannel_example: Some("https://<host>/oauth2/backchannel-logout"),
            claims: json!({"groups_as": "names", "email_verified": true}),
            app_side: "--provider=oidc --oidc-issuer-url=<issuer> --client-id=... --client-secret=... \
                       --code-challenge-method=S256 --scope='openid profile email groups'",
        },
        Template {
            id: "generic",
            name: "Other web app (server side)",
            description: "Any app with OpenID Connect sign-in that keeps a secret on its server.",
            client_type: "confidential",
            auth_method: "client_secret_basic",
            scopes: &["openid", "profile", "email"],
            redirect_example: "https://<host>/callback",
            post_logout_example: None,
            backchannel_example: None,
            claims: json!({"groups_as": "names"}),
            app_side: "Discovery: <issuer>/.well-known/openid-configuration. Code flow with PKCE (S256).",
        },
        Template {
            id: "generic-public",
            name: "Single-page or native app (no secret)",
            description: "Browser or desktop apps that can't keep a secret; PKCE protects the code.",
            client_type: "public",
            auth_method: "none",
            scopes: &["openid", "profile", "email"],
            redirect_example: "https://<host>/callback",
            post_logout_example: None,
            backchannel_example: None,
            claims: json!({"groups_as": "names"}),
            app_side: "Discovery: <issuer>/.well-known/openid-configuration. Code flow with PKCE (S256), no client secret.",
        },
    ]
}

// --- status ---------------------------------------------------------------------------------

#[derive(Serialize)]
pub struct SsoStatus {
    /// Setting `sso.mode`; MyDM is the identity provider for web apps only with `mydm`.
    mode: String,
    /// The provider answers: it is turned on and has everything it needs.
    active: bool,
    console_url_set: bool,
    kek_set: bool,
    /// The addresses are null while the provider is off.
    issuer: Option<String>,
    discovery_url: Option<String>,
    account_url: Option<String>,
    user_signin: String,
    second_factor: String,
    templates: Vec<Template>,
    scopes: &'static [&'static str],
}

pub async fn status(State(st): State<AppState>) -> ApiResult<Json<SsoStatus>> {
    let v = crate::settings::values(&st).await?;
    let cfg = super::config(&st).await?;
    Ok(Json(SsoStatus {
        mode: v.str("sso.mode"),
        active: cfg.is_some(),
        console_url_set: st.webauthn_rp.is_some(),
        kek_set: st.signer.is_some(),
        issuer: cfg.as_ref().map(|c| c.issuer.clone()),
        discovery_url: cfg
            .as_ref()
            .map(|c| format!("{}/.well-known/openid-configuration", c.issuer)),
        account_url: cfg.as_ref().map(|c| format!("{}/account", c.issuer)),
        user_signin: v.str("sso.user_signin"),
        second_factor: v.str("sso.second_factor"),
        templates: templates(),
        scopes: provider::STANDARD_SCOPES,
    }))
}

pub async fn list_templates() -> Json<Vec<Template>> {
    Json(templates())
}

// --- apps -----------------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct AppInput {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub launch_url: Option<String>,
    #[serde(default)]
    pub template: Option<String>,
    pub client_type: String,
    pub auth_method: String,
    #[serde(default)]
    pub jwks_url: Option<String>,
    #[serde(default)]
    pub jwks: Option<Value>,
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub post_logout_uris: Vec<String>,
    #[serde(default)]
    pub backchannel_logout_uri: Option<String>,
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    #[serde(default = "default_claims")]
    pub claims: Value,
    #[serde(default)]
    pub allowed_groups: Vec<Uuid>,
    #[serde(default)]
    pub allow_everyone: bool,
    #[serde(default)]
    pub paused: bool,
    #[serde(default = "default_alg")]
    pub id_token_alg: String,
    #[serde(default = "default_access")]
    pub access_token_minutes: i32,
    #[serde(default = "default_access")]
    pub id_token_minutes: i32,
    #[serde(default = "default_refresh_idle")]
    pub refresh_idle_minutes: i32,
    #[serde(default = "default_refresh_max")]
    pub refresh_max_days: i32,
    #[serde(default)]
    pub require_second_factor: bool,
    /// Count a second factor that only a managed device checked (contract §41).
    #[serde(default = "default_accept")]
    pub accept_device_verified_mfa: bool,
    #[serde(default = "default_consent")]
    pub consent: String,
}

fn default_accept() -> bool {
    true
}
fn default_scopes() -> Vec<String> {
    vec!["openid".into(), "profile".into(), "email".into()]
}
fn default_claims() -> Value {
    json!({"groups_as": "names"})
}
fn default_alg() -> String {
    "ES256".into()
}
fn default_access() -> i32 {
    10
}
fn default_refresh_idle() -> i32 {
    60 * 24 * 14
}
fn default_refresh_max() -> i32 {
    90
}
fn default_consent() -> String {
    "none".into()
}

fn bad(m: impl Into<String>) -> ApiError {
    ApiError::BadRequest(m.into())
}

fn loopback(host: &str) -> bool {
    host == "localhost"
        || host.ends_with(".localhost")
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|a| a.is_loopback())
}

/// A redirect-like address: `https://`, `http://` only to loopback, and for public clients a
/// private-use scheme (`com.example.app:/cb`, RFC 8252). No fragment, no user info.
fn check_uri(what: &str, u: &str, public: bool) -> ApiResult<()> {
    check_len(what, Some(u), 2000)?;
    let url = url::Url::parse(u).map_err(|_| bad(format!("{what}: not an address: {u}")))?;
    if url.fragment().is_some() || !url.username().is_empty() || url.password().is_some() {
        return Err(bad(format!(
            "{what}: no fragment or user info allowed: {u}"
        )));
    }
    match url.scheme() {
        "https" => Ok(()),
        "http" if url.host_str().is_some_and(loopback) => Ok(()),
        s if public && s.contains('.') => Ok(()),
        _ => Err(bad(format!(
            "{what}: use https:// (http:// only for localhost): {u}"
        ))),
    }
}

fn validate(i: &AppInput) -> ApiResult<db::AppFields> {
    let name = i.name.trim();
    if name.is_empty() {
        return Err(bad("name is required"));
    }
    check_len("name", Some(name), 200)?;
    check_len("description", Some(&i.description), 2000)?;
    let public = match i.client_type.as_str() {
        "public" => true,
        "confidential" => false,
        _ => return Err(bad("client_type must be confidential or public")),
    };
    let methods: &[&str] = if public {
        &["none"]
    } else {
        &[
            "client_secret_basic",
            "client_secret_post",
            "private_key_jwt",
        ]
    };
    if !methods.contains(&i.auth_method.as_str()) {
        return Err(bad(format!(
            "auth_method for a {} app must be one of {}",
            i.client_type,
            methods.join(", ")
        )));
    }
    if i.auth_method == "private_key_jwt" {
        match (&i.jwks, &i.jwks_url) {
            (Some(j), _) => {
                let set: jsonwebtoken::jwk::JwkSet = serde_json::from_value(j.clone())
                    .map_err(|_| bad("jwks must be a JWK set ({\"keys\": [...]})"))?;
                if set.keys.is_empty() || set.keys.len() > 10 {
                    return Err(bad("jwks needs 1 to 10 keys"));
                }
                if set.keys.iter().any(|k| {
                    serde_json::to_value(k)
                        .ok()
                        .and_then(|v| v.get("d").cloned())
                        .is_some()
                }) {
                    return Err(bad("jwks holds a private key; give only the public halves"));
                }
            }
            (None, Some(u)) => {
                check_len("jwks_url", Some(u), 2000)?;
                let url = url::Url::parse(u).map_err(|_| bad("jwks_url: not an address"))?;
                if url.scheme() != "https" && !url.host_str().is_some_and(loopback) {
                    return Err(bad("jwks_url must be https://"));
                }
            }
            _ => return Err(bad("private_key_jwt needs the app's jwks or jwks_url")),
        }
    }
    if i.redirect_uris.is_empty() || i.redirect_uris.len() > 20 {
        return Err(bad("give 1 to 20 redirect addresses"));
    }
    for u in &i.redirect_uris {
        check_uri("redirect_uris", u, public)?;
    }
    if i.post_logout_uris.len() > 20 {
        return Err(bad("at most 20 post-logout addresses"));
    }
    for u in &i.post_logout_uris {
        check_uri("post_logout_uris", u, public)?;
    }
    if let Some(u) = &i.backchannel_logout_uri {
        check_uri("backchannel_logout_uri", u, false)?;
    }
    if let Some(u) = &i.launch_url {
        check_uri("launch_url", u, false)?;
    }
    if !i.scopes.iter().any(|s| s == "openid") {
        return Err(bad("scopes must include openid"));
    }
    for s in &i.scopes {
        if !provider::STANDARD_SCOPES.contains(&s.as_str()) {
            return Err(bad(format!("unknown scope {s}")));
        }
    }
    let c = i
        .claims
        .as_object()
        .ok_or_else(|| bad("claims must be an object"))?;
    if let Some(g) = c.get("groups_as") {
        if !matches!(g.as_str(), Some("names" | "ids")) {
            return Err(bad("claims.groups_as must be names or ids"));
        }
    }
    if let Some(r) = c.get("roles") {
        let r = r
            .as_object()
            .ok_or_else(|| bad("claims.roles must be an object"))?;
        for (k, v) in r {
            Uuid::parse_str(k).map_err(|_| bad("claims.roles keys are device group IDs"))?;
            let names = v
                .as_array()
                .ok_or_else(|| bad("claims.roles values are lists of role names"))?;
            if names.len() > 20
                || names
                    .iter()
                    .any(|n| n.as_str().is_none_or(|s| s.is_empty() || s.len() > 100))
            {
                return Err(bad("claims.roles: up to 20 names of 1 to 100 characters"));
            }
        }
    }
    if let Some(e) = c.get("extra") {
        let ok = e.as_array().is_some_and(|a| {
            a.iter()
                .all(|x| matches!(x.as_str(), Some("department" | "employee_id")))
        });
        if !ok {
            return Err(bad("claims.extra may list department and employee_id"));
        }
    }
    if let Some(v) = c.get("email_verified") {
        if !v.is_boolean() {
            return Err(bad("claims.email_verified must be true or false"));
        }
    }
    if !keys::ALGS.contains(&i.id_token_alg.as_str()) {
        return Err(bad("id_token_alg must be ES256 or RS256"));
    }
    let range = |what: &str, v: i32, lo: i32, hi: i32| {
        if (lo..=hi).contains(&v) {
            Ok(())
        } else {
            Err(bad(format!("{what} must be {lo} to {hi}")))
        }
    };
    range("access_token_minutes", i.access_token_minutes, 1, 1440)?;
    range("id_token_minutes", i.id_token_minutes, 1, 1440)?;
    range(
        "refresh_idle_minutes",
        i.refresh_idle_minutes,
        5,
        60 * 24 * 90,
    )?;
    range("refresh_max_days", i.refresh_max_days, 1, 365)?;
    if !matches!(i.consent.as_str(), "none" | "ask") {
        return Err(bad("consent must be none or ask"));
    }
    if i.allowed_groups.len() > 500 {
        return Err(bad("at most 500 groups"));
    }
    Ok(db::AppFields {
        name: name.to_string(),
        description: i.description.clone(),
        launch_url: i.launch_url.clone().filter(|s| !s.is_empty()),
        template: i.template.clone().filter(|s| !s.is_empty()),
        client_type: i.client_type.clone(),
        auth_method: i.auth_method.clone(),
        jwks_url: i
            .jwks_url
            .clone()
            .filter(|_| i.auth_method == "private_key_jwt"),
        jwks: i
            .jwks
            .clone()
            .filter(|_| i.auth_method == "private_key_jwt"),
        redirect_uris: i.redirect_uris.clone(),
        post_logout_uris: i.post_logout_uris.clone(),
        backchannel_logout_uri: i.backchannel_logout_uri.clone().filter(|s| !s.is_empty()),
        scopes: i.scopes.clone(),
        claims: i.claims.clone(),
        allowed_groups: i.allowed_groups.clone(),
        allow_everyone: i.allow_everyone,
        paused: i.paused,
        id_token_alg: i.id_token_alg.clone(),
        access_token_minutes: i.access_token_minutes,
        id_token_minutes: i.id_token_minutes,
        refresh_idle_minutes: i.refresh_idle_minutes,
        refresh_max_days: i.refresh_max_days,
        require_second_factor: i.require_second_factor,
        accept_device_verified_mfa: i.accept_device_verified_mfa,
        consent: i.consent.clone(),
    })
}

async fn check_groups(st: &AppState, ids: &[Uuid]) -> ApiResult<()> {
    let mut conn = st.pool.acquire().await?;
    for id in ids {
        if !mdm_db::groups::exists(&mut conn, st.tenant_id, *id).await? {
            return Err(bad(format!("unknown device group {id}")));
        }
    }
    Ok(())
}

fn needs_secret(app: &db::App) -> bool {
    matches!(
        app.auth_method.as_str(),
        "client_secret_basic" | "client_secret_post"
    )
}

#[derive(Serialize)]
pub struct AppView {
    #[serde(flatten)]
    pub app: db::App,
    pub secrets: Vec<db::Secret>,
    /// The new client secret, shown once (create, new secret).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
}

pub async fn list_apps(State(st): State<AppState>) -> ApiResult<Json<Items<db::App>>> {
    let apps = db::apps(&st.pool, st.tenant_id).await?;
    Ok(Json(Items { items: apps }))
}

async fn load(st: &AppState, id: Uuid) -> ApiResult<db::App> {
    db::app(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)
}

pub async fn get_app(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<Json<AppView>> {
    let app = load(&st, id).await?;
    let secrets = db::secrets(&st.pool, app.id).await?;
    Ok(Json(AppView {
        app,
        secrets,
        client_secret: None,
    }))
}

fn new_client_id() -> String {
    format!(
        "mydm-{}",
        super::random_token(12)
            .to_ascii_lowercase()
            .replace(['_', '-'], "x")
    )
}

pub async fn create_app(
    State(st): State<AppState>,
    Json(i): Json<AppInput>,
) -> ApiResult<Json<AppView>> {
    let fields = validate(&i)?;
    check_groups(&st, &fields.allowed_groups).await?;
    let by = actor();
    let mut tx = st.pool.begin().await?;
    let app = db::insert_app(&mut tx, st.tenant_id, &new_client_id(), &fields, &by).await?;
    let mut secret = None;
    if needs_secret(&app) {
        let s = mdm_core::secrets::generate_secret("mdmsso");
        db::add_secret(
            &mut tx,
            st.tenant_id,
            app.id,
            &mdm_core::secrets::hash_secret(&s),
        )
        .await?;
        secret = Some(s);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &by,
        "sso.app_created",
        &format!("sso_app:{}", app.id),
        json!({"name": app.name, "client_id": app.client_id, "template": app.template,
            "redirect_uris": app.redirect_uris, "allowed_groups": app.allowed_groups,
            "allow_everyone": app.allow_everyone}),
    )
    .await?;
    tx.commit().await?;
    keys::ensure(&st, st.tenant_id).await?;
    let secrets = db::secrets(&st.pool, app.id).await?;
    Ok(Json(AppView {
        app,
        secrets,
        client_secret: secret,
    }))
}

pub async fn update_app(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(i): Json<AppInput>,
) -> ApiResult<Json<AppView>> {
    let before = load(&st, id).await?;
    let fields = validate(&i)?;
    if fields.client_type != before.client_type {
        return Err(ApiError::Conflict(
            "an app's client type can't change; add a new app".into(),
        ));
    }
    check_groups(&st, &fields.allowed_groups).await?;
    let by = actor();
    let mut tx = st.pool.begin().await?;
    let app = db::update_app(&mut tx, st.tenant_id, id, &fields)
        .await?
        .ok_or(ApiError::NotFound)?;
    // Narrowing who may use the app, or pausing it, ends what it was given.
    let narrowed = (before.allow_everyone && !app.allow_everyone)
        || before
            .allowed_groups
            .iter()
            .any(|g| !app.allowed_groups.contains(g));
    if (app.paused && !before.paused) || narrowed {
        db::revoke_app_tokens(
            &mut tx,
            app.id,
            if app.paused {
                "app_paused"
            } else {
                "groups_narrowed"
            },
        )
        .await?;
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &by,
        "sso.app_updated",
        &format!("sso_app:{}", app.id),
        json!({"name": app.name, "redirect_uris": app.redirect_uris, "allowed_groups": app.allowed_groups,
            "allow_everyone": app.allow_everyone, "paused": app.paused, "auth_method": app.auth_method,
            "tokens_revoked": (app.paused && !before.paused) || narrowed}),
    )
    .await?;
    tx.commit().await?;
    let secrets = db::secrets(&st.pool, app.id).await?;
    Ok(Json(AppView {
        app,
        secrets,
        client_secret: None,
    }))
}

#[derive(Serialize)]
pub struct DeletedApp {
    deleted: bool,
}

pub async fn delete_app(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<DeletedApp>> {
    let app = load(&st, id).await?;
    let by = actor();
    let mut tx = st.pool.begin().await?;
    if !db::delete_app(&mut tx, st.tenant_id, id).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &by,
        "sso.app_deleted",
        &format!("sso_app:{id}"),
        json!({"name": app.name, "client_id": app.client_id}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(DeletedApp { deleted: true }))
}

pub async fn add_secret(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<AppView>> {
    let app = load(&st, id).await?;
    if !needs_secret(&app) {
        return Err(bad("this app doesn't sign in with a client secret"));
    }
    let live = db::secrets(&st.pool, id)
        .await?
        .iter()
        .filter(|s| s.revoked_at.is_none())
        .count();
    if live >= 2 {
        return Err(ApiError::Conflict(
            "two secrets are valid already; revoke the old one once the app uses the new one"
                .into(),
        ));
    }
    let s = mdm_core::secrets::generate_secret("mdmsso");
    let by = actor();
    let mut tx = st.pool.begin().await?;
    let sid = db::add_secret(
        &mut tx,
        st.tenant_id,
        id,
        &mdm_core::secrets::hash_secret(&s),
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &by,
        "sso.secret_added",
        &format!("sso_app:{id}"),
        json!({"secret_id": sid}),
    )
    .await?;
    tx.commit().await?;
    let secrets = db::secrets(&st.pool, id).await?;
    Ok(Json(AppView {
        app,
        secrets,
        client_secret: Some(s),
    }))
}

#[derive(Serialize)]
pub struct Revoked {
    revoked: bool,
}

pub async fn revoke_secret(
    State(st): State<AppState>,
    Path((id, secret)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<Revoked>> {
    load(&st, id).await?;
    let by = actor();
    let mut tx = st.pool.begin().await?;
    if !db::revoke_secret(&mut tx, id, secret).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &by,
        "sso.secret_revoked",
        &format!("sso_app:{id}"),
        json!({"secret_id": secret}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(Revoked { revoked: true }))
}

pub async fn revoke_tokens(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Revoked>> {
    let app = load(&st, id).await?;
    let by = actor();
    let mut tx = st.pool.begin().await?;
    db::revoke_app_tokens(&mut tx, id, "revoked_by_admin").await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &by,
        "sso.app_tokens_revoked",
        &format!("sso_app:{id}"),
        json!({"name": app.name}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(Revoked { revoked: true }))
}

// --- sessions -------------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct SessionQuery {
    pub end_user_id: Option<Uuid>,
}

/// A person's session in a browser.
#[derive(Serialize)]
pub struct BrowserSession {
    id: Uuid,
    end_user_id: Uuid,
    /// How the person proved who they are.
    amr: Vec<String>,
    auth_time: DateTime<Utc>,
    /// The person signed in at the organization's identity provider.
    upstream: bool,
    user_agent: String,
    created_at: DateTime<Utc>,
    last_seen_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    /// The device session it came from; it ends with that one.
    device_session_id: Option<Uuid>,
}

#[derive(Serialize)]
pub struct SessionList {
    items: Vec<BrowserSession>,
    /// Sessions of managed devices, one per person signed in to the operating system.
    device_sessions: Vec<mdm_db::device_sso::Listed>,
}

pub async fn sessions(
    State(st): State<AppState>,
    Query(q): Query<SessionQuery>,
) -> ApiResult<Json<SessionList>> {
    let list = db::sessions(&st.pool, st.tenant_id, q.end_user_id).await?;
    let items = list
        .into_iter()
        .map(|s| BrowserSession {
            id: s.id,
            end_user_id: s.end_user_id,
            amr: s.amr,
            auth_time: s.auth_time,
            upstream: s.upstream.is_some(),
            user_agent: s.user_agent,
            created_at: s.created_at,
            last_seen_at: s.last_seen_at,
            expires_at: s.expires_at,
            device_session_id: s.device_session_id,
        })
        .collect();
    // Sessions of managed devices (contract §41): one per person signed in to the OS.
    let device_sessions = mdm_db::device_sso::list(&st.pool, st.tenant_id, q.end_user_id).await?;
    Ok(Json(SessionList {
        items,
        device_sessions,
    }))
}

#[derive(Serialize)]
pub struct EndedSessions {
    /// How many sessions ended.
    ended: usize,
}

pub async fn end_session(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<EndedSessions>> {
    // The ID of a browser session (with the device session it came from, or the browser would be
    // signed in again at once) or of a device session.
    let n = super::device::end_any(&st, id, "ended_by_admin", &actor()).await?;
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    Ok(Json(EndedSessions { ended: n }))
}

/// Sign a person out everywhere and revoke every token their apps hold.
pub async fn signout_person(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<EndedSessions>> {
    db::person(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let n = provider::end_and_notify(&st, None, Some(id), "signed_out_by_admin", &actor()).await?;
    Ok(Json(EndedSessions { ended: n }))
}

// --- keys -----------------------------------------------------------------------------------

#[derive(Serialize)]
pub struct SigningKey {
    kid: String,
    algorithm: String,
    status: String,
    created_at: DateTime<Utc>,
    /// When a published next key starts signing.
    sign_from: Option<DateTime<Utc>>,
    signing_since: Option<DateTime<Utc>>,
    retired_at: Option<DateTime<Utc>>,
}

#[derive(Serialize)]
pub struct KeyList {
    items: Vec<SigningKey>,
    /// Days a new key is published before it signs.
    publish_days: i64,
    /// Hours a key stays published after it stopped signing.
    keep_published_hours: i64,
    now: DateTime<Utc>,
}

pub async fn list_keys(State(st): State<AppState>) -> ApiResult<Json<KeyList>> {
    let items = db::signing_keys(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .map(|k| SigningKey {
            kid: k.kid,
            algorithm: k.algorithm,
            status: k.status,
            created_at: k.created_at,
            sign_from: k.sign_from,
            signing_since: k.signing_since,
            retired_at: k.retired_at,
        })
        .collect();
    Ok(Json(KeyList {
        items,
        publish_days: keys::PUBLISH_DAYS,
        keep_published_hours: keys::KEEP_PUBLISHED_HOURS,
        now: Utc::now(),
    }))
}

fn alg_of(s: &str) -> ApiResult<&'static str> {
    keys::ALGS
        .iter()
        .find(|a| a.eq_ignore_ascii_case(s))
        .copied()
        .ok_or_else(|| bad("alg must be ES256 or RS256"))
}

async fn key_audit(st: &AppState, action: &str, data: Value) -> ApiResult<()> {
    let mut tx = st.pool.begin().await?;
    audit::append(&mut tx, st.tenant_id, &actor(), action, "sso:keys", data).await?;
    tx.commit().await?;
    Ok(())
}

#[derive(Serialize)]
pub struct KeyId {
    kid: String,
}

pub async fn key_next(
    State(st): State<AppState>,
    Path(alg): Path<String>,
) -> ApiResult<Json<KeyId>> {
    let alg = alg_of(&alg)?;
    let kid = keys::prepare_next(&st, st.tenant_id, alg).await?;
    key_audit(&st, "sso.key_prepared", json!({"kid": kid, "alg": alg})).await?;
    Ok(Json(KeyId { kid }))
}

pub async fn key_activate(
    State(st): State<AppState>,
    Path(kid): Path<String>,
) -> ApiResult<Json<KeyId>> {
    check_len("kid", Some(&kid), 100)?;
    keys::activate(&st, st.tenant_id, &kid).await?;
    key_audit(&st, "sso.key_activated", json!({"kid": kid})).await?;
    Ok(Json(KeyId { kid }))
}

pub async fn key_retire(
    State(st): State<AppState>,
    Path(kid): Path<String>,
) -> ApiResult<Json<KeyId>> {
    check_len("kid", Some(&kid), 100)?;
    keys::retire(&st, st.tenant_id, &kid).await?;
    key_audit(&st, "sso.key_retired", json!({"kid": kid})).await?;
    Ok(Json(KeyId { kid }))
}

/// Emergency rotation: a new key signs at once, the old ones stop being published, and every
/// SSO session and token ends (apps sign people in again).
pub async fn key_emergency(
    State(st): State<AppState>,
    Path(alg): Path<String>,
) -> ApiResult<Json<KeyId>> {
    let alg = alg_of(&alg)?;
    let kid = keys::emergency(&st, st.tenant_id, alg).await?;
    key_audit(
        &st,
        "sso.key_emergency_rotation",
        json!({"kid": kid, "alg": alg}),
    )
    .await?;
    Ok(Json(KeyId { kid }))
}
