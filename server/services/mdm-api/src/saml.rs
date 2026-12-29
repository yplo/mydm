// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! SAML 2.0 sign-in for the console, step-up and the sign-in broker page
//! (docs/design/identity-sso-and-sign-in-security.md, "SAML 2.0"). MyDM is the service provider:
//! it sends a signed `AuthnRequest` by HTTP-Redirect and takes the response by HTTP-POST at
//! `/api/v1/saml/acs`, checked by `mdm-saml` (strict XML, signatures from the configured
//! certificates only, request, audience, recipient, destination, time with 2 minutes of skew),
//! remembers each assertion until it expires (replay), then continues exactly like an OIDC sign-in
//! (`oidc::new_session`, `oidc::step_up_done`, the sign-in broker).
//!
//! The identity provider's metadata comes from an HTTPS address (fetched again daily) or pasted
//! XML; every signing certificate it lists verifies, so a certificate change at the identity
//! provider needs no step here. MyDM's own key (RSA-2048, `secret_keys` purpose
//! `saml_sp`, sealed under the KEK) rotates through `next`, `active`, `retiring`, `retired`, and
//! the SP metadata lists the active and next certificates. The same keys open assertions encrypted
//! to MyDM (every key that isn't retired is tried); the setting `assertion_encryption` decides
//! whether the metadata offers a certificate for that and whether plain assertions are refused.
//!
//! Security path: changes here need the owner's review.

use crate::answers::Items;
use crate::oidc::{self as console_oidc, Finished, Person};
use crate::rbac::actor;
use crate::role_approval::{gate, mixed_up, Answer, Op, Outcome, RoleHeld, Run};
use crate::AppState;
use axum::{
    extract::{Path, State},
    http::{header, StatusCode},
    response::{IntoResponse, Redirect, Response},
    Form, Json,
};
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use mdm_db::{audit, saml};
use mdm_http::{check_len, ApiError, ApiResult};
use mdm_saml::{Certificate, IdpMetadata};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

/// The largest metadata document fetched.
const MAX_METADATA: usize = 1024 * 1024;
/// How long MyDM's signing certificates are valid.
const SP_CERT_DAYS: i64 = 730;
/// A refused answer takes at least this long, so its time doesn't tell which check failed (the
/// `rsa` crate's private key operation isn't constant-time).
const REFUSAL_FLOOR: std::time::Duration = std::time::Duration::from_millis(250);

const ENTRA_TENANT: &str = "http://schemas.microsoft.com/identity/claims/tenantid";
const ENTRA_OID: &str = "http://schemas.microsoft.com/identity/claims/objectidentifier";
const ENTRA_GROUPS_LINK: &str = "http://schemas.microsoft.com/claims/groups.link";

fn forbidden(message: &'static str) -> ApiError {
    ApiError::Forbidden {
        code: "saml",
        message,
    }
}

fn key_aad(tenant: Uuid, kid: &str) -> String {
    format!("saml_sp:{tenant}:{kid}")
}

fn kek(st: &AppState) -> ApiResult<&mdm_signer::Kek> {
    st.signer
        .as_ref()
        .map(|s| &s.kek)
        .ok_or_else(|| ApiError::Unavailable("SAML needs MDM_KEK (for MyDM's signing key)".into()))
}

/// `https://…`, or `http://` to this machine (lab identity providers), judged by parsing.
fn https_or_loopback(url: &str) -> bool {
    let Ok(u) = reqwest::Url::parse(url) else {
        return false;
    };
    match u.scheme() {
        "https" => u.host_str().is_some(),
        "http" => {
            matches!(u.host(), Some(url::Host::Domain("localhost")))
                || matches!(u.host(), Some(url::Host::Ipv4(a)) if a.is_loopback())
                || matches!(u.host(), Some(url::Host::Ipv6(a)) if a.is_loopback())
        }
        _ => false,
    }
}

fn is_entra(entity_id: &str) -> bool {
    reqwest::Url::parse(entity_id)
        .ok()
        .and_then(|u| {
            u.host_str()
                .map(|h| h.eq_ignore_ascii_case("sts.windows.net"))
        })
        .unwrap_or(false)
}

fn cert_json(c: &Certificate, source: &str) -> Value {
    json!({"der": c.base64(), "sha256": c.sha256, "subject": c.subject,
        "not_after": c.not_after, "source": source})
}

/// The identity provider certificates stored with the provider.
fn stored_certs(v: &Value) -> Vec<(Certificate, String)> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| {
            let der = c.get("der")?.as_str()?;
            let source = c.get("source").and_then(Value::as_str).unwrap_or("manual");
            Certificate::from_base64(der)
                .ok()
                .map(|c| (c, source.to_string()))
        })
        .collect()
}

fn certs_value(from_metadata: &[Certificate], manual: &[Certificate]) -> Value {
    let mut out: Vec<Value> = from_metadata
        .iter()
        .map(|c| cert_json(c, "metadata"))
        .collect();
    for c in manual {
        if !from_metadata.iter().any(|m| m.sha256 == c.sha256) {
            out.push(cert_json(c, "manual"));
        }
    }
    Value::Array(out)
}

async fn fetch_metadata(url: &str) -> Result<Vec<u8>, String> {
    let r = console_oidc::http()
        .get(url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| format!("fetching the metadata failed: {e}"))?;
    if r.content_length()
        .is_some_and(|n| n as usize > MAX_METADATA)
    {
        return Err("the metadata is too large".into());
    }
    let b = r
        .bytes()
        .await
        .map_err(|e| format!("reading the metadata failed: {e}"))?;
    if b.len() > MAX_METADATA {
        return Err("the metadata is too large".into());
    }
    Ok(b.to_vec())
}

fn sp_defaults(st: &AppState) -> Option<(String, String)> {
    st.webauthn_rp.as_ref().map(|rp| {
        let o = rp.origin.trim_end_matches('/');
        (
            format!("{o}/api/v1/saml/metadata"),
            format!("{o}/api/v1/saml/acs"),
        )
    })
}

// ---- provider settings (token.manage) ----

#[derive(Deserialize)]
pub struct ProviderIn {
    /// HTTPS address of the identity provider's metadata (fetched now and daily).
    #[serde(default)]
    metadata_url: Option<String>,
    /// Or the metadata itself.
    #[serde(default)]
    metadata_xml: Option<String>,
    /// The identity provider's entity ID, when the metadata describes several.
    #[serde(default)]
    idp_entity_id: Option<String>,
    /// MyDM's entity ID and ACS URL (default from `MDM_CONSOLE_URL`).
    #[serde(default)]
    sp_entity_id: Option<String>,
    #[serde(default)]
    acs_url: Option<String>,
    #[serde(default)]
    groups_attribute: Option<String>,
    #[serde(default)]
    roles_attribute: Option<String>,
    #[serde(default)]
    role_mappings: Vec<Value>,
    /// `sub` (user ID attribute or NameID) or `entra_oid`.
    #[serde(default)]
    subject_mode: Option<String>,
    /// Attribute with the person's ID; empty = the NameID.
    #[serde(default)]
    user_id_attribute: Option<String>,
    #[serde(default)]
    email_attribute: Option<String>,
    #[serde(default)]
    name_attribute: Option<String>,
    /// Extra identity provider certificates (PEM or base64 DER), e.g. the next one during a change.
    #[serde(default)]
    certificates: Vec<String>,
    /// Encrypted assertions: `accept` (the default), `offer` (MyDM's metadata lists a certificate
    /// for them) or `require` (plain ones are refused). Absent keeps the saved value.
    #[serde(default)]
    assertion_encryption: Option<String>,
}

#[derive(Serialize)]
pub struct SamlConfig {
    /// Null until a provider is saved.
    provider: Option<saml::SamlProvider>,
    /// MyDM's own entity ID and answer address: the saved ones, or what the console's address gives.
    sp_entity_id: Option<String>,
    acs_url: Option<String>,
    metadata_path: &'static str,
    sp_keys: Vec<SpKeyView>,
}

/// `GET /api/v1/saml`: the provider (when it is SAML), MyDM's keys and its metadata address.
pub async fn get_provider(State(st): State<AppState>) -> ApiResult<Json<SamlConfig>> {
    let p = saml::get(&st.pool, st.tenant_id).await?;
    let keys = saml::sp_keys(&st.pool, st.tenant_id).await?;
    let (sp_entity, acs) = match (&p, sp_defaults(&st)) {
        (Some(p), _) => (Some(p.sp_entity_id.clone()), Some(p.acs_url.clone())),
        (None, Some((e, a))) => (Some(e), Some(a)),
        (None, None) => (None, None),
    };
    Ok(Json(SamlConfig {
        provider: p,
        sp_entity_id: sp_entity,
        acs_url: acs,
        metadata_path: "/api/v1/saml/metadata",
        sp_keys: keys.iter().map(key_view).collect(),
    }))
}

/// One of MyDM's signing keys, without the private half.
#[derive(Serialize)]
pub struct SpKeyView {
    kid: String,
    status: String,
    certificate_sha256: Option<String>,
    certificate_pem: Option<String>,
    not_after: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    activated_at: Option<DateTime<Utc>>,
    retired_at: Option<DateTime<Utc>>,
}

fn key_view(k: &saml::SpKey) -> SpKeyView {
    let sha = k
        .certificate
        .as_deref()
        .map(|c| hex(&<sha2::Sha256 as sha2::Digest>::digest(c)));
    let pem = k.certificate.as_deref().map(|c| {
        let b = base64::engine::general_purpose::STANDARD.encode(c);
        let body: Vec<String> = b
            .as_bytes()
            .chunks(64)
            .map(|l| String::from_utf8_lossy(l).into_owned())
            .collect();
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            body.join("\n")
        )
    });
    SpKeyView {
        kid: k.kid.clone(),
        status: k.status.clone(),
        certificate_sha256: sha,
        certificate_pem: pem,
        not_after: k.not_after,
        created_at: k.created_at,
        activated_at: k.activated_at,
        retired_at: k.retired_at,
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[derive(Serialize)]
pub struct SavedProvider {
    provider: saml::SamlProvider,
}

/// The provider as it is saved, with what was read from its metadata.
#[derive(Clone, Serialize, Deserialize)]
pub struct SamlPlan {
    pub(crate) idp_entity_id: String,
    pub(crate) sp_entity_id: String,
    pub(crate) acs_url: String,
    pub(crate) groups_attribute: String,
    pub(crate) roles_attribute: String,
    pub(crate) role_mappings: Vec<Value>,
    pub(crate) subject_mode: String,
    pub(crate) metadata_url: Option<String>,
    pub(crate) sso_url: String,
    pub(crate) idp_certs: Value,
    pub(crate) user_id_attribute: String,
    pub(crate) email_attribute: String,
    pub(crate) name_attribute: String,
    pub(crate) assertion_encryption: String,
}

/// `PUT /api/v1/saml`: save the SAML provider (replacing an OIDC one). The metadata is read now;
/// MyDM's first signing key is made if there is none.
pub async fn put_provider(
    State(st): State<AppState>,
    Json(b): Json<ProviderIn>,
) -> ApiResult<RoleHeld<SavedProvider>> {
    kek(&st)?;
    let url = b
        .metadata_url
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty());
    let xml_in = b
        .metadata_xml
        .as_deref()
        .map(str::trim)
        .filter(|x| !x.is_empty());
    check_len("metadata_url", url, 1000)?;
    let xml: Vec<u8> = match (url, xml_in) {
        (Some(u), _) => {
            if !https_or_loopback(u) {
                return Err(ApiError::BadRequest(
                    "`metadata_url` must be https (http only for this machine)".into(),
                ));
            }
            fetch_metadata(u).await.map_err(ApiError::BadRequest)?
        }
        (None, Some(x)) => x.as_bytes().to_vec(),
        (None, None) => {
            return Err(ApiError::BadRequest(
                "give `metadata_url` or `metadata_xml`".into(),
            ))
        }
    };
    let md: IdpMetadata = mdm_saml::parse_idp(&xml, b.idp_entity_id.as_deref())
        .map_err(|e| ApiError::BadRequest(format!("metadata: {e}")))?;
    if !https_or_loopback(&md.sso_url) {
        return Err(ApiError::BadRequest(
            "the identity provider's sign-in address must be https".into(),
        ));
    }
    let mut manual = Vec::new();
    for c in &b.certificates {
        if c.trim().is_empty() {
            continue;
        }
        manual.push(
            Certificate::from_pem_or_base64(c)
                .map_err(|e| ApiError::BadRequest(format!("certificate: {e}")))?,
        );
    }
    for m in &b.role_mappings {
        if m.get("group").and_then(Value::as_str).is_none()
            || m.get("role").and_then(Value::as_str).is_none()
        {
            return Err(ApiError::BadRequest(
                "each role mapping needs `group` and a valid `role`".into(),
            ));
        }
    }
    let (def_entity, def_acs) = sp_defaults(&st).unzip();
    let sp_entity_id = b
        .sp_entity_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or(def_entity)
        .ok_or_else(|| {
            ApiError::BadRequest("give `sp_entity_id` (or set MDM_CONSOLE_URL)".into())
        })?;
    let acs_url = b
        .acs_url
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or(def_acs)
        .ok_or_else(|| ApiError::BadRequest("give `acs_url` (or set MDM_CONSOLE_URL)".into()))?;
    if !https_or_loopback(&acs_url) {
        return Err(ApiError::BadRequest(
            "`acs_url` must be https (http only for this machine)".into(),
        ));
    }
    let subject_mode = b.subject_mode.clone().unwrap_or_else(|| {
        if is_entra(&md.entity_id) {
            "entra_oid".into()
        } else {
            "sub".into()
        }
    });
    if !matches!(subject_mode.as_str(), "sub" | "entra_oid") {
        return Err(ApiError::BadRequest(
            "`subject_mode` must be `sub` or `entra_oid`".into(),
        ));
    }
    let encryption = match b.assertion_encryption.clone() {
        Some(e) => e,
        None => saml::get(&st.pool, st.tenant_id)
            .await?
            .map_or_else(|| "accept".into(), |p| p.assertion_encryption),
    };
    if !matches!(encryption.as_str(), "accept" | "offer" | "require") {
        return Err(ApiError::BadRequest(
            "`assertion_encryption` must be `accept`, `offer` or `require`".into(),
        ));
    }
    let attr = |v: &Option<String>, d: &str| v.as_deref().map(str::trim).unwrap_or(d).to_string();
    let groups_attribute = attr(&b.groups_attribute, "groups");
    let roles_attribute = attr(&b.roles_attribute, "roles");
    let user_id_attribute = attr(&b.user_id_attribute, "");
    let email_attribute = attr(&b.email_attribute, "email");
    let name_attribute = attr(&b.name_attribute, "displayName");
    for (k, v) in [
        ("sp_entity_id", &sp_entity_id),
        ("acs_url", &acs_url),
        ("groups_attribute", &groups_attribute),
        ("roles_attribute", &roles_attribute),
        ("user_id_attribute", &user_id_attribute),
        ("email_attribute", &email_attribute),
        ("name_attribute", &name_attribute),
    ] {
        check_len(k, Some(v), 500)?;
    }
    let certs = certs_value(&md.certs, &manual);
    let held = json!({"metadata_xml": String::from_utf8_lossy(&xml)});
    let plan = SamlPlan {
        idp_entity_id: md.entity_id.clone(),
        sp_entity_id,
        acs_url,
        groups_attribute,
        roles_attribute,
        metadata_url: url.map(str::to_string),
        sso_url: md.sso_url.clone(),
        idp_certs: certs,
        subject_mode,
        user_id_attribute,
        email_attribute,
        name_attribute,
        assertion_encryption: encryption,
        role_mappings: b.role_mappings,
    };
    match gate(&st, Op::ConfigureSaml(Box::new(plan)), Some(held)).await? {
        Outcome::Done(Answer::Saml(p)) => Ok(RoleHeld::Done(
            StatusCode::OK,
            Box::new(SavedProvider { provider: *p }),
        )),
        Outcome::Waiting(r) => Ok(RoleHeld::waiting(r)),
        Outcome::Done(_) => mixed_up(),
    }
}

pub(crate) async fn do_put_provider(
    st: &AppState,
    conn: &mut sqlx::PgConnection,
    b: &SamlPlan,
    metadata_xml: &str,
    run: &Run,
) -> ApiResult<saml::SamlProvider> {
    for m in &b.role_mappings {
        let role = m.get("role").and_then(Value::as_str).unwrap_or_default();
        crate::roles::assign(&mut *conn, st.tenant_id, role).await?;
    }
    let mappings = json!(b.role_mappings);
    let p = saml::upsert(
        &mut *conn,
        st.tenant_id,
        &saml::Values {
            idp_entity_id: &b.idp_entity_id,
            sp_entity_id: &b.sp_entity_id,
            acs_url: &b.acs_url,
            groups_attribute: &b.groups_attribute,
            roles_attribute: &b.roles_attribute,
            role_mappings: &mappings,
            subject_mode: &b.subject_mode,
            metadata_url: b.metadata_url.as_deref(),
            metadata_xml,
            sso_url: &b.sso_url,
            idp_certs: &b.idp_certs,
            user_id_attribute: &b.user_id_attribute,
            email_attribute: &b.email_attribute,
            name_attribute: &b.name_attribute,
            assertion_encryption: &b.assertion_encryption,
        },
        &actor(),
    )
    .await?;
    audit::append(
        &mut *conn,
        st.tenant_id,
        &actor(),
        "saml.configure",
        "saml",
        run.detail(json!({"idp_entity_id": b.idp_entity_id, "metadata_url": b.metadata_url,
            "sso_url": b.sso_url,
            "certificates": b.idp_certs.as_array().map(|a| a.iter().map(|c| c["sha256"].clone()).collect::<Vec<_>>()),
            "sp_entity_id": b.sp_entity_id, "acs_url": b.acs_url, "mappings": b.role_mappings,
            "subject_mode": b.subject_mode, "assertion_encryption": b.assertion_encryption})),
    )
    .await?;
    Ok(p)
}

/// MyDM's first signing key, made once a provider is saved and there is none.
pub(crate) async fn first_key(st: &AppState, sp_entity_id: &str) -> ApiResult<()> {
    let keys = saml::sp_keys(&st.pool, st.tenant_id).await?;
    if !keys.iter().any(|k| k.status == "active") {
        new_key(st, sp_entity_id, "active").await?;
    }
    Ok(())
}

/// Make a signing key (`active` for the first, `next` for a change), audited.
async fn new_key(st: &AppState, sp_entity_id: &str, status: &str) -> ApiResult<saml::SpKey> {
    let kek = kek(st)?.clone();
    let n = saml::sp_keys(&st.pool, st.tenant_id).await?.len() + 1;
    let kid = format!("saml-sp-{n}");
    let entity = sp_entity_id.to_string();
    let (der, cert) = tokio::task::spawn_blocking(move || {
        let (key, der) = mdm_saml::SpKey::generate()?;
        let cert = key.certificate(&der, &entity, SP_CERT_DAYS)?;
        Ok::<_, mdm_saml::Error>((der, cert))
    })
    .await
    .map_err(|e| ApiError::Internal(anyhow::anyhow!("{e}")))?
    .map_err(|e| ApiError::Internal(anyhow::anyhow!("{e}")))?;
    let sealed = kek.seal(&key_aad(st.tenant_id, &kid), &der);
    let not_after = Utc::now() + Duration::days(SP_CERT_DAYS);
    let mut tx = st.pool.begin().await?;
    let k = saml::insert_sp_key(
        &mut tx,
        st.tenant_id,
        &kid,
        status,
        &sealed,
        kek.current_kid(),
        &cert,
        not_after,
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor(),
        "saml.sp_key.created",
        &format!("saml_sp_key:{kid}"),
        json!({"kid": kid, "status": status, "not_after": not_after}),
    )
    .await?;
    tx.commit().await?;
    Ok(k)
}

#[derive(Serialize)]
pub struct Refreshed {
    refreshed: bool,
    certificates_changed: bool,
}

/// `POST /api/v1/saml/refresh`: fetch the metadata again now.
pub async fn refresh(State(st): State<AppState>) -> ApiResult<Json<Refreshed>> {
    let p = saml::get(&st.pool, st.tenant_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let url = p.saml_metadata_url.clone().ok_or_else(|| {
        ApiError::BadRequest("the metadata was pasted, not fetched: paste it again".into())
    })?;
    match refresh_one(&st.pool, st.tenant_id, &url, &actor()).await {
        Ok(changed) => Ok(Json(Refreshed {
            refreshed: true,
            certificates_changed: changed,
        })),
        Err(e) => {
            saml::metadata_failed(&st.pool, st.tenant_id, &e).await?;
            Err(ApiError::BadRequest(e))
        }
    }
}

/// Fetch and store one tenant's metadata; `Ok(true)` when the certificates changed.
async fn refresh_one(
    pool: &sqlx::PgPool,
    tenant: Uuid,
    url: &str,
    who: &str,
) -> Result<bool, String> {
    let p = saml::get(pool, tenant)
        .await
        .map_err(|e| e.to_string())?
        .ok_or("no SAML provider")?;
    let xml = fetch_metadata(url).await?;
    let md = mdm_saml::parse_idp(&xml, Some(&p.issuer)).map_err(|e| format!("metadata: {e}"))?;
    if md.entity_id != p.issuer {
        return Err("the metadata now names another identity provider".into());
    }
    let old = stored_certs(&p.saml_idp_certs);
    let manual: Vec<Certificate> = old
        .iter()
        .filter(|(_, s)| s == "manual")
        .map(|(c, _)| c.clone())
        .collect();
    let certs = certs_value(&md.certs, &manual);
    let before: Vec<String> = old.iter().map(|(c, _)| c.sha256.clone()).collect();
    let after: Vec<String> = certs
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| c["sha256"].as_str().map(String::from))
        .collect();
    let changed = before != after || p.saml_sso_url.as_deref() != Some(md.sso_url.as_str());
    let mut tx = pool.begin().await.map_err(|e| e.to_string())?;
    saml::set_metadata(
        &mut tx,
        tenant,
        &String::from_utf8_lossy(&xml),
        &md.sso_url,
        &certs,
    )
    .await
    .map_err(|e| e.to_string())?;
    if changed {
        audit::append(
            &mut tx,
            tenant,
            who,
            "saml.metadata_refreshed",
            "saml",
            json!({"before": before, "after": after, "sso_url": md.sso_url}),
        )
        .await
        .map_err(|e| e.to_string())?;
    }
    tx.commit().await.map_err(|e| e.to_string())?;
    Ok(changed)
}

/// Refresh every SAML metadata address once a day (checked hourly).
pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(3600));
        loop {
            tick.tick().await;
            let due = match saml::due_refresh(&st.pool).await {
                Ok(d) => d,
                Err(e) => {
                    tracing::warn!(error = %e, "SAML metadata refresh");
                    continue;
                }
            };
            for (tenant, url) in due {
                match refresh_one(&st.pool, tenant, &url, "system").await {
                    Ok(changed) => tracing::info!(%tenant, changed, "SAML metadata refreshed"),
                    Err(e) => {
                        tracing::warn!(%tenant, error = %e, "SAML metadata refresh failed");
                        let _ = saml::metadata_failed(&st.pool, tenant, &e).await;
                    }
                }
            }
        }
    });
}

// ---- MyDM's signing keys (token.manage) ----

/// `GET /api/v1/saml/sp-keys`
pub async fn list_keys(State(st): State<AppState>) -> ApiResult<Json<Items<SpKeyView>>> {
    let keys = saml::sp_keys(&st.pool, st.tenant_id).await?;
    Ok(Json(Items {
        items: keys.iter().map(key_view).collect(),
    }))
}

/// `POST /api/v1/saml/sp-keys/next`: make the next key (published in the metadata at once).
pub async fn next_key(State(st): State<AppState>) -> ApiResult<Json<SpKeyView>> {
    let p = saml::get(&st.pool, st.tenant_id)
        .await?
        .ok_or_else(|| ApiError::BadRequest("configure the SAML provider first".into()))?;
    let keys = saml::sp_keys(&st.pool, st.tenant_id).await?;
    if keys.iter().any(|k| k.status == "next") {
        return Err(ApiError::Conflict("a next key exists already".into()));
    }
    let k = new_key(&st, &p.sp_entity_id, "next").await?;
    Ok(Json(key_view(&k)))
}

/// `POST /api/v1/saml/sp-keys/{kid}/activate`: the next key signs from now on; the old one retires.
pub async fn activate_key(
    State(st): State<AppState>,
    Path(kid): Path<String>,
) -> ApiResult<Json<Items<SpKeyView>>> {
    let mut tx = st.pool.begin().await?;
    if !saml::activate_sp_key(&mut tx, st.tenant_id, &kid).await? {
        return Err(ApiError::Conflict(format!("`{kid}` isn't the next key")));
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor(),
        "saml.sp_key.activated",
        &format!("saml_sp_key:{kid}"),
        json!({"kid": kid}),
    )
    .await?;
    tx.commit().await?;
    list_keys(State(st)).await
}

/// `POST /api/v1/saml/sp-keys/{kid}/retire`: delete a retiring (or unused next) key's private half.
pub async fn retire_key(
    State(st): State<AppState>,
    Path(kid): Path<String>,
) -> ApiResult<Json<Items<SpKeyView>>> {
    let mut tx = st.pool.begin().await?;
    if !saml::retire_sp_key(&mut tx, st.tenant_id, &kid).await? {
        return Err(ApiError::Conflict(format!(
            "`{kid}` is the active key or retired already"
        )));
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor(),
        "saml.sp_key.retired",
        &format!("saml_sp_key:{kid}"),
        json!({"kid": kid}),
    )
    .await?;
    tx.commit().await?;
    list_keys(State(st)).await
}

// ---- public: metadata, login, ACS ----

/// `GET /api/v1/saml/metadata` (public): MyDM's SP metadata with the active and next certificates.
/// The active one is listed for encryption too when the provider's settings say so.
pub async fn metadata(State(st): State<AppState>) -> ApiResult<Response> {
    let p = saml::get(&st.pool, st.tenant_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let keys = saml::sp_keys(&st.pool, st.tenant_id).await?;
    let mut certs: Vec<(u8, String)> = keys
        .iter()
        .filter_map(|k| {
            let order = match k.status.as_str() {
                "active" => 0,
                "next" => 1,
                "retiring" => 2,
                _ => return None,
            };
            k.certificate
                .as_deref()
                .map(|c| (order, base64::engine::general_purpose::STANDARD.encode(c)))
        })
        .collect();
    certs.sort();
    // Only on request: an identity provider that reads this again may start encrypting by itself.
    let encryption = certs
        .iter()
        .find(|(order, _)| *order == 0 && p.assertion_encryption != "accept")
        .map(|(_, c)| c.clone());
    let certs: Vec<String> = certs.into_iter().map(|(_, c)| c).collect();
    Ok((
        [
            (header::CONTENT_TYPE, "application/samlmetadata+xml"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        mdm_saml::sp_metadata(&p.sp_entity_id, &p.acs_url, &certs, encryption.as_deref()),
    )
        .into_response())
}

/// `GET /api/v1/auth/saml/login` (public): to the identity provider.
pub async fn login(State(st): State<AppState>) -> ApiResult<Response> {
    let url = authorize_url(&st, st.tenant_id, None, None).await?;
    Ok(Redirect::to(url.as_str()).into_response())
}

/// The identity provider's sign-in address with a signed AuthnRequest; for a step-up of session
/// `step_up` or a sign-in on the broker's page for request `broker`, `ForceAuthn` makes it ask
/// again.
pub(crate) async fn authorize_url(
    st: &AppState,
    tenant_id: Uuid,
    step_up: Option<Uuid>,
    broker: Option<Uuid>,
) -> ApiResult<reqwest::Url> {
    let p = saml::get(&st.pool, tenant_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let sso = p
        .saml_sso_url
        .clone()
        .ok_or_else(|| ApiError::Unavailable("the SAML provider has no sign-in address".into()))?;
    let key = active_key(st, tenant_id).await?;
    let request_id = mdm_saml::new_id();
    let state = {
        use rand::RngCore;
        let mut b = [0u8; 24];
        rand::rngs::OsRng.fill_bytes(&mut b);
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
    };
    saml::start_login(&st.pool, tenant_id, &state, &request_id, step_up, broker).await?;
    let req = mdm_saml::AuthnRequest {
        id: &request_id,
        issue_instant: Utc::now(),
        destination: &sso,
        acs_url: &p.acs_url,
        sp_entity_id: &p.sp_entity_id,
        force_authn: step_up.is_some() || broker.is_some(),
    };
    let url = req
        .redirect_url(&state, &key)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("{e}")))?;
    reqwest::Url::parse(&url).map_err(|e| ApiError::Unavailable(e.to_string()))
}

async fn active_key(st: &AppState, tenant: Uuid) -> ApiResult<mdm_saml::SpKey> {
    let k = saml::sp_keys(&st.pool, tenant)
        .await?
        .into_iter()
        .find(|k| k.status == "active")
        .ok_or_else(|| ApiError::Unavailable("MyDM has no active SAML signing key".into()))?;
    let wrapped = k.wrapped_key.ok_or_else(|| {
        ApiError::Internal(anyhow::anyhow!("active SAML key without its private half"))
    })?;
    let der = kek(st)?
        .open(&key_aad(tenant, &k.kid), &String::from_utf8_lossy(&wrapped))
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("SAML key: {e}")))?;
    mdm_saml::SpKey::from_pkcs8_der(&der).map_err(|e| ApiError::Internal(anyhow::anyhow!("{e}")))
}

/// Every key of ours that isn't retired, for opening an encrypted assertion: during a change the
/// identity provider may still encrypt to the old one. A key that can't be read is left out, so it
/// never stops a plain sign-in.
async fn opening_keys(st: &AppState, tenant: Uuid) -> ApiResult<Vec<mdm_saml::SpKey>> {
    let kek = kek(st)?;
    let mut out = Vec::new();
    for k in saml::sp_keys(&st.pool, tenant).await? {
        if !matches!(k.status.as_str(), "active" | "next" | "retiring") {
            continue;
        }
        let Some(wrapped) = k.wrapped_key else {
            continue;
        };
        let key = kek
            .open(&key_aad(tenant, &k.kid), &String::from_utf8_lossy(&wrapped))
            .ok()
            .and_then(|der| mdm_saml::SpKey::from_pkcs8_der(&der).ok());
        match key {
            Some(key) => out.push(key),
            None => tracing::warn!(%tenant, kid = %k.kid, "can't read a SAML key"),
        }
    }
    Ok(out)
}

#[derive(Deserialize)]
pub struct AcsForm {
    #[serde(rename = "SAMLResponse")]
    saml_response: String,
    #[serde(rename = "RelayState", default)]
    relay_state: Option<String>,
}

/// `POST /api/v1/saml/acs` (public): the identity provider's answer.
pub async fn acs(State(st): State<AppState>, Form(f): Form<AcsForm>) -> Response {
    let login = match f.relay_state.as_deref() {
        Some(s) if !s.is_empty() && s.len() <= 200 => saml::take_login(&st.pool, s).await,
        _ => Ok(None),
    };
    let login = match login {
        Ok(Some(l)) => l,
        Ok(None) => return refused("this sign-in link expired; try again"),
        Err(e) => {
            tracing::warn!(error = %e, "SAML sign-in");
            return refused("sign-in failed");
        }
    };
    let broker = login.signin_request_id;
    let done = finish(&st, &login, &f.saml_response).await;
    if broker.is_none() {
        if let Err(e) = &done {
            return match e {
                ApiError::Forbidden { message, .. } => refused(message),
                e => {
                    tracing::warn!(error = %e, "SAML sign-in failed");
                    refused("sign-in failed")
                }
            };
        }
    }
    console_oidc::respond(&st, broker, done, "SAML").await
}

/// A refused answer: 403 (so failed attempts count towards the sign-in limit), with the console's
/// sign-in page and the reason.
fn refused(msg: &str) -> Response {
    let to = format!("/#/signin?error={}", console_oidc::urlencode(msg));
    (
        StatusCode::FORBIDDEN,
        [(header::CACHE_CONTROL, "no-store")],
        axum::response::Html(format!(
            "<!doctype html><meta charset=utf-8><meta http-equiv=refresh content=\"0;url={to}\"><title>MyDM</title><p><a href=\"{to}\">Back to the sign-in page</a></p>"
        )),
    )
        .into_response()
}

async fn finish(st: &AppState, login: &saml::Login, response: &str) -> ApiResult<Finished> {
    let tenant = login.tenant_id;
    let p = saml::get(&st.pool, tenant)
        .await?
        .ok_or_else(|| forbidden("SAML sign-in isn't configured"))?;
    let certs: Vec<Certificate> = stored_certs(&p.saml_idp_certs)
        .into_iter()
        .map(|(c, _)| c)
        .collect();
    let keys = opening_keys(st, tenant).await?;
    let forced = login.step_up_session.is_some() || login.signin_request_id.is_some();
    let ex = mdm_saml::Expect {
        sp_entity_id: &p.sp_entity_id,
        acs_url: &p.acs_url,
        idp_entity_id: &p.issuer,
        certs: &certs,
        request_id: &login.request_id,
        now: Utc::now(),
        authn_not_before: forced.then_some(login.created_at),
        decrypt_keys: &keys,
        require_encrypted: p.assertion_encryption == "require",
    };
    let no_sooner = tokio::time::Instant::now() + REFUSAL_FLOOR;
    let a = match mdm_saml::check_post(response, &ex) {
        Ok(a) => a,
        Err(e) => {
            let reason = e.to_string();
            let mut tx = st.pool.begin().await?;
            audit::append(
                &mut tx,
                tenant,
                "system:saml",
                "saml.response_refused",
                "saml",
                json!({"reason": reason}),
            )
            .await?;
            tx.commit().await?;
            tracing::info!(reason = %reason, "SAML response refused");
            tokio::time::sleep_until(no_sooner).await;
            return Err(match e {
                mdm_saml::Error::Status(_) => {
                    forbidden("the identity provider refused the sign-in")
                }
                mdm_saml::Error::Rejected(m) if m.contains("didn't ask for the password again") => {
                    forbidden("the identity provider did not ask for the password again")
                }
                _ => forbidden("the identity provider's answer was refused; see the audit log"),
            });
        }
    };
    if !saml::remember_assertion(&st.pool, tenant, &a.issuer, &a.id, a.expires).await? {
        let mut tx = st.pool.begin().await?;
        audit::append(
            &mut tx,
            tenant,
            "system:saml",
            "saml.response_refused",
            "saml",
            json!({"reason": "assertion used before (replay)", "assertion_id": a.id}),
        )
        .await?;
        tx.commit().await?;
        return Err(forbidden("this sign-in was used already; sign in again"));
    }
    let who = person(&p, &a)?;
    if login.signin_request_id.is_some() {
        return Ok(Finished::Broker(who));
    }
    if let Some(sid) = login.step_up_session {
        let limits = crate::settings::values(st).await?;
        let fresh = fresh_enough(
            a.authn_instant,
            login.created_at,
            limits.int("auth.step_up_minutes"),
        );
        return console_oidc::step_up_done(st, tenant, sid, &who.subject, "saml", fresh).await;
    }
    console_oidc::new_session(st, tenant, who, "saml").await
}

/// A step-up counts when the identity provider signed the person in after the request was made
/// (within the skew) and not longer ago than the step-up window.
fn fresh_enough(authn: DateTime<Utc>, requested: DateTime<Utc>, minutes: i64) -> bool {
    let skew = Duration::seconds(mdm_saml::response::SKEW_SECS);
    authn >= requested - skew && Utc::now() - authn <= Duration::minutes(minutes)
}

/// The person the assertion names, as MyDM keys them.
fn person(p: &saml::SamlProvider, a: &mdm_saml::Assertion) -> ApiResult<Person> {
    let subject = if p.subject_mode == "entra_oid" {
        match (a.first(ENTRA_TENANT), a.first(ENTRA_OID)) {
            (Some(t), Some(o)) => format!("oid:{t}:{o}"),
            _ => {
                return Err(forbidden(
                    "the Entra ID answer has no tenantid and objectidentifier claims",
                ))
            }
        }
    } else if p.user_id_attribute.is_empty() {
        format!("saml:{}", a.name_id)
    } else {
        format!(
            "saml:{}",
            a.first(&p.user_id_attribute)
                .ok_or_else(|| forbidden("the answer lacks the user ID attribute"))?
        )
    };
    let groups = a.values(&p.groups_attribute);
    if groups.is_empty() && a.first(ENTRA_GROUPS_LINK).is_some() {
        return Err(forbidden(
            "Entra ID left your groups out (too many); map app roles instead",
        ));
    }
    let email = a.first(&p.email_attribute);
    let name = a.first(&p.name_attribute);
    Ok(Person {
        display: email.clone().or(name).unwrap_or_else(|| a.name_id.clone()),
        upn: email.clone(),
        email,
        groups,
        roles: a.values(&p.roles_attribute),
        groups_source: "token",
        subject,
    })
}
