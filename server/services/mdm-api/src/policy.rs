// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Policies, group assignments, commands, offline unlock codes and signing
//! keys (PLAN.md "Policy model", "Key inventory and rotation"; contracts v1).
//!
//! Every write and its audit entry share one transaction. Signing happens
//! inside that transaction too, so a failed signature leaves nothing behind.

use crate::key_approval::{gate, Held, Op, Run};
use crate::AppState;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Duration, Utc};
use mdm_core::{
    envelope::{parse_payload, Envelope},
    keys::{KeyRole, PayloadType},
    platform::Platform,
    policy::{
        split_type, Command, CommandType, GroupManifest, PolicyRef, PolicyVersion, Setting,
        COMMAND_FORMAT, GROUP_MANIFEST_FORMAT, POLICY_FORMAT,
    },
    unlock,
};
use mdm_db::{audit, commands, devices, groups, keys as dbkeys, policies};
use mdm_http::{check_len, page_limit, ApiError, ApiResult};
use mdm_signer::{Signer, SignerError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::PgConnection;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;
use uuid::Uuid;

mod embedded {
    include!(concat!(env!("OUT_DIR"), "/schemas.rs"));
}
pub use embedded::{APP_TEMPLATES, POLICY_TEMPLATES, SETTING_SCHEMAS, USER_SYNC_APPS};

fn validators() -> &'static BTreeMap<&'static str, jsonschema::Validator> {
    static V: OnceLock<BTreeMap<&'static str, jsonschema::Validator>> = OnceLock::new();
    V.get_or_init(|| {
        SETTING_SCHEMAS
            .iter()
            .map(|(name, text)| {
                let schema: Value = serde_json::from_str(text).expect("embedded schema is JSON");
                let v = jsonschema::draft202012::new(&schema).expect("embedded schema compiles");
                (*name, v)
            })
            .collect()
    })
}

/// Prepare the setting schemas in the background. It takes a moment, and the first policy that
/// is published would otherwise hold a request thread for it.
pub fn prepare_schemas() {
    std::mem::drop(tokio::task::spawn_blocking(|| validators().len()));
}

/// Setting type names and their majors, for discovery and the console.
pub fn setting_types() -> BTreeMap<String, Vec<u32>> {
    let mut m: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    for (t, _) in SETTING_SCHEMAS {
        if let (name, Some(major)) = split_type(t) {
            m.entry(name.to_string()).or_default().push(major);
        }
    }
    m
}

/// `GET /api/v1/setting-types`: every setting schema the server validates against, so the console
/// builds its forms from the same schemas (PLAN.md, "everything is a plugin with a JSON Schema").
/// The schema files are sent as written, so the console shows properties in the order the schema
/// lists them (a parsed `Value` would sort them alphabetically).
pub async fn list_setting_types() -> impl axum::response::IntoResponse {
    static BODY: OnceLock<String> = OnceLock::new();
    let body = BODY.get_or_init(|| {
        let items: Vec<String> = SETTING_SCHEMAS
            .iter()
            .filter(|(_, text)| serde_json::from_str::<Value>(text).is_ok())
            .map(|(t, text)| format!(r#"{{"type":{},"schema":{}}}"#, json!(t), text.trim()))
            .collect();
        format!(r#"{{"items":[{}]}}"#, items.join(","))
    });
    (
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        body.as_str(),
    )
}

/// `GET /api/v1/policy-templates`: ready-made policies the console offers as a starting point
/// (schema/templates). A template is only a list of settings: the console creates a policy from it
/// and publishes it like any other, so it is validated, signed and versioned as usual. Sent as
/// written, like the setting schemas, to keep the order of their settings.
///
/// `?summary=true` (added with the CIS hardening templates, whose compliance profiles make the
/// full list several megabytes) leaves out `settings` and adds `setting_count`, `rule_count`
/// and the `benchmark` of a template's compliance profile; the console then fetches one template
/// with [`get_policy_template`]. Without it the answer is unchanged (rule 1: additive only).
pub async fn list_policy_templates(
    Query(q): Query<TemplateQuery>,
) -> impl axum::response::IntoResponse {
    static FULL: OnceLock<String> = OnceLock::new();
    static SUMMARY: OnceLock<String> = OnceLock::new();
    let body = if q.summary {
        SUMMARY.get_or_init(|| {
            let items: Vec<Value> = POLICY_TEMPLATES
                .iter()
                .filter_map(|(_, text)| serde_json::from_str::<Value>(text).ok())
                .map(|t| template_summary(&t))
                .collect();
            json!({ "items": items }).to_string()
        })
    } else {
        FULL.get_or_init(|| {
            let items: Vec<&str> = POLICY_TEMPLATES
                .iter()
                .filter(|(_, text)| serde_json::from_str::<Value>(text).is_ok())
                .map(|(_, text)| text.trim())
                .collect();
            format!(r#"{{"items":[{}]}}"#, items.join(","))
        })
    };
    (
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        body.as_str(),
    )
}

#[derive(Debug, Default, Deserialize)]
pub struct TemplateQuery {
    #[serde(default)]
    summary: bool,
}

/// A template without its settings: what the console's template cards show.
fn template_summary(t: &Value) -> Value {
    let settings = t["settings"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let profile = settings
        .iter()
        .find(|s| {
            s["type"]
                .as_str()
                .is_some_and(mdm_core::compliance::setting::is_profile_setting)
        })
        .map(|s| &s["value"]["profile"]);
    let mut out = serde_json::Map::new();
    for k in ["id", "name", "description", "category", "platforms"] {
        if let Some(v) = t.get(k) {
            out.insert(k.into(), v.clone());
        }
    }
    out.insert("setting_count".into(), json!(settings.len()));
    out.insert(
        "rule_count".into(),
        json!(profile
            .and_then(|p| p["rules"].as_array())
            .map_or(0, Vec::len)),
    );
    if let Some(b) = profile.map(|p| &p["benchmark"]).filter(|b| b.is_object()) {
        out.insert("benchmark".into(), b.clone());
    }
    Value::Object(out)
}

/// `GET /api/v1/policy-templates/{id}`: one template, as written.
pub async fn get_policy_template(
    Path(id): Path<String>,
) -> ApiResult<impl axum::response::IntoResponse> {
    let text = POLICY_TEMPLATES
        .iter()
        .find(|(name, _)| *name == id)
        .map(|(_, text)| text.trim())
        .ok_or(ApiError::NotFound)?;
    Ok((
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        text,
    ))
}

/// `NOTIFY mdm_push` inside the caller's transaction (PLAN.md: PostgreSQL LISTEN/NOTIFY instead of
/// a message bus). Lost or late notifications only delay devices until their next sync.
pub async fn push(conn: &mut sqlx::PgConnection, payload: Value) -> ApiResult<()> {
    sqlx::query("SELECT pg_notify('mdm_push', $1)")
        .bind(payload.to_string())
        .execute(conn)
        .await?;
    Ok(())
}

pub(crate) fn signer(st: &AppState) -> ApiResult<&Signer> {
    st.signer
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("signing is not configured (MDM_KEK)".into()))
}

pub(crate) fn signer_err(e: SignerError) -> ApiError {
    match e {
        SignerError::Db(e) => ApiError::Db(e),
        SignerError::NoActiveKey(_) | SignerError::NotInManifest(_) => {
            ApiError::Conflict(e.to_string())
        }
        SignerError::Manifest(_) | SignerError::ManifestRule(_) => {
            ApiError::BadRequest(e.to_string())
        }
        other => ApiError::Internal(anyhow::anyhow!(other)),
    }
}

/// The hash of the signed payload, for the audit log: before a new key signs a stored envelope
/// again, it is compared with this one (`mdm_signer::resign`).
fn payload_sha256(env: &Envelope) -> ApiResult<String> {
    env.payload_sha256()
        .map_err(|e| ApiError::Internal(e.into()))
}

/// Platforms a setting type's schema declares in `x-platforms`, if any.
pub(crate) fn schema_platforms(setting_type: &str) -> Option<Vec<Platform>> {
    static P: OnceLock<BTreeMap<&'static str, Vec<Platform>>> = OnceLock::new();
    P.get_or_init(|| {
        SETTING_SCHEMAS
            .iter()
            .filter_map(|(t, text)| {
                let v: Value = serde_json::from_str(text).ok()?;
                let list: Vec<Platform> =
                    serde_json::from_value(v.get("x-platforms")?.clone()).ok()?;
                Some((*t, list))
            })
            .collect()
    })
    .get(setting_type)
    .cloned()
}

/// A setting published without `platforms` gets the platforms its schema is for, so devices of
/// other platforms drop it in the merge (contract §5.3 step 1) instead of reporting it
/// `unsupported`. Settings for every platform (`mdm.agent_config`) stay empty = all, and an
/// explicit list from the caller is kept. (PLAN.md, "Policies".)
pub fn default_platforms(s: &mut Setting) {
    if !s.platforms.is_empty() {
        return;
    }
    if let Some(list) = schema_platforms(&s.setting_type) {
        let all = [
            Platform::Windows,
            Platform::Linux,
            Platform::Android,
            Platform::Freebsd,
        ];
        if !list.is_empty() && !all.iter().all(|p| list.contains(p)) {
            s.platforms = list;
        }
    }
}

/// Validate one setting against its embedded schema.
pub fn validate_setting(s: &Setting) -> Result<(), String> {
    let (name, major) = split_type(&s.setting_type);
    if major.is_none() || name.is_empty() {
        return Err(format!(
            "setting type `{}` must be <name>@<major>",
            s.setting_type
        ));
    }
    if s.id.is_empty() || s.id.len() > 128 {
        return Err(format!("{}: id must be 1-128 characters", s.setting_type));
    }
    if s.scope == mdm_core::policy::Scope::Unknown {
        return Err(format!("{}: unknown scope", s.setting_type));
    }
    let v = validators()
        .get(s.setting_type.as_str())
        .ok_or_else(|| format!("unknown setting type `{}`", s.setting_type))?;
    let errors: Vec<String> = v
        .iter_errors(&s.value)
        .take(5)
        .map(|e| format!("{} at {}", e, e.instance_path))
        .collect();
    if !errors.is_empty() {
        return Err(format!(
            "{} `{}`: {}",
            s.setting_type,
            s.id,
            errors.join("; ")
        ));
    }
    // Windows and Linux services: critical ones, drivers, SDDL rules (§26.1, §52.1). Warnings are
    // confirmed only on the publish endpoint (`service_warnings`), so rollouts that re-sign a
    // policy never stop on them.
    if let Some(r) = check_service(&s.setting_type, &s.id, &s.value) {
        r.map_err(|e| format!("{} `{}`: {e}", s.setting_type, s.id))?;
    }
    // Compliance profiles: rule ids, check fields and tailoring beyond the JSON Schema
    // (docs/contracts/v1.md §20).
    if mdm_core::compliance::setting::is_profile_setting(&s.setting_type) {
        let c: mdm_core::compliance::setting::ComplianceSetting =
            serde_json::from_value(s.value.clone())
                .map_err(|e| format!("{} `{}`: {e}", s.setting_type, s.id))?;
        c.validate()
            .map_err(|e| format!("{} `{}`: {e}", s.setting_type, s.id))?;
        // Each fix is a value of another setting type, applied as is by its plugin: it must
        // pass that type's schema too.
        for rule in &c.profile.rules {
            let Some(r) = &rule.remediation else { continue };
            let v = validators().get(r.setting_type.as_str()).ok_or_else(|| {
                format!(
                    "{} `{}`: rule `{}`: unknown remediation type `{}`",
                    s.setting_type, s.id, rule.id, r.setting_type
                )
            })?;
            if let Some(e) = v.iter_errors(&r.value).next() {
                return Err(format!(
                    "{} `{}`: rule `{}`: remediation {}: {} at {}",
                    s.setting_type, s.id, rule.id, r.setting_type, e, e.instance_path
                ));
            }
            let mut id = r.value["name"].as_str().unwrap_or_default().to_string();
            if r.setting_type == mdm_core::services::SETTING_TYPE {
                id.make_ascii_lowercase();
            }
            if let Some(Err(e)) = check_service(&r.setting_type, &id, &r.value) {
                return Err(format!(
                    "{} `{}`: rule `{}`: remediation: {e}",
                    s.setting_type, s.id, rule.id
                ));
            }
        }
    }
    Ok(())
}

/// The checks of a setting that manages one service, beyond its schema: `Ok` carries what an
/// admin must confirm, `Err` a refusal; `None` for every other setting type.
fn check_service(
    setting_type: &str,
    id: &str,
    value: &serde_json::Value,
) -> Option<Result<Vec<String>, String>> {
    match setting_type {
        mdm_core::services::SETTING_TYPE => Some(mdm_core::services::check_setting(id, value)),
        mdm_core::systemd_units::SETTING_TYPE => {
            Some(mdm_core::systemd_units::check_setting(id, value))
        }
        _ => None,
    }
}

// ---- policies -------------------------------------------------------------------

#[derive(Deserialize)]
pub struct CreatePolicy {
    name: String,
    #[serde(default)]
    description: Option<String>,
}

#[derive(Deserialize)]
pub struct UpdatePolicy {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
}

/// `PATCH /api/v1/policies/{id}`: name and description (what the policy is for). Published
/// versions never change.
pub async fn update_policy(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdatePolicy>,
) -> ApiResult<Json<policies::Policy>> {
    let name = body
        .name
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty());
    check_len("name", name, 200)?;
    check_len("description", body.description.as_deref(), 2000)?;
    let mut tx = st.pool.begin().await?;
    refuse_managed(&mut tx, &st, id).await?;
    let n = policies::update_info(&mut tx, st.tenant_id, id, name, body.description.as_deref())
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(d) if d.is_unique_violation() => {
                ApiError::Conflict("a policy with that name already exists".into())
            }
            e => e.into(),
        })?;
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &crate::rbac::actor(),
        "policy.update",
        &format!("policy:{id}"),
        json!({"name": name, "description": body.description}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(
        policies::get(&st.pool, st.tenant_id, id)
            .await?
            .ok_or(ApiError::NotFound)?,
    ))
}

/// `DELETE /api/v1/policies/{id}`: delete (archive) a policy no device group uses
/// (TODO "Test runs clean up after themselves"). Refused while it is assigned to a group, and for
/// the policies the Settings and Driver updates pages keep. Its signed versions stay, so group
/// manifests and history that name it still read.
pub async fn delete_policy(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<policies::Archived>> {
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    refuse_managed(&mut tx, &st, id).await?;
    if mdm_db::default_policies::is_default_policy(&mut tx, st.tenant_id, id).await? {
        return Err(ApiError::Conflict(
            "this is a platform's built-in default policy (it keeps the MyDM agent running); edit it instead of deleting it".into(),
        ));
    }
    if mdm_db::all_groups::get(&mut tx, st.tenant_id, id)
        .await?
        .is_some()
    {
        return Err(ApiError::Conflict(
            "the policy is on every device group: end that on its page and take it off the groups first".into(),
        ));
    }
    let done = match policies::archive(&mut tx, st.tenant_id, id, &actor).await? {
        Ok(d) => d,
        Err(policies::ArchiveRefused::NotFound) => return Err(ApiError::NotFound),
        Err(policies::ArchiveRefused::Assigned(groups)) => {
            return Err(ApiError::Conflict(format!(
                "the policy is assigned to {}: remove it from {} first",
                groups.join(", "),
                if groups.len() == 1 {
                    "that group"
                } else {
                    "those groups"
                }
            )))
        }
    };
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "policy.delete",
        &format!("policy:{id}"),
        serde_json::to_value(&done).map_err(|e| ApiError::Internal(e.into()))?,
    )
    .await?;
    tx.commit().await?;
    Ok(Json(done))
}

pub async fn list_policies(State(st): State<AppState>) -> ApiResult<Json<Vec<policies::Policy>>> {
    Ok(Json(policies::list(&st.pool, st.tenant_id).await?))
}

pub async fn create_policy(
    State(st): State<AppState>,
    Json(body): Json<CreatePolicy>,
) -> ApiResult<(StatusCode, Json<policies::Policy>)> {
    let name = body.name.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest("`name` is required".into()));
    }
    check_len("name", Some(name), 200)?;
    check_len("description", body.description.as_deref(), 2000)?;
    let mut tx = st.pool.begin().await?;
    let p = match policies::create(
        &mut tx,
        st.tenant_id,
        name,
        body.description.as_deref(),
        &crate::rbac::actor(),
    )
    .await
    {
        Ok(p) => p,
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            return Err(ApiError::Conflict(format!(
                "a policy named `{name}` already exists"
            )))
        }
        Err(e) => return Err(e.into()),
    };
    audit::append(
        &mut tx,
        st.tenant_id,
        &crate::rbac::actor(),
        "policy.create",
        &format!("policy:{}", p.id),
        json!({"name": name}),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(p)))
}

#[derive(Serialize)]
pub struct PolicyDetail {
    #[serde(flatten)]
    policy: policies::Policy,
    versions: Vec<VersionSummary>,
}

#[derive(Serialize)]
pub struct VersionSummary {
    version: i64,
    payload_sha256: String,
    kid: String,
    published_by: String,
    published_at: chrono::DateTime<Utc>,
}

pub async fn get_policy(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<PolicyDetail>> {
    let policy = policies::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let versions = policies::versions(&st.pool, st.tenant_id, id)
        .await?
        .into_iter()
        .map(|v| VersionSummary {
            version: v.version,
            payload_sha256: v.payload_sha256,
            kid: v.kid,
            published_by: v.published_by,
            published_at: v.published_at,
        })
        .collect();
    Ok(Json(PolicyDetail { policy, versions }))
}

#[derive(Deserialize, Serialize, Clone)]
pub struct PublishVersion {
    pub settings: Vec<Setting>,
    /// The admin saw and accepts the warnings of settings that turn off a service the system or
    /// MyDM relies on (`windows.service@1`, `linux.systemd_unit@1`; contract §26.4, §52.1). Older consoles don't send it.
    #[serde(default)]
    pub confirm_warnings: bool,
    /// Sign the latest version's content as a new version although nothing changed: only taken
    /// where that version lacks a signature of the active key and MyDM can't add it by itself
    /// (`crate::unpublished`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sign_again: bool,
    /// A stacked policy (docs/design/policy-stacking.md): the layers and exceptions `settings` (its
    /// own settings) sit in. The server resolves it and signs the result. Older consoles don't send it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack: Option<mdm_core::policy_stack::Stack>,
}

/// Warnings an admin must confirm before publishing (contract §26.1): services the catalogue
/// flags `warn` that a setting turns off.
pub fn service_warnings(settings: &[Setting]) -> Vec<String> {
    settings
        .iter()
        .filter_map(|s| check_service(&s.setting_type, &s.id, &s.value)?.ok())
        .flatten()
        .collect()
}

/// `mdm.agent_protection@1` settings that leave a protection off (audited at publish).
fn protection_lowered(settings: &[Setting]) -> Vec<String> {
    settings
        .iter()
        .filter(|s| s.setting_type == mdm_core::services::PROTECTION_TYPE)
        .filter_map(|s| {
            let p: mdm_core::services::AgentProtection =
                serde_json::from_value(s.value.clone()).ok()?;
            let mut off = vec![];
            if !p.service_lock {
                off.push("service_lock");
            }
            if !p.watchdog {
                off.push("watchdog");
            }
            if p.report_only {
                off.push("enforcement (report_only)");
            }
            (!off.is_empty()).then(|| format!("{}: {} off", s.id, off.join(", ")))
        })
        .collect()
}

#[derive(Serialize)]
pub struct PublishedVersion {
    pub policy_id: Uuid,
    pub version: i64,
    pub payload_sha256: String,
    pub kid: String,
    /// What the admin should look at, though it was published: CA certificates the policy already
    /// had that a new policy would be refused.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Publish the next immutable version, signed once with the policy key. `409` when it would say
/// the same as the latest one.
pub async fn publish_version(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<PublishVersion>,
) -> ApiResult<(StatusCode, Json<PublishedVersion>)> {
    let actor = crate::rbac::actor();
    let again = crate::unpublished::refuse_unchanged(&st, id, &body).await?;
    let mut tx = st.pool.begin().await?;
    let published = publish_in(&st, &mut tx, id, body, &actor).await?;
    if again {
        crate::unpublished::note_signed_again(&st, &mut tx, id, published.version, &actor).await?;
    }
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(published)))
}

/// Publish a body as the policy's next version inside the caller's transaction: the warnings
/// check, the managed-policy refusal, signing, and the audit entries. Used by the publish
/// endpoint and by publishing a draft.
pub async fn publish_in(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    id: Uuid,
    body: PublishVersion,
    actor: &str,
) -> ApiResult<PublishedVersion> {
    let mut body = body;
    // A stacked policy: resolve its layers and exceptions into the settings to sign.
    let stacked = match body.stack.take() {
        Some(stack) => {
            refuse_managed(&mut *tx, st, id).await?;
            let (settings, loaded) =
                crate::stacks::prepare(st, &mut *tx, id, &stack, &body.settings).await?;
            body.settings = settings;
            Some(loaded)
        }
        None => None,
    };
    crate::codesign_block::refuse_own(&body.settings)?;
    let warnings = service_warnings(&body.settings);
    if !warnings.is_empty() && !body.confirm_warnings {
        return Err(ApiError::BadRequest(format!(
            "confirm_warnings is needed to publish: {}",
            warnings.join("; ")
        )));
    }
    let lowered = protection_lowered(&body.settings);
    let anyway = crate::cert_trust::trusted_anyway(&body.settings);
    // Before the new version is there to compare with.
    let kept = crate::cert_trust::check(st, id, &body.settings).await?;
    refuse_managed(&mut *tx, st, id).await?;
    let mut published = check_and_sign(st, &mut *tx, id, body.settings, actor).await?;
    published.warnings = kept.warnings;
    if let Some(loaded) = &stacked {
        crate::stacks::record(st, &mut *tx, id, published.version, loaded, actor).await?;
    }
    // Stacks that follow this policy get a draft to bring them up to date (never published here).
    crate::stacks::after_publish(st, &mut *tx, id, published.version, actor).await?;
    if !warnings.is_empty() {
        audit::append(
            &mut *tx,
            st.tenant_id,
            actor,
            "policy.service_warnings_confirmed",
            &format!("policy:{id}"),
            json!({"version": published.version, "warnings": warnings}),
        )
        .await?;
    }
    if !lowered.is_empty() {
        audit::append(
            &mut *tx,
            st.tenant_id,
            actor,
            "policy.agent_protection_lowered",
            &format!("policy:{id}"),
            json!({"version": published.version, "settings": lowered}),
        )
        .await?;
    }
    if !anyway.is_empty() {
        audit::append(
            &mut *tx,
            st.tenant_id,
            actor,
            "policy.certificate_trusted_anyway",
            &format!("policy:{id}"),
            json!({"version": published.version, "certificates": anyway}),
        )
        .await?;
    }
    Ok(published)
}

/// Policies the Settings page keeps (`Settings: <group>`) are changed only there.
pub(crate) async fn refuse_managed(
    tx: &mut sqlx::PgConnection,
    st: &AppState,
    id: Uuid,
) -> ApiResult<()> {
    if mdm_db::settings::is_managed_policy(tx, st.tenant_id, id).await? {
        return Err(ApiError::Conflict(
            "this policy is kept by the Settings page (Devices: agent timing); change the values there"
                .into(),
        ));
    }
    if mdm_db::drivers::is_managed_policy(tx, st.tenant_id, id).await? {
        return Err(ApiError::Conflict(
            "this policy is kept by the Driver updates page; approve or roll back drivers there"
                .into(),
        ));
    }
    if mdm_db::root_policy::is_root_policy(tx, st.tenant_id, id).await? {
        return Err(ApiError::Conflict(
            "this is MyDM's roots policy: the server keeps it current with the certificate authorities and assigns it to every group"
                .into(),
        ));
    }
    if mdm_db::root_policy::is_connection_policy(tx, st.tenant_id, id).await? {
        return Err(ApiError::Conflict(
            "this is MyDM's connection policy: the server keeps it on every group so devices can always reach MyDM; change its addresses on the Settings page"
                .into(),
        ));
    }
    if mdm_db::trace_learning::is_training_policy(tx, st.tenant_id, id).await? {
        return Err(ApiError::Conflict(
            "this policy is kept by app control (training group); change the app list's rule"
                .into(),
        ));
    }
    Ok(())
}

/// Images a branding setting references by SHA-256 (`desktop.branding@1`, `android.branding@1`,
/// `android.kiosk_home@1`):
/// every `sha256` inside the value (PLAN.md, "Branding images").
pub fn image_refs(s: &Setting) -> Vec<String> {
    fn walk(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(o) => {
                if let Some(sha) = o.get("sha256").and_then(Value::as_str) {
                    out.push(sha.to_ascii_lowercase());
                }
                o.values().for_each(|x| walk(x, out));
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
            _ => {}
        }
    }
    let mut out = vec![];
    if matches!(
        s.type_name(),
        "desktop.branding"
            | "android.branding"
            | "android.kiosk_home"
            | "mdm.agent_ui"
            | "linux.k3s"
    ) {
        walk(&s.value, &mut out);
    }
    out.sort();
    out.dedup();
    out
}

/// The server-filled fields of a policy's settings (templates, approvals, app details, architectures, icons,
/// scripts), then every problem that would stop a publish, in order. Publishing refuses on the
/// first; a draft is saved with all of them listed (docs/design/policy-drafts-and-install-plans.md).
pub async fn check_settings(
    st: &AppState,
    id: Uuid,
    settings: Vec<Setting>,
) -> ApiResult<(Vec<Setting>, Vec<String>)> {
    let mut settings = settings;
    crate::admx::expand(st, &mut settings).await?;
    crate::app_control::expand(st, id, &mut settings).await?;
    crate::updates::stamp_approvals(st, id, &mut settings).await?;
    crate::app_details::stamp(st, &mut settings).await?;
    crate::user_copies::stamp(st, &mut settings).await?;
    // After the version code is filled in from the stored file.
    crate::app_force::settle(&mut settings);
    crate::app_arch::stamp(st, &mut settings).await?;
    let helm = crate::helm_apps::stamp(st, &mut settings).await?;
    crate::store_requests::stamp(st, &mut settings).await?;
    crate::web_apps::stamp(st, &mut settings).await?;
    crate::scripts::stamp(st, &mut settings).await?;
    crate::user_sync_apps::stamp(st, &mut settings).await?;
    crate::ports::stamp(id, &mut settings);
    let mut problems = crate::cert_names::stamp(&mut settings);
    problems.extend(crate::app_elevation::stamp(st, id, &mut settings).await?);
    problems.extend(crate::removal_tools::stamp(st, &mut settings).await?);
    problems.extend(crate::sso::device::stamp(st, &mut settings));
    problems.extend(helm);
    problems.extend(crate::cert_trust::check(st, id, &settings).await?.problems);
    if settings.len() > 500 {
        problems.push("at most 500 settings per policy".to_string());
    }
    if let Some(p) = crate::server_access::refuse_in_policy(&settings) {
        problems.push(p);
    }
    problems.extend(crate::archive_apps::conflicts(&settings));
    problems.extend(crate::msix_apps::conflicts(&settings));
    let mut seen = BTreeSet::new();
    for s in &mut settings {
        default_platforms(s);
    }
    for s in &settings {
        if let Some(e) = crate::cert_names::problem(s) {
            problems.push(e);
        } else if let Err(e) = validate_setting(s) {
            problems.push(e);
        } else if let Some(e) = crate::naming::problem(s) {
            problems.push(e);
        } else if let Some(e) = mdm_core::k3s::problem(s.type_name(), &s.value)
            .or_else(|| mdm_core::helm_release::problem(s.type_name(), &s.value))
            .or_else(|| mdm_core::container_update::problem(s.type_name(), &s.value))
            .or_else(|| mdm_core::mapped_drives::problem(s.type_name(), &s.value))
            .or_else(|| mdm_core::shortcuts::problem(s.type_name(), &s.value))
            .or_else(|| mdm_core::app_choices::problem(s.type_name(), &s.value))
        {
            problems.push(format!("{} `{}`: {e}", s.setting_type, s.id));
        } else if s.type_name() == mdm_core::archive_app::TYPE_NAME {
            if let Some(e) = crate::archive_apps::problem(st, &s.value).await {
                problems.push(format!("{} `{}`: {e}", s.setting_type, s.id));
            }
        } else if s.type_name() == mdm_core::msix_app::TYPE_NAME {
            if let Some(e) = crate::msix_apps::problem(st, &s.value).await {
                problems.push(format!("{} `{}`: {e}", s.setting_type, s.id));
            }
        } else if s.setting_type == mdm_core::usb_control::SETTING {
            if let Err(e) = crate::usb_control::check_setting(&s.value) {
                problems.push(format!("{} `{}`: {e}", s.setting_type, s.id));
            }
        } else if s.type_name() == mdm_core::ports::SETTING_NAME {
            if let Err(e) = mdm_core::ports::check(&s.value) {
                problems.push(format!("{} `{}`: {e}", s.setting_type, s.id));
            }
        } else if s.type_name() == mdm_core::network_access::WIFI {
            if let Some(e) = crate::network_certs::problem(st, &s.value).await? {
                problems.push(format!("{} `{}`: {e}", s.setting_type, s.id));
            }
        }
        if s.platforms.contains(&Platform::Unknown) {
            problems.push(format!(
                "{} `{}`: platforms are windows, linux and android",
                s.setting_type, s.id
            ));
        }
        if !seen.insert((s.type_name().to_string(), s.id.clone(), s.scope)) {
            problems.push(format!(
                "setting {} `{}` appears twice",
                s.type_name(),
                s.id
            ));
        }
        // Content is referenced by hash: it must already be in this tenant's store.
        for sha in image_refs(s) {
            if mdm_db::apps::blob(&st.pool, st.tenant_id, &sha)
                .await?
                .is_none()
            {
                problems.push(format!(
                    "{} `{}`: image {sha} is not in the content store",
                    s.setting_type, s.id
                ));
            }
        }
        // The package, and the components installed before it.
        let parts = crate::app_dependencies::held(&s.value);
        let packages = s
            .value
            .pointer("/mdm/sha256")
            .into_iter()
            .chain(
                parts
                    .into_iter()
                    .flatten()
                    .filter_map(|c| c.pointer("/mdm/sha256")),
            )
            .chain(crate::app_dependencies::set_hashes(&s.value))
            .filter_map(Value::as_str);
        for sha in packages {
            if mdm_db::apps::blob(&st.pool, st.tenant_id, sha)
                .await?
                .is_none()
            {
                problems.push(format!(
                    "{} `{}`: content {sha} is not in the content store",
                    s.setting_type, s.id
                ));
            }
        }
    }
    Ok((settings, problems))
}

/// A version MyDM makes itself from the latest one (an app added, an update rolled out): checked,
/// signed and stored with its audit entry, inside the caller's transaction. The policy's draft
/// takes the change along, so it can still be published ([`crate::policy_drafts::carry`]).
pub async fn sign_policy_version(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    id: Uuid,
    settings: Vec<Setting>,
    actor: &str,
) -> ApiResult<PublishedVersion> {
    let published = check_and_sign(st, &mut *tx, id, settings, actor).await?;
    crate::policy_drafts::carry(st, tx, id, published.version, actor).await?;
    Ok(published)
}

/// Validate settings, sign the policy's next version and store it with its audit entry, inside
/// the caller's transaction.
async fn check_and_sign(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    id: Uuid,
    settings: Vec<Setting>,
    actor: &str,
) -> ApiResult<PublishedVersion> {
    signer(st)?;
    let held = crate::app_elevation::held(st, id).await?;
    let (settings, problems) = check_settings(st, id, settings).await?;
    if let Some(p) = problems.into_iter().next() {
        return Err(ApiError::BadRequest(p));
    }
    let signed = settings.clone();
    let published = sign_settings(st, tx, id, settings, actor).await?;
    // Apps that start as administrator without asking: who changed it and why.
    crate::app_elevation::audit(st, tx, id, published.version, &held, &signed, actor).await?;
    Ok(published)
}

/// The signing half of [`sign_policy_version`]: `settings` are signed exactly as given, without
/// filling in what the catalogues say now. Only for settings taken from a published version.
pub(crate) async fn sign_settings(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    id: Uuid,
    settings: Vec<Setting>,
    actor: &str,
) -> ApiResult<PublishedVersion> {
    let signer = signer(st)?;
    let policy = policies::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let version = policies::next_version(&mut *tx, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let payload = PolicyVersion {
        format: POLICY_FORMAT.into(),
        tenant_id: st.tenant_id,
        policy_id: id,
        version,
        name: policy.name.clone(),
        published_at: now_secs(),
        settings,
    };
    let env = signer
        .sign(st.tenant_id, PayloadType::PolicyVersion, &payload)
        .await
        .map_err(signer_err)?;
    let sha = payload_sha256(&env)?;
    // Android apps that go back to the approved version, which deletes their data: confirmed.
    let deletes_data: Vec<&str> = payload
        .settings
        .iter()
        .filter_map(|s| mdm_core::app_choices::deletes_data(s.type_name(), &s.value))
        .collect();
    let mut entry = json!({"version": version, "sha256": sha, "kid": env.kid, "settings": payload.settings.len()});
    if !deletes_data.is_empty() {
        entry["android_data_loss_confirmed"] = json!(deletes_data);
    }
    policies::insert_version(
        &mut *tx,
        st.tenant_id,
        id,
        version,
        &sha,
        &json!(env),
        &env.kid,
        actor,
    )
    .await?;
    audit::append(
        &mut *tx,
        st.tenant_id,
        actor,
        "policy.publish",
        &format!("policy:{id}"),
        entry,
    )
    .await?;
    Ok(PublishedVersion {
        policy_id: id,
        version,
        payload_sha256: sha,
        kid: env.kid,
        warnings: vec![],
    })
}

/// A published policy version with its decoded payload.
#[derive(Serialize)]
pub struct VersionView {
    pub version: i64,
    pub payload_sha256: String,
    pub kid: String,
    pub published_by: String,
    pub published_at: DateTime<Utc>,
    pub policy: Value,
    pub envelope: Value,
    /// A stacked version's layers, exceptions and own settings (docs/design/policy-stacking.md);
    /// absent for a plain policy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stack: Option<Value>,
}

/// A group's assignments and the revision of its latest signed manifest.
#[derive(Serialize)]
pub struct GroupPolicies {
    pub revision: Option<i64>,
    pub assignments: Vec<policies::Assignment>,
    /// Policies that are on every device group (docs/design/policies-on-every-device-group.md)
    /// and whether this group is an exception; absent without any.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub all_groups: Vec<mdm_db::all_groups::OnGroup>,
}

/// A group manifest just signed.
#[derive(Serialize)]
pub struct SignedAssignments {
    pub revision: i64,
    pub assignments: Vec<mdm_core::policy::PolicyRef>,
    pub kid: String,
}

/// Answer of the offline unlock page.
#[derive(Serialize)]
pub struct UnlockAnswer {
    pub device_id: Uuid,
    pub action: String,
    pub challenge: String,
    pub code: String,
}

/// The version a key manifest was published as.
#[derive(Serialize)]
pub struct ManifestVersion {
    pub version: i64,
}

/// The latest published key manifest.
#[derive(Serialize)]
pub struct LatestManifest {
    pub version: i64,
    pub envelope: Value,
}

pub async fn get_version(
    State(st): State<AppState>,
    Path((id, version)): Path<(Uuid, i64)>,
) -> ApiResult<Json<VersionView>> {
    let mut conn = st.pool.acquire().await?;
    let row = policies::version(&mut conn, st.tenant_id, id, version)
        .await?
        .ok_or(ApiError::NotFound)?;
    let env: Envelope =
        serde_json::from_value(row.envelope.clone()).map_err(|e| ApiError::Internal(e.into()))?;
    let payload: Value = parse_payload(
        &env.payload_bytes()
            .map_err(|e| ApiError::Internal(e.into()))?,
    )
    .map_err(|e| ApiError::Internal(e.into()))?;
    let stack = mdm_db::policy_stacks::stack_of(&mut conn, st.tenant_id, id, version).await?;
    Ok(Json(VersionView {
        stack,
        version: row.version,
        payload_sha256: row.payload_sha256,
        kid: row.kid,
        published_by: row.published_by,
        published_at: row.published_at,
        policy: payload,
        envelope: row.envelope,
    }))
}

fn now_secs() -> chrono::DateTime<Utc> {
    use chrono::Timelike;
    let n = Utc::now();
    n.with_nanosecond(0).unwrap_or(n)
}

// ---- group assignments ------------------------------------------------------------

#[derive(Deserialize)]
pub struct AssignmentIn {
    policy_id: Uuid,
    version: i64,
    #[serde(default)]
    priority: i32,
}

#[derive(Deserialize)]
pub struct Assign {
    assignments: Vec<AssignmentIn>,
}

pub async fn get_group_policies(
    State(st): State<AppState>,
    Path(group_id): Path<Uuid>,
) -> ApiResult<Json<GroupPolicies>> {
    let mut conn = st.pool.acquire().await?;
    if !groups::exists(&mut conn, st.tenant_id, group_id).await? {
        return Err(ApiError::NotFound);
    }
    Ok(Json(policies_of(&st, &mut conn, group_id).await?))
}

/// What is assigned to a group of either kind, with its manifest revision. On the caller's
/// connection: the console asks for every group at once, and requests that hold one connection
/// while they wait for another stop the whole API when the pool is empty.
pub(crate) async fn policies_of(
    st: &AppState,
    conn: &mut sqlx::PgConnection,
    group_id: Uuid,
) -> ApiResult<GroupPolicies> {
    let a = policies::assignments(&mut *conn, st.tenant_id, group_id).await?;
    let rev = policies::latest_group_manifest(&mut *conn, st.tenant_id, group_id)
        .await?
        .map(|m| m.revision);
    Ok(GroupPolicies {
        revision: rev,
        assignments: a,
        all_groups: mdm_db::all_groups::of_group(conn, st.tenant_id, group_id).await?,
    })
}

/// The checks both kinds of groups share: each policy once, live, with that version.
pub(crate) async fn check_assignments(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    body: &Assign,
) -> ApiResult<Vec<(Uuid, i64, i32)>> {
    if body.assignments.len() > 100 {
        return Err(ApiError::BadRequest(
            "at most 100 policies per group".into(),
        ));
    }
    let mut ids = BTreeSet::new();
    for a in &body.assignments {
        if !ids.insert(a.policy_id) {
            return Err(ApiError::BadRequest(format!(
                "policy {} is assigned twice",
                a.policy_id
            )));
        }
        if !policies::is_live(&mut *tx, st.tenant_id, a.policy_id).await? {
            return Err(ApiError::BadRequest(format!(
                "policy {} does not exist or was deleted",
                a.policy_id
            )));
        }
        if policies::version(&mut *tx, st.tenant_id, a.policy_id, a.version)
            .await?
            .is_none()
        {
            return Err(ApiError::BadRequest(format!(
                "policy {} has no version {}",
                a.policy_id, a.version
            )));
        }
    }
    Ok(body
        .assignments
        .iter()
        .map(|a| (a.policy_id, a.version, a.priority))
        .collect())
}

/// Replace a group's assignments (assign, unassign, roll back) and sign the
/// group's next manifest revision.
pub async fn put_group_policies(
    State(st): State<AppState>,
    Path(group_id): Path<Uuid>,
    Json(body): Json<Assign>,
) -> ApiResult<Json<SignedAssignments>> {
    signer(&st)?;
    let mut tx = st.pool.begin().await?;
    if !groups::exists(&mut tx, st.tenant_id, group_id).await? {
        return Err(ApiError::NotFound);
    }
    let mut items = check_assignments(&st, &mut tx, &body).await?;
    policies::lock_group(&mut tx, st.tenant_id, group_id).await?;
    crate::all_groups::check_group(&st, &mut tx, group_id, &items).await?;
    // The group's Settings policy stays assigned at priority 0 (an older version may be picked
    // to roll it back, but it can't be dropped or raised above an admin's policies).
    // The same for the group's Drivers policy (Driver updates page).
    let managed: Vec<Uuid> = mdm_db::settings::managed_policy(&mut tx, st.tenant_id, group_id)
        .await?
        .map(|m| m.policy_id)
        .into_iter()
        .chain(
            mdm_db::drivers::managed_policy(&mut tx, st.tenant_id, group_id)
                .await?
                .map(|m| m.policy_id),
        )
        .collect();
    for i in items.iter_mut().filter(|i| managed.contains(&i.0)) {
        i.2 = 0;
    }
    for m in &managed {
        if !items.iter().any(|i| i.0 == *m) {
            if let Some(a) = policies::assignments(&mut tx, st.tenant_id, group_id)
                .await?
                .into_iter()
                .find(|a| a.policy_id == *m)
            {
                items.push((a.policy_id, a.version, 0));
            }
        }
    }
    let out = sign_group_assignments(&st, &mut tx, group_id, &items, &crate::rbac::actor()).await?;
    tx.commit().await?;
    Ok(Json(out))
}

/// Replace a group's assignments, sign its next manifest revision, audit it and nudge its
/// devices, inside the caller's transaction (assignment endpoint and app-update rollouts). Every
/// device group carries MyDM's roots and connection policy and the policies admins put on every
/// group ([`crate::all_groups`]); user groups are checked and keep one
/// version per policy ([`crate::user_groups`]).
pub async fn sign_group_assignments(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    group_id: Uuid,
    items: &[(Uuid, i64, i32)],
    actor: &str,
) -> ApiResult<SignedAssignments> {
    if groups::kind(&mut *tx, st.tenant_id, group_id)
        .await?
        .as_deref()
        == Some("user")
    {
        return crate::user_groups::sign(st, tx, group_id, items, actor).await;
    }
    crate::user_groups::refuse_in_device_group(st, &mut *tx, items).await?;
    // Before the marks are read: a mark set meanwhile is then either seen here or signed after.
    policies::lock_group(&mut *tx, st.tenant_id, group_id).await?;
    let items = crate::all_groups::with_marked(&mut *tx, st.tenant_id, group_id, items).await?;
    let items = crate::default_policies::with_roots(&mut *tx, st.tenant_id, &items).await?;
    let out = sign_assignments(st, &mut *tx, group_id, &items, actor).await?;
    push(&mut *tx, json!({"kind": "policy", "tenant_id": st.tenant_id, "group_id": group_id, "revision": out.revision})).await?;
    Ok(out)
}

/// Store and sign exactly these assignments, without checks and without a nudge.
pub(crate) async fn sign_assignments(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    group_id: Uuid,
    items: &[(Uuid, i64, i32)],
    actor: &str,
) -> ApiResult<SignedAssignments> {
    let signer = signer(st)?;
    let revision = policies::replace_assignments(&mut *tx, st.tenant_id, group_id, items).await?;
    let refs: Vec<PolicyRef> = policies::assignments(&mut *tx, st.tenant_id, group_id)
        .await?
        .into_iter()
        .map(|a| PolicyRef {
            policy_id: a.policy_id,
            version: a.version,
            priority: a.priority,
            sha256: a.payload_sha256,
        })
        .collect();
    let manifest = GroupManifest {
        format: GROUP_MANIFEST_FORMAT.into(),
        tenant_id: st.tenant_id,
        group_id,
        revision,
        issued_at: now_secs(),
        policies: refs,
    };
    let env = signer
        .sign(st.tenant_id, PayloadType::GroupManifest, &manifest)
        .await
        .map_err(signer_err)?;
    policies::insert_group_manifest(
        &mut *tx,
        st.tenant_id,
        group_id,
        revision,
        &json!(env),
        &env.kid,
        actor,
    )
    .await?;
    audit::append(
        &mut *tx,
        st.tenant_id,
        actor,
        "device_group.assign_policies",
        &format!("device_group:{group_id}"),
        json!({"revision": revision, "assignments": manifest.policies,
            "sha256": payload_sha256(&env)?}),
    )
    .await?;
    Ok(SignedAssignments {
        revision,
        assignments: manifest.policies,
        kid: env.kid,
    })
}

// ---- commands -----------------------------------------------------------------------

#[derive(Deserialize)]
pub struct CreateCommand {
    #[serde(rename = "type")]
    command_type: String,
    #[serde(default)]
    params: Option<Value>,
    /// Default 7 days (unenroll and wipe: 90 days); at most 90 days.
    #[serde(default)]
    ttl_secs: Option<i64>,
    /// `wipe` of a Linux computer: the boot profile it is reinstalled with (§53).
    #[serde(default)]
    boot_profile_id: Option<Uuid>,
}

pub async fn create_command(
    State(st): State<AppState>,
    Path(device_id): Path<Uuid>,
    Json(body): Json<CreateCommand>,
) -> ApiResult<(StatusCode, Json<commands::DeviceCommand>)> {
    signer(&st)?;
    let ty = CommandType::parse(&body.command_type);
    if matches!(
        ty,
        CommandType::Wipe | CommandType::Unenroll | CommandType::RemoveWorkProfile
    ) && !crate::rbac::PRINCIPAL
        .try_with(|p| p.role.grants("device.wipe"))
        .unwrap_or(false)
    {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message: "your role does not allow wiping or unenrolling devices",
        });
    }
    if matches!(
        ty,
        CommandType::AppControlTrain
            | CommandType::AppControlAllow
            | CommandType::AppControlSuspend
    ) {
        return Err(ApiError::BadRequest(
            "app control commands are sent through /api/v1/devices/{id}/app-control and /api/v1/app-control/requests".into(),
        ));
    }
    if matches!(
        ty,
        CommandType::UsbControlAllow | CommandType::UsbControlSuspend
    ) {
        return Err(ApiError::BadRequest(
            "USB control commands are sent through /api/v1/devices/{id}/usb and /api/v1/usb/requests".into(),
        ));
    }
    if ty == CommandType::RunScript {
        return Err(ApiError::BadRequest(
            "scripts run through /api/v1/scripts/{id}/run and /api/v1/devices/{id}/run-command"
                .into(),
        ));
    }
    if ty == CommandType::DeviceSetup {
        return Err(ApiError::BadRequest(
            "missing packages are approved through /api/v1/devices/{id}/setup".into(),
        ));
    }
    if ty == CommandType::DriverCleanup {
        return Err(ApiError::BadRequest(
            "driver packages are removed through /api/v1/devices/{id}/driver-cleanup".into(),
        ));
    }
    if ty == CommandType::NetworkBootOnce {
        return Err(ApiError::BadRequest(
            "a start from the network is asked for with a reinstall, through /api/v1/devices/{id}/reinstall".into(),
        ));
    }
    if ty == CommandType::SetHostname {
        return Err(ApiError::BadRequest(
            "devices are renamed through /api/v1/devices/{id}/rename".into(),
        ));
    }
    if ty == CommandType::ResetPassword {
        return Err(ApiError::BadRequest(
            "passwords are reset through /api/v1/devices/{id}/password-resets".into(),
        ));
    }
    if matches!(ty, CommandType::GrantAdmin | CommandType::RevokeAdmin) {
        return Err(ApiError::BadRequest(
            "temporary admin rights are granted and revoked through /api/v1/admin-access".into(),
        ));
    }
    if ty == CommandType::Unknown {
        return Err(ApiError::BadRequest(format!(
            "unknown command type `{}`",
            body.command_type
        )));
    }
    let params = body.params.unwrap_or_else(|| json!({}));
    if !params.is_object() || params.to_string().len() > 16 * 1024 {
        return Err(ApiError::BadRequest(
            "`params` must be an object under 16 KiB".into(),
        ));
    }
    if ty == CommandType::PauseKiosk {
        let ok = params
            .get("minutes")
            .and_then(|m| m.as_i64())
            .is_some_and(|m| (0..=1440).contains(&m));
        if !ok {
            return Err(ApiError::BadRequest(
                "`params.minutes` must be 0-1440 (0 ends a pause now)".into(),
            ));
        }
    }
    if ty == CommandType::PauseWorkApps {
        // By hand too, e.g. to resume apps on a phone whose plan paused them (`paused: false`).
        let ok = params.get("paused").is_some_and(|p| p.is_boolean())
            && params
                .get("body")
                .is_none_or(|b| b.as_str().is_some_and(|b| b.chars().count() <= 1000));
        if !ok {
            return Err(ApiError::BadRequest(
                "`params.paused` must be true or false; `params.body` text of at most 1000 characters"
                    .into(),
            ));
        }
    }
    if ty == CommandType::UnlockAccount {
        let account = params.get("account").and_then(|a| a.as_str()).unwrap_or("");
        let valid = !account.is_empty()
            && account.len() <= 64
            && !account.starts_with('-')
            && account
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-$".contains(c));
        if !valid {
            return Err(ApiError::BadRequest(
                "`params.account` must be a local account name (letters, digits, . _ - $)".into(),
            ));
        }
    }
    let default_ttl = match ty {
        CommandType::Unenroll | CommandType::Wipe | CommandType::RemoveWorkProfile => 90 * 86400,
        _ => {
            crate::settings::values(&st)
                .await?
                .int("commands.expiry_days")
                * 86400
        }
    };
    let ttl = body.ttl_secs.unwrap_or(default_ttl);
    if !(60..=90 * 86400).contains(&ttl) {
        return Err(ApiError::BadRequest(
            "`ttl_secs` must be between 60 seconds and 90 days".into(),
        ));
    }
    let device = devices::get(&st.pool, st.tenant_id, device_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if device.status == "retired" {
        return Err(ApiError::Conflict("device is retired".into()));
    }
    // Lost mode and locate: their own permissions and parameter checks (contract §42).
    crate::locations::check_command(ty, &device, &params)?;
    // Releasing programs and cutting devices off: the same (contract §47).
    crate::ransomware::check_command(&st, ty, &device, &params).await?;
    if ty == CommandType::Unenroll {
        check_unenroll_params(&st, &device, &params).await?;
    }
    let mut tx = st.pool.begin().await?;
    // A computer is erased only when it says it can, with parameters the server makes (§53).
    let params = if ty == CommandType::Wipe && device.platform != "android" {
        let how = crate::erase::check(&st, &device).await?;
        crate::erase::check_profile(&st, &device, how, body.boot_profile_id).await?;
        crate::erase::params(&st, &mut tx, &device, body.boot_profile_id).await?
    } else {
        params
    };
    let row = issue_command(&st, &mut tx, device_id, ty, &params, ttl).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(row)))
}

/// `unenroll` options (docs/contracts/v1.md §21): `keep_agent` is a boolean; `settings` is
/// `remove` (default) or `keep`. `keep` goes only to a Windows or Linux device whose agent lists
/// the capability in its `mdm` inventory section: an older agent would ignore it and remove every
/// setting, the opposite of what the admin chose.
pub async fn check_unenroll_params(
    st: &AppState,
    device: &mdm_db::devices::Device,
    params: &Value,
) -> ApiResult<()> {
    if params.get("keep_agent").is_some_and(|v| !v.is_boolean()) {
        return Err(ApiError::BadRequest(
            "`params.keep_agent` must be true or false".into(),
        ));
    }
    match params.get("settings") {
        None => Ok(()),
        Some(v) if v.as_str() == Some("remove") => Ok(()),
        Some(v) if v.as_str() == Some("keep") => {
            if !matches!(device.platform.as_str(), "windows" | "linux") {
                return Err(ApiError::Conflict(
                    "keeping settings on unenroll is only available on Windows and Linux".into(),
                ));
            }
            let mdm = mdm_db::inventory::current(&st.pool, device.id)
                .await?
                .into_iter()
                .find(|r| r.section == "mdm")
                .map(|r| r.data)
                .unwrap_or(Value::Null);
            if !mdm_core::api::has_capability(&mdm, mdm_core::api::CAP_UNENROLL_KEEP_SETTINGS) {
                return Err(ApiError::Conflict(
                    "this device's agent can't keep settings on unenroll; update the agent first"
                        .into(),
                ));
            }
            Ok(())
        }
        Some(_) => Err(ApiError::BadRequest(
            "`params.settings` must be `remove` or `keep`".into(),
        )),
    }
}

/// Sign a command, put it in the device's outbox, audit it and nudge the device over MQTT, all in
/// the caller's transaction (so a command and the change that caused it commit together).
pub async fn issue_command(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    device_id: Uuid,
    ty: CommandType,
    params: &Value,
    ttl: i64,
) -> ApiResult<commands::DeviceCommand> {
    let signer = signer(st)?;
    let issued_at = now_secs();
    let cmd = Command {
        format: COMMAND_FORMAT.into(),
        tenant_id: st.tenant_id,
        device_id,
        command_id: Uuid::now_v7(),
        command_type: ty,
        params: params.clone(),
        issued_at,
        expires_at: issued_at + Duration::seconds(ttl),
    };
    let env = signer
        .sign(st.tenant_id, PayloadType::Command, &cmd)
        .await
        .map_err(signer_err)?;
    let row = commands::insert(
        &mut *tx,
        &commands::NewCommand {
            id: cmd.command_id,
            tenant_id: st.tenant_id,
            device_id,
            command_type: ty.as_str(),
            params,
            envelope: &json!(env),
            kid: &env.kid,
            issued_at,
            expires_at: cmd.expires_at,
            created_by: &crate::rbac::actor(),
        },
    )
    .await?;
    audit::append(
        &mut *tx,
        st.tenant_id,
        &crate::rbac::actor(),
        &format!("device.command.{}", ty.as_str()),
        &format!("device:{device_id}"),
        json!({"command_id": cmd.command_id, "expires_at": cmd.expires_at, "kid": env.kid,
            "sha256": payload_sha256(&env)?}),
    )
    .await?;
    // MQTT nudge, delivered by mdm-broker when this transaction commits (no message bus).
    push(
        &mut *tx,
        json!({"kind": "command", "device_id": device_id, "command_id": cmd.command_id}),
    )
    .await?;
    Ok(row)
}

/// Issue a signed `sync` command (expires in an hour), so the device runs a round now; over MQTT
/// that is within seconds. Used after a vault rotation request.
pub async fn send_sync(st: &AppState, device_id: Uuid) -> ApiResult<()> {
    create_command(
        State(st.clone()),
        Path(device_id),
        Json(CreateCommand {
            command_type: "sync".into(),
            params: None,
            ttl_secs: Some(3600),
            boot_profile_id: None,
        }),
    )
    .await
    .map(|_| ())
}

#[derive(Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    limit: Option<i64>,
}

pub async fn list_commands(
    State(st): State<AppState>,
    Path(device_id): Path<Uuid>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Vec<commands::DeviceCommand>>> {
    devices::get(&st.pool, st.tenant_id, device_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(Json(
        commands::list(&st.pool, st.tenant_id, device_id, page_limit(q.limit)).await?,
    ))
}

pub async fn list_reports(
    State(st): State<AppState>,
    Path(device_id): Path<Uuid>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Vec<commands::Report>>> {
    devices::get(&st.pool, st.tenant_id, device_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(Json(
        commands::reports(&st.pool, st.tenant_id, device_id, page_limit(q.limit)).await?,
    ))
}

// ---- offline unlock ------------------------------------------------------------------

#[derive(Deserialize)]
pub struct UnlockRequest {
    action: String,
    challenge: String,
}

/// Offline unlock page: compute the 8-digit response (contract §10). The
/// request (never the code) is audited with the admin's name.
pub async fn unlock_code(
    State(st): State<AppState>,
    Path(device_id): Path<Uuid>,
    Json(body): Json<UnlockRequest>,
) -> ApiResult<Json<UnlockAnswer>> {
    let signer = signer(&st)?;
    if !unlock::ACTIONS.contains(&body.action.as_str()) {
        return Err(ApiError::BadRequest(format!(
            "unknown action `{}`",
            body.action
        )));
    }
    let challenge = body.challenge.trim();
    if challenge.len() != 8 || !challenge.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ApiError::BadRequest("`challenge` must be 8 digits".into()));
    }
    let (current, _prev, _) = devices::offline_secret(&st.pool, st.tenant_id, device_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let sealed =
        current.ok_or_else(|| ApiError::Conflict("device has no offline secret".into()))?;
    let secret = signer
        .kek
        .open(&offline_secret_aad(device_id), &sealed)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
    let code = unlock::unlock_code(&secret, &device_id.to_string(), &body.action, challenge);
    // Rate limit (contract §27.5): codes per device and per admin within the last hour, counted
    // from the audit log, which records every code made.
    let limit = st
        .settings
        .get(&st.pool, st.tenant_id)
        .await?
        .int("offline_codes.max_per_hour");
    let actor = crate::rbac::actor();
    let (per_device, per_actor): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE target = $2), count(*) FILTER (WHERE actor = $3)
           FROM audit_log
          WHERE tenant_id = $1 AND action = 'device.offline_unlock_code'
            AND at > now() - interval '1 hour' AND (target = $2 OR actor = $3)",
    )
    .bind(st.tenant_id)
    .bind(format!("device:{device_id}"))
    .bind(&actor)
    .fetch_one(&st.pool)
    .await
    .map_err(|e| ApiError::Internal(e.into()))?;
    if per_device >= limit || per_actor >= limit {
        return Err(ApiError::TooManyRequests(format!(
            "at most {limit} offline codes an hour for one device and for one admin; try again later"
        )));
    }
    let mut tx = st.pool.begin().await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "device.offline_unlock_code",
        &format!("device:{device_id}"),
        json!({"action": body.action, "challenge": challenge}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(UnlockAnswer {
        device_id,
        action: body.action.clone(),
        challenge: challenge.to_string(),
        code,
    }))
}

/// AAD binding a sealed offline secret to its device (shared with mdm-device).
pub fn offline_secret_aad(device_id: Uuid) -> String {
    format!("offline_secret:{device_id}")
}

// ---- signing keys and key manifests -------------------------------------------------------

pub async fn list_keys(State(st): State<AppState>) -> ApiResult<Json<Vec<dbkeys::SigningKey>>> {
    Ok(Json(dbkeys::list(&st.pool, st.tenant_id).await?))
}

#[derive(Clone, Serialize, Deserialize)]
pub struct NewKey {
    pub(crate) role: KeyRole,
    /// `ed25519` (default) or `ml-dsa-65` (dual signing, docs/contracts/v1.md §29).
    #[serde(default)]
    pub(crate) algorithm: Option<String>,
    /// Default: policy 730 days, command 365 days (PLAN.md key inventory).
    #[serde(default)]
    pub(crate) lifetime_days: Option<i64>,
}

/// Generate the next online key (policy or command) as `next`. `202` with `request` when a second
/// admin must approve it (`keys.two_admin`), as for every operation on keys below.
pub async fn create_key(
    State(st): State<AppState>,
    Json(body): Json<NewKey>,
) -> ApiResult<Held<dbkeys::SigningKey>> {
    gate(&st, Op::GenerateKey(body))
        .await?
        .key(StatusCode::CREATED)
}

pub(crate) async fn generate_key(
    st: &AppState,
    conn: &mut PgConnection,
    body: &NewKey,
    run: &Run,
) -> ApiResult<dbkeys::SigningKey> {
    let signer = signer(st)?;
    let defaults = crate::settings::values(st).await?;
    let days = body.lifetime_days.unwrap_or(match body.role {
        KeyRole::Policy => defaults.int("signing.policy_key_days"),
        _ => defaults.int("signing.command_key_days"),
    });
    if !(30..=3650).contains(&days) {
        return Err(ApiError::BadRequest(
            "`lifetime_days` must be 30-3650".into(),
        ));
    }
    let k = signer
        .generate(
            conn,
            st.tenant_id,
            body.role,
            body.algorithm
                .as_deref()
                .unwrap_or(mdm_core::envelope::PRIMARY_ALG),
            Utc::now(),
            Duration::days(days),
        )
        .await
        .map_err(signer_err)?;
    audit::append(
        conn,
        st.tenant_id,
        &crate::rbac::actor(),
        "signing_key.generate",
        &format!("signing_key:{}", k.kid),
        run.detail(json!({"role": k.role, "version": k.version, "algorithm": k.algorithm})),
    )
    .await?;
    Ok(k)
}

#[derive(Clone, Serialize, Deserialize)]
pub struct NewRoot {
    /// base64url public key from `mdm-keytool root-new`.
    pub(crate) public_key: String,
    /// `ed25519` (default) or `ml-dsa-65` (a second root for dual-signed manifests, §29).
    #[serde(default)]
    pub(crate) algorithm: Option<String>,
    #[serde(default)]
    pub(crate) lifetime_days: Option<i64>,
}

/// Register an offline trust root's public half. The first root becomes
/// active at once; later ones are `next` until a manifest signed by the old
/// root announces them.
pub async fn add_trust_root(
    State(st): State<AppState>,
    Json(body): Json<NewRoot>,
) -> ApiResult<Held<dbkeys::SigningKey>> {
    gate(&st, Op::AddTrustRoot(body))
        .await?
        .key(StatusCode::CREATED)
}

pub(crate) async fn register_trust_root(
    st: &AppState,
    conn: &mut PgConnection,
    body: &NewRoot,
    run: &Run,
) -> ApiResult<dbkeys::SigningKey> {
    let days = body.lifetime_days.unwrap_or(3650);
    if !(365..=7300).contains(&days) {
        return Err(ApiError::BadRequest(
            "`lifetime_days` must be 365-7300".into(),
        ));
    }
    let alg = body
        .algorithm
        .clone()
        .unwrap_or_else(|| mdm_core::envelope::PRIMARY_ALG.into());
    let raw = mdm_core::envelope::unb64(&body.public_key);
    let ok = if alg == mdm_core::pq::ALG {
        raw.as_ref()
            .is_some_and(|b| b.len() == mdm_core::pq::PUBLIC_KEY_LEN)
    } else {
        alg == mdm_core::envelope::PRIMARY_ALG
            && raw
                .as_deref()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .and_then(|b| ed25519_dalek_ok(&b))
                .is_some()
    };
    if !ok {
        return Err(ApiError::BadRequest(
            "`public_key` must be a base64url Ed25519 (or, with `algorithm: ml-dsa-65`, ML-DSA-65) public key".into(),
        ));
    }
    let now = Utc::now();
    let k = dbkeys::add_next(
        conn,
        st.tenant_id,
        &dbkeys::NewSigningKey {
            role: KeyRole::TrustRoot,
            algorithm: &alg,
            public_key: &body.public_key,
            key_ref: Some("offline"),
            valid_from: now,
            valid_until: now + Duration::days(days),
        },
    )
    .await?;
    let first = dbkeys::list(&st.pool, st.tenant_id).await?.iter().all(|x| {
        x.role != "trust_root"
            || x.algorithm != mdm_core::envelope::PRIMARY_ALG
            || x.status == "revoked"
            || x.status == "retired"
    });
    // Only an Ed25519 root can be the first one: it signs the manifests every agent checks.
    let first = first && alg == mdm_core::envelope::PRIMARY_ALG;
    let k = if first {
        dbkeys::activate(conn, st.tenant_id, &k.kid)
            .await?
            .unwrap_or(k)
    } else {
        k
    };
    audit::append(
        conn,
        st.tenant_id,
        &crate::rbac::actor(),
        "trust_root.register",
        &format!("signing_key:{}", k.kid),
        run.detail(json!({"status": k.status})),
    )
    .await?;
    Ok(k)
}

fn ed25519_dalek_ok(b: &[u8; 32]) -> Option<()> {
    mdm_core::envelope::verifying_key(&mdm_core::envelope::b64(b))
        .ok()
        .map(|_| ())
}

async fn latest_manifest_lists(st: &AppState, kid: &str) -> ApiResult<bool> {
    let Some(m) = dbkeys::latest_manifest(&st.pool, st.tenant_id).await? else {
        return Ok(false);
    };
    let env: Envelope = serde_json::from_value(m.body).map_err(|e| ApiError::Internal(e.into()))?;
    let m: mdm_core::envelope::KeyManifest = parse_payload(
        &env.payload_bytes()
            .map_err(|e| ApiError::Internal(e.into()))?,
    )
    .map_err(|e| ApiError::Internal(e.into()))?;
    Ok(m.keys.iter().any(|k| k.kid == kid) || m.trust_roots.iter().any(|r| r.kid == kid))
}

/// Switch a role to its next key.
pub async fn activate_key(
    State(st): State<AppState>,
    Path(kid): Path<String>,
) -> ApiResult<Held<dbkeys::SigningKey>> {
    gate(&st, Op::ActivateKey { kid })
        .await?
        .key(StatusCode::OK)
}

pub(crate) async fn switch_key(
    st: &AppState,
    conn: &mut PgConnection,
    kid: &str,
    run: &Run,
) -> ApiResult<dbkeys::SigningKey> {
    let key = dbkeys::get(&st.pool, st.tenant_id, kid)
        .await?
        .ok_or(ApiError::NotFound)?;
    if key.status != "next" {
        return Err(ApiError::Conflict(format!(
            "key is {}, not next",
            key.status
        )));
    }
    // Devices must hold a manifest naming the key before it signs anything.
    if !latest_manifest_lists(st, kid).await? {
        return Err(ApiError::Conflict(
            "publish a key manifest that lists this key first".into(),
        ));
    }
    let k = dbkeys::activate(conn, st.tenant_id, kid)
        .await?
        .ok_or(ApiError::NotFound)?;
    audit::append(
        conn,
        st.tenant_id,
        &crate::rbac::actor(),
        "signing_key.activate",
        &format!("signing_key:{kid}"),
        run.detail(json!({"role": k.role})),
    )
    .await?;
    Ok(k)
}

/// What follows once a newly active key is committed.
pub(crate) async fn after_switch(st: &AppState, k: &dbkeys::SigningKey) -> ApiResult<()> {
    if k.role == KeyRole::Vault.as_str() {
        // Re-seal every stored password from the old vault keys to the new one, in the
        // background; the old key keeps opening anything not moved yet (PLAN.md key inventory).
        if let Some(signer) = st.signer.clone() {
            let tenant = st.tenant_id;
            let old: Vec<String> = dbkeys::list(&st.pool, tenant)
                .await?
                .into_iter()
                .filter(|o| o.role == k.role && o.kid != k.kid)
                .map(|o| o.kid)
                .collect();
            tokio::spawn(async move {
                for from in old {
                    match mdm_signer::reseal_vault(&signer.pool, &signer.kek, tenant, &from).await {
                        Ok(n) => tracing::info!(from, moved = n, "vault versions re-sealed"),
                        Err(e) => tracing::warn!(from, error = %e, "vault re-seal stopped"),
                    }
                }
            });
        }
    }
    // What the role signed before gets the new key's signature now: an ML-DSA one before the next
    // manifest marks the key active and devices check both (contract §29), an Ed25519 one before
    // the old key is retired.
    crate::resign::after_key_change(st, &k.role).await;
    Ok(())
}

/// Stop accepting a replaced key, or give up a next one.
pub async fn retire_key(
    State(st): State<AppState>,
    Path(kid): Path<String>,
) -> ApiResult<Held<dbkeys::SigningKey>> {
    // Nothing should still need the key once it is gone; usually its replacement signed
    // everything when it was activated.
    if let Some(k) = dbkeys::get(&st.pool, st.tenant_id, &kid).await? {
        crate::resign::after_key_change(&st, &k.role).await;
    }
    gate(&st, Op::RetireKey { kid }).await?.key(StatusCode::OK)
}

pub(crate) async fn end_key(
    st: &AppState,
    conn: &mut PgConnection,
    kid: &str,
    run: &Run,
) -> ApiResult<dbkeys::SigningKey> {
    let k = dbkeys::retire(conn, st.tenant_id, kid)
        .await?
        .ok_or_else(|| ApiError::Conflict("only retiring or next keys can be retired".into()))?;
    audit::append(
        conn,
        st.tenant_id,
        &crate::rbac::actor(),
        "signing_key.retire",
        &format!("signing_key:{kid}"),
        run.detail(json!({"role": k.role})),
    )
    .await?;
    Ok(k)
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Revoke {
    pub(crate) reason: String,
    /// For the role's active key: a `next` key of the same role, listed in the latest key
    /// manifest, to activate in the same step (the emergency path).
    #[serde(default)]
    pub(crate) replacement_kid: Option<String>,
}

/// Revoke a key at once, whatever its dates. One admin may always do it, also with
/// `keys.two_admin` on: a leaked key must not wait for a second person.
pub async fn revoke_key(
    State(st): State<AppState>,
    Path(kid): Path<String>,
    Json(body): Json<Revoke>,
) -> ApiResult<Held<dbkeys::SigningKey>> {
    gate(&st, Op::RevokeKey { kid, revoke: body })
        .await?
        .key(StatusCode::OK)
}

pub(crate) async fn revoke_now(
    st: &AppState,
    conn: &mut PgConnection,
    kid: &str,
    body: &Revoke,
    run: &Run,
) -> ApiResult<dbkeys::SigningKey> {
    check_len("reason", Some(&body.reason), 500)?;
    let key = dbkeys::get(&st.pool, st.tenant_id, kid)
        .await?
        .ok_or(ApiError::NotFound)?;
    // Never leave a role without a valid key: nothing new could be signed (or, for the trust
    // root, no key manifest could be). The active key goes only with a replacement.
    let replacement = match &body.replacement_kid {
        Some(r) => {
            let rk = dbkeys::get(&st.pool, st.tenant_id, r)
                .await?
                .ok_or_else(|| ApiError::BadRequest("unknown replacement key".into()))?;
            if rk.role == KeyRole::Vault.as_str() {
                return Err(ApiError::BadRequest(
                    "activate the new vault key first (it re-seals stored passwords), then revoke"
                        .into(),
                ));
            }
            if rk.role != key.role
                || rk.algorithm != key.algorithm
                || rk.status != "next"
                || rk.kid == key.kid
            {
                return Err(ApiError::BadRequest(
                    "the replacement must be a next key of the same role and algorithm".into(),
                ));
            }
            if !latest_manifest_lists(st, r).await? {
                return Err(ApiError::Conflict(
                    "publish a key manifest that lists the replacement key first".into(),
                ));
            }
            Some(rk.kid)
        }
        None => None,
    };
    let still_valid =
        dbkeys::other_valid(conn, st.tenant_id, &key.role, &key.algorithm, kid).await?;
    let leaves_none = matches!(key.status.as_str(), "active" | "retiring")
        && (key.status == "active" || key.role == KeyRole::TrustRoot.as_str())
        && still_valid == 0;
    if leaves_none && replacement.is_none() {
        return Err(ApiError::Conflict(
            if key.role == KeyRole::TrustRoot.as_str() {
                "this is the last valid trust root: register and announce a new root first".into()
            } else {
                format!(
                "this is the active {} key: create a next key, publish a key manifest listing it,                  and pass it as replacement_kid (or activate it first)",
                key.role
            )
            },
        ));
    }
    if let Some(r) = &replacement {
        dbkeys::activate(conn, st.tenant_id, r)
            .await?
            .ok_or_else(|| ApiError::Conflict("the replacement key is no longer next".into()))?;
        audit::append(
            conn,
            st.tenant_id,
            &crate::rbac::actor(),
            "signing_key.activate",
            &format!("signing_key:{r}"),
            run.detail(json!({"role": key.role, "replaces": kid})),
        )
        .await?;
    }
    let k = dbkeys::revoke(conn, st.tenant_id, kid, &body.reason)
        .await?
        .ok_or(ApiError::NotFound)?;
    audit::append(
        conn,
        st.tenant_id,
        &crate::rbac::actor(),
        "signing_key.revoke",
        &format!("signing_key:{kid}"),
        run.detail(json!({"role": k.role, "reason": body.reason, "replacement_kid": replacement})),
    )
    .await?;
    Ok(k)
}

/// The next manifest for the offline ceremony (`mdm-keytool manifest-sign`).
#[derive(Deserialize)]
pub struct DraftQuery {
    /// Comma-separated algorithms to require besides Ed25519 (`ml-dsa-65`), or `none`; absent
    /// keeps the latest manifest's requirement (docs/contracts/v1.md §29).
    #[serde(default)]
    require_algs: Option<String>,
}

pub async fn draft_manifest(
    State(st): State<AppState>,
    Query(q): Query<DraftQuery>,
) -> ApiResult<Json<mdm_core::envelope::KeyManifest>> {
    let require = q.require_algs.map(|s| {
        s.split(',')
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty() && a != "none")
            .collect::<Vec<_>>()
    });
    let m = mdm_signer::draft_manifest(&st.pool, st.tenant_id, require)
        .await
        .map_err(signer_err)?;
    if m.trust_roots.is_empty() {
        return Err(ApiError::Conflict("register a trust root first".into()));
    }
    Ok(Json(m))
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PublishManifest {
    pub(crate) envelope: Envelope,
}

/// Publish a key manifest signed offline by the trust root.
pub async fn publish_manifest(
    State(st): State<AppState>,
    Json(body): Json<PublishManifest>,
) -> ApiResult<Held<ManifestVersion>> {
    gate(&st, Op::PublishManifest(body))
        .await?
        .manifest(StatusCode::CREATED)
}

pub(crate) async fn store_manifest(
    st: &AppState,
    conn: &mut PgConnection,
    body: &PublishManifest,
    run: &Run,
) -> ApiResult<ManifestVersion> {
    let version = mdm_signer::publish_manifest(conn, &st.pool, st.tenant_id, &body.envelope)
        .await
        .map_err(signer_err)?;
    audit::append(
        conn,
        st.tenant_id,
        &crate::rbac::actor(),
        "key_manifest.publish",
        &format!("key_manifest:{version}"),
        run.detail(json!({"kid": body.envelope.kid})),
    )
    .await?;
    Ok(ManifestVersion { version })
}

pub async fn latest_manifest(State(st): State<AppState>) -> ApiResult<Json<LatestManifest>> {
    let m = dbkeys::latest_manifest(&st.pool, st.tenant_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(Json(LatestManifest {
        version: m.version,
        envelope: m.body,
    }))
}

#[cfg(test)]
mod schema_tests {
    /// Every policy template is well formed, named after its file, and every setting in it
    /// passes the same validation a publish does.
    #[test]
    fn every_template_validates() {
        use mdm_core::policy::Setting;
        assert!(super::POLICY_TEMPLATES.len() >= 3);
        for (id, text) in super::POLICY_TEMPLATES {
            let t: serde_json::Value = serde_json::from_str(text).expect(id);
            assert_eq!(t["template_format"], 1, "{id}");
            assert_eq!(t["id"], *id, "{id}: id must match the file name");
            assert!(t["name"].as_str().is_some_and(|n| !n.is_empty()), "{id}");
            let settings = t["settings"].as_array().expect(id);
            assert!(!settings.is_empty(), "{id}");
            let platforms: std::collections::BTreeSet<String> =
                serde_json::from_value(t["platforms"].clone()).expect(id);
            assert!(!platforms.is_empty(), "{id}");
            let mut seen = std::collections::BTreeSet::new();
            let mut covered = std::collections::BTreeSet::new();
            for s in settings {
                let s: Setting = serde_json::from_value(s.clone()).expect(id);
                assert!(
                    seen.insert((s.setting_type.clone(), s.id.clone())),
                    "{id}: duplicate {}#{}",
                    s.setting_type,
                    s.id
                );
                super::validate_setting(&s)
                    .unwrap_or_else(|e| panic!("{id}: {}: {e}", s.setting_type));
                // The policy made from it goes to the template's platforms and no others, and
                // each of them can run every setting and every compliance check.
                let runs_on = super::schema_platforms(&s.setting_type).expect(id);
                let mut sent = s.clone();
                super::default_platforms(&mut sent);
                let reach: std::collections::BTreeSet<String> = sent
                    .platforms
                    .iter()
                    .map(|p| p.as_str().to_string())
                    .collect();
                // A single-platform template: exactly its platform. A unified template
                // (several platforms): each setting reaches some of them and none other
                // (docs/design/policy-stacking.md "The untrusted device template").
                assert!(
                    !reach.is_empty() && reach.is_subset(&platforms),
                    "{id}: {} needs `platforms` within the template's",
                    s.setting_type
                );
                covered.extend(reach.iter().cloned());
                assert!(
                    sent.platforms.iter().all(|p| runs_on.contains(p)),
                    "{id}: {} doesn't run on {platforms:?}",
                    s.setting_type
                );
                if mdm_core::compliance::setting::is_profile_setting(&s.setting_type) {
                    let c: mdm_core::compliance::setting::ComplianceSetting =
                        serde_json::from_value(s.value.clone()).expect(id);
                    for r in &c.profile.rules {
                        assert!(
                            sent.platforms.iter().all(|p| r.check.supported_on(*p)),
                            "{id}: rule {} ({}) can't run on {platforms:?}",
                            r.id,
                            r.check.kind()
                        );
                    }
                }
            }
            assert_eq!(
                covered, platforms,
                "{id}: a platform of the template has no setting"
            );
        }
    }

    /// The baseline import sets only user rights `windows.security_policy@1` accepts.
    #[test]
    fn baseline_import_rights_match_the_schema() {
        let (_, text) = super::SETTING_SCHEMAS
            .iter()
            .find(|(n, _)| n.starts_with("windows.security_policy@1"))
            .expect("schema");
        let s: serde_json::Value = serde_json::from_str(text).unwrap();
        let mut want: Vec<String> = serde_json::from_value(
            s["properties"]["user_rights"]["items"]["properties"]["right"]["enum"].clone(),
        )
        .unwrap();
        let mut have: Vec<String> = mdm_admx::gpo::USER_RIGHTS
            .iter()
            .map(|s| s.to_string())
            .collect();
        want.sort();
        have.sort();
        assert_eq!(have, want);
        let subs: Vec<String> = serde_json::from_value(
            s["properties"]["audit"]["items"]["properties"]["subcategory"]["enum"].clone(),
        )
        .unwrap();
        assert_eq!(
            subs.len(),
            0x4a - 0x10 + 1,
            "audit subcategories are 0cce9210..0cce924a"
        );
    }

    /// Every setting schema in schema/settings compiles (a bad regex would otherwise only show up
    /// as a panic at the first publish).
    #[test]
    fn every_embedded_schema_compiles() {
        assert!(!super::SETTING_SCHEMAS.is_empty());
        assert_eq!(super::validators().len(), super::SETTING_SCHEMAS.len());
    }

    /// The schemas of network drives and shortcuts take what the agent takes; what only the checks
    /// in mdm-core see is refused by those.
    #[test]
    fn drives_and_shortcuts_match_their_schemas() {
        use serde_json::json;
        let check = |ty: &str, value: serde_json::Value| -> Result<(), String> {
            let s: mdm_core::policy::Setting =
                serde_json::from_value(json!({"type": ty, "value": value})).unwrap();
            super::validate_setting(&s)?;
            mdm_core::mapped_drives::problem(s.type_name(), &s.value)
                .or_else(|| mdm_core::shortcuts::problem(s.type_name(), &s.value))
                .map_or(Ok(()), Err)
        };
        let drive = |letter: &str, path: &str| {
            check(
                "windows.mapped_drives@1",
                json!({"drives": [{"letter": letter, "path": path, "label": "Team", "reconnect": false}]}),
            )
        };
        assert_eq!(drive("S", r"\\files.example.com\team$\Büro 1"), Ok(()));
        for (l, p) in [
            ("C", r"\\files\team"),
            ("S", r"\\files@SSL\team"),
            ("S", r"\\files\team\..\x"),
            ("S", r"\\files"),
            ("S", r"C:\x"),
        ] {
            assert!(drive(l, p).is_err(), "{l} {p}");
        }
        let shortcut = |name: &str, target: &str| {
            check(
                "windows.shortcuts@1",
                json!({"shortcuts": [{"name": name, "target": target, "icon": r"C:\a.ico",
                    "icon_index": 1, "places": ["desktop", "start_menu"]}]}),
            )
        };
        assert_eq!(shortcut("App", r"C:\App\app.exe"), Ok(()));
        assert_eq!(shortcut("Wiki", "https://wiki.example/"), Ok(()));
        for (n, t) in [
            ("CON", "https://wiki.example/"),
            (r"..\x", "https://wiki.example/"),
            ("Wiki", "http://wiki.example/"),
            ("App", "app.exe"),
        ] {
            assert!(shortcut(n, t).is_err(), "{n} {t}");
        }
    }

    /// The setting-types answer is valid JSON and keeps each schema's property order.
    #[tokio::test]
    async fn setting_types_keep_property_order() {
        use axum::response::IntoResponse;
        let resp = super::list_setting_types().await.into_response();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            v["items"].as_array().unwrap().len(),
            super::SETTING_SCHEMAS.len()
        );
        let text = std::str::from_utf8(&bytes).unwrap();
        let fw = text.find("desktop.firewall@1").unwrap();
        let name = fw + text[fw..].find("\"name\": {").unwrap();
        let direction = fw + text[fw..].find("\"direction\": {").unwrap();
        assert!(name < direction, "schema properties were re-sorted");
    }

    /// The template summary leaves out settings and counts rules; one template comes by id; the
    /// full list is unchanged for older consoles.
    #[tokio::test]
    async fn template_summary_and_single_template() {
        use axum::extract::{Path, Query};
        use axum::response::IntoResponse;
        async fn body(r: axum::response::Response) -> serde_json::Value {
            let b = axum::body::to_bytes(r.into_body(), usize::MAX)
                .await
                .unwrap();
            serde_json::from_slice(&b).unwrap()
        }
        let full = body(
            super::list_policy_templates(Query(super::TemplateQuery::default()))
                .await
                .into_response(),
        )
        .await;
        assert!(full["items"][0]["settings"].is_array());
        let sum = body(
            super::list_policy_templates(Query(super::TemplateQuery { summary: true }))
                .await
                .into_response(),
        )
        .await;
        let items = sum["items"].as_array().unwrap();
        assert_eq!(items.len(), super::POLICY_TEMPLATES.len());
        assert!(items.iter().all(|i| i.get("settings").is_none()));
        let cis = items
            .iter()
            .find(|i| i["id"] == "cis-windows11-l1")
            .unwrap();
        assert!(cis["rule_count"].as_u64().unwrap() > 100);
        assert!(cis["benchmark"]["title"]
            .as_str()
            .unwrap()
            .starts_with("CIS "));
        let one = body(
            super::get_policy_template(Path("cis-ubuntu-server-l1".into()))
                .await
                .unwrap()
                .into_response(),
        )
        .await;
        assert_eq!(one["id"], "cis-ubuntu-server-l1");
        assert!(super::get_policy_template(Path("nope".into()))
            .await
            .is_err());
    }

    /// Settings without `platforms` get their schema's platforms; all-platform types and explicit
    /// lists are left alone.
    #[test]
    fn platforms_default_from_schema() {
        use mdm_core::platform::Platform;
        use mdm_core::policy::Setting;
        let mk = |t: &str, p: Vec<Platform>| Setting {
            setting_type: t.into(),
            id: "default".into(),
            platforms: p,
            scope: Default::default(),
            value: serde_json::json!({}),
        };
        let mut fw = mk("desktop.firewall@1", vec![]);
        super::default_platforms(&mut fw);
        assert_eq!(fw.platforms, vec![Platform::Windows, Platform::Linux]);
        let mut pw = mk("android.password@1", vec![]);
        super::default_platforms(&mut pw);
        assert_eq!(pw.platforms, vec![Platform::Android]);
        let mut cfg = mk("mdm.agent_config@1", vec![]);
        super::default_platforms(&mut cfg);
        assert!(cfg.platforms.is_empty());
        let mut only_linux = mk("desktop.firewall@1", vec![Platform::Linux]);
        super::default_platforms(&mut only_linux);
        assert_eq!(only_linux.platforms, vec![Platform::Linux]);
    }
}
