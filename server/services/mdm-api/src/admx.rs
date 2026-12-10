// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Administrative Templates (docs/contracts/v1.md §16; PLAN.md, "Windows group policy without a
//! domain"): import ADMX/ADML files, search the policies they define, and resolve
//! `windows.admin_templates@1` settings into registry values when a policy is published. All in
//! Rust on the server (`mdm-admx`); no Windows machine is involved.

use crate::answers::Items;
use crate::AppState;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use mdm_admx::{Catalog, Class, State as PolicyState, Template};
use mdm_core::policy::Setting;
use mdm_db::{admx as db, audit};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, OnceLock};
use uuid::Uuid;

pub const SETTING_TYPE: &str = "windows.admin_templates@1";

type Cached = (Vec<(String, String)>, Arc<Catalog>);

fn cache() -> &'static Mutex<HashMap<Uuid, Cached>> {
    static C: OnceLock<Mutex<HashMap<Uuid, Cached>>> = OnceLock::new();
    C.get_or_init(Default::default)
}

/// The tenant's parsed catalog, rebuilt only when an imported file changed.
pub async fn catalog(st: &AppState) -> ApiResult<Arc<Catalog>> {
    let fp = db::fingerprint(&st.pool, st.tenant_id).await?;
    if let Some((f, c)) = cache().lock().unwrap().get(&st.tenant_id) {
        if *f == fp {
            return Ok(c.clone());
        }
    }
    let rows = db::all(&st.pool, st.tenant_id).await?;
    let built = tokio::task::spawn_blocking(move || {
        let mut templates = vec![];
        for r in rows {
            let adml: BTreeMap<String, String> =
                serde_json::from_value(r.adml).unwrap_or_default();
            match Template::parse(&r.file_name, &r.admx, &adml) {
                Ok(t) => templates.push(t),
                // Checked at import; a template a newer parser refuses is skipped, not fatal.
                Err(e) => tracing::warn!(file = %r.file_name, error = %e, "stored template no longer parses"),
            }
        }
        Catalog::new(templates)
    })
    .await
    .map_err(|e| ApiError::Internal(e.into()))?;
    let built = Arc::new(built);
    cache()
        .lock()
        .unwrap()
        .insert(st.tenant_id, (fp, built.clone()));
    Ok(built)
}

fn valid_file(name: &str) -> Option<String> {
    let n = name.to_ascii_lowercase();
    let stem = n.strip_suffix(".admx")?;
    (!stem.is_empty()
        && stem.len() <= 100
        && !stem.starts_with('.')
        && stem
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)))
    .then_some(n)
}

fn valid_lang(l: &str) -> bool {
    let mut parts = l.split('-');
    parts
        .next()
        .is_some_and(|p| (2..=3).contains(&p.len()) && p.chars().all(|c| c.is_ascii_alphabetic()))
        && parts.all(|p| (2..=8).contains(&p.len()) && p.chars().all(|c| c.is_ascii_alphanumeric()))
}

#[derive(Deserialize)]
pub struct ImportBody {
    admx: String,
    #[serde(default)]
    adml: BTreeMap<String, String>,
}

#[derive(Serialize)]
pub struct ImportedTemplate {
    file_name: String,
    namespace: String,
    policy_count: i32,
    sha256: String,
}

/// `PUT /api/v1/admx/{file}`: import (or replace) one template with its languages.
pub async fn put_template(
    State(st): State<AppState>,
    Path(file): Path<String>,
    Json(body): Json<ImportBody>,
) -> ApiResult<Json<ImportedTemplate>> {
    let file = valid_file(&file)
        .ok_or_else(|| ApiError::BadRequest("the file name must be <name>.admx".into()))?;
    if body.adml.len() > 40 || body.adml.keys().any(|l| !valid_lang(l)) {
        return Err(ApiError::BadRequest(
            "adml: at most 40 languages, keyed by language tag (en-US)".into(),
        ));
    }
    let parsed = {
        let (f, admx, adml) = (file.clone(), body.admx.clone(), body.adml.clone());
        tokio::task::spawn_blocking(move || Template::parse(&f, &admx, &adml))
            .await
            .map_err(|e| ApiError::Internal(e.into()))?
            .map_err(ApiError::BadRequest)?
    };
    // One file per namespace, or policy ids would be ambiguous.
    if let Some(other) = db::list(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .find(|t| t.namespace == parsed.admx.namespace && t.file_name != file)
    {
        return Err(ApiError::Conflict(format!(
            "namespace {} is already imported from {}",
            parsed.admx.namespace, other.file_name
        )));
    }
    let mut h = Sha256::new();
    h.update(body.admx.as_bytes());
    for (l, x) in &body.adml {
        h.update(b"\n");
        h.update(l.as_bytes());
        h.update(b"\n");
        h.update(x.as_bytes());
    }
    let sha = hex::encode(h.finalize());
    let count = parsed.admx.policies.len() as i32;
    let adml = json!(body.adml);
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    db::upsert(
        &mut tx,
        st.tenant_id,
        &db::NewTemplate {
            file_name: &file,
            namespace: &parsed.admx.namespace,
            revision: &parsed.admx.revision,
            admx: &body.admx,
            adml: &adml,
            sha256: &sha,
            policy_count: count,
            imported_by: &actor,
        },
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "admx.import",
        &format!("admx:{file}"),
        json!({"namespace": parsed.admx.namespace, "revision": parsed.admx.revision,
               "languages": body.adml.keys().collect::<Vec<_>>(), "policies": count, "sha256": sha}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(ImportedTemplate {
        file_name: file,
        namespace: parsed.admx.namespace.clone(),
        policy_count: count,
        sha256: sha,
    }))
}

pub async fn list_templates(
    State(st): State<AppState>,
) -> ApiResult<Json<Items<db::TemplateInfo>>> {
    Ok(Json(Items {
        items: db::list(&st.pool, st.tenant_id).await?,
    }))
}

/// `DELETE /api/v1/admx/{file}`. Published policies keep the values they were resolved to.
pub async fn delete_template(
    State(st): State<AppState>,
    Path(file): Path<String>,
) -> ApiResult<StatusCode> {
    let file = valid_file(&file).ok_or(ApiError::NotFound)?;
    let mut tx = st.pool.begin().await?;
    if db::delete(&mut tx, st.tenant_id, &file).await? == 0 {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &crate::rbac::actor(),
        "admx.delete",
        &format!("admx:{file}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct SearchQuery {
    #[serde(default)]
    q: String,
    class: Option<String>,
    category: Option<String>,
    /// Only policies directly in `category`, not in its subcategories (the console's tree).
    #[serde(default)]
    direct: bool,
    lang: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
}

#[derive(Serialize)]
pub struct PolicyMatches {
    total: usize,
    items: Vec<mdm_admx::Summary>,
}

/// `GET /api/v1/admx/policies`.
pub async fn search(
    State(st): State<AppState>,
    Query(q): Query<SearchQuery>,
) -> ApiResult<Json<PolicyMatches>> {
    if q.q.len() > 200 {
        return Err(ApiError::BadRequest("q: at most 200 characters".into()));
    }
    let class = match q.class.as_deref() {
        None | Some("") => None,
        Some(c) => Some(
            Class::parse(c)
                .ok_or_else(|| ApiError::BadRequest("class must be machine or user".into()))?,
        ),
    };
    let c = catalog(&st).await?;
    let (total, items) = c.search_in(
        &q.q,
        class,
        q.category.as_deref().filter(|c| !c.is_empty()),
        q.direct,
        q.lang.as_deref().unwrap_or("en-US"),
        q.offset.unwrap_or(0),
        q.limit.unwrap_or(50).clamp(1, 200),
    );
    Ok(Json(PolicyMatches { total, items }))
}

#[derive(Deserialize)]
pub struct LangQuery {
    lang: Option<String>,
}

pub async fn categories(
    State(st): State<AppState>,
    Query(q): Query<LangQuery>,
) -> ApiResult<Json<Items<mdm_admx::CategoryInfo>>> {
    let c = catalog(&st).await?;
    Ok(Json(Items {
        items: c.categories(q.lang.as_deref().unwrap_or("en-US")),
    }))
}

/// `GET /api/v1/admx/policies/{id}`.
pub async fn policy(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<LangQuery>,
) -> ApiResult<Json<Value>> {
    let c = catalog(&st).await?;
    c.detail(&id, q.lang.as_deref().unwrap_or("en-US"))
        .map(Json)
        .ok_or(ApiError::NotFound)
}

#[derive(Deserialize)]
pub struct ResolveBody {
    id: String,
    class: String,
    state: String,
    #[serde(default)]
    elements: Map<String, Value>,
}

fn resolve_one(
    c: &Catalog,
    id: &str,
    class: &str,
    state: &str,
    el: &Map<String, Value>,
) -> Result<(String, Vec<Value>), String> {
    let target = match class {
        "machine" => Class::Machine,
        "user" => Class::User,
        _ => return Err(format!("{id}: class must be machine or user")),
    };
    let state = PolicyState::parse(state)
        .ok_or_else(|| format!("{id}: state must be enabled or disabled"))?;
    c.resolve(id, target, state, el)
}

#[derive(Serialize)]
pub struct ResolvedPolicy {
    title: String,
    /// Registry values the policy sets, as `windows.admin_templates@1` carries them.
    values: Vec<Value>,
}

/// `POST /api/v1/admx/resolve`: preview the registry values of one choice.
pub async fn resolve(
    State(st): State<AppState>,
    Json(b): Json<ResolveBody>,
) -> ApiResult<Json<ResolvedPolicy>> {
    let c = catalog(&st).await?;
    let (title, values) =
        resolve_one(&c, &b.id, &b.class, &b.state, &b.elements).map_err(ApiError::BadRequest)?;
    Ok(Json(ResolvedPolicy { title, values }))
}

/// At publish: fill in `title` and `values` of every `windows.admin_templates@1` policy from the
/// imported templates, replacing whatever was sent (docs/contracts/v1.md §16).
pub async fn expand(st: &AppState, settings: &mut [Setting]) -> ApiResult<()> {
    if !settings.iter().any(|s| s.setting_type == SETTING_TYPE) {
        return Ok(());
    }
    let c = catalog(st).await?;
    for s in settings
        .iter_mut()
        .filter(|s| s.setting_type == SETTING_TYPE)
    {
        expand_value(&c, &mut s.value)
            .map_err(|e| ApiError::BadRequest(format!("{SETTING_TYPE} `{}`: {e}", s.id)))?;
    }
    Ok(())
}

pub fn expand_value(c: &Catalog, value: &mut Value) -> Result<(), String> {
    let Some(list) = value.get_mut("policies").and_then(Value::as_array_mut) else {
        return Ok(()); // the schema check reports it
    };
    let mut seen = BTreeSet::new();
    for p in list.iter_mut() {
        let id = p["id"].as_str().unwrap_or_default().to_string();
        let class = p["class"].as_str().unwrap_or_default().to_string();
        if !seen.insert((id.to_ascii_lowercase(), class.clone())) {
            return Err(format!("{id} ({class}) appears twice"));
        }
        let el = p["elements"].as_object().cloned().unwrap_or_default();
        let (title, values) =
            resolve_one(c, &id, &class, p["state"].as_str().unwrap_or_default(), &el)?;
        if let Some(o) = p.as_object_mut() {
            o.insert("title".into(), json!(title));
            o.insert("values".into(), json!(values));
        }
    }
    Ok(())
}
