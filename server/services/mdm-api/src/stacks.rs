// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Stacked policies on the server (docs/design/policy-stacking.md): loading a stack's layers,
//! resolving it before the one publish path signs it, what a policy is built from and what is
//! built from it, drafts for stacks that follow a base, and refreshing dependents.
//!
//! - `POST /api/v1/policy-stacks/resolve` (`policy.view`): preview of a stack, with its trace and
//!   problems; nothing is stored.
//! - `GET /api/v1/policies/{id}/dependencies` and `GET /api/v1/policy-templates/{id}/dependencies`
//!   (`policy.view`): what it is built from and the tree of what is built from it.
//! - `POST /api/v1/policies/{id}/refresh-dependents` and the same under `/policy-templates/{id}`
//!   (`policy.edit`; publishing also needs `policy.publish`): brings the stacks built on it up to
//!   date, as drafts or published.
//!
//! The result of a stack is an ordinary settings list signed by the policy key: devices, the
//! contract and the merge don't change. Audited: `policy.stack_published` (layers and every
//! exception with its reason), `policy.dependents_refreshed`.

use crate::policy::{publish_in, PublishVersion, POLICY_TEMPLATES, SETTING_SCHEMAS};
use crate::AppState;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use mdm_core::policy::{split_type, PolicyVersion, Setting};
use mdm_core::policy_stack::{
    resolve, Layer, LayerSource, ListKeys, Problem, Resolved, Stack, Trace, MAX_DEPTH,
};
use mdm_db::policy_stacks::{self, Base};
use mdm_db::{audit, policies};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;
use uuid::Uuid;

/// Most layers and exceptions one stack may name.
const MAX_LAYERS: usize = 32;
const MAX_EXCEPTIONS: usize = 1000;

/// List keys from the setting schemas' `x-key` (top-level lists).
pub struct SchemaKeys;

impl ListKeys for SchemaKeys {
    fn keys(&self, setting_type: &str, list: &str) -> Option<Vec<String>> {
        static K: OnceLock<BTreeMap<String, BTreeMap<String, Vec<String>>>> = OnceLock::new();
        let map = K.get_or_init(|| {
            let mut m: BTreeMap<String, BTreeMap<String, Vec<String>>> = BTreeMap::new();
            for (t, text) in SETTING_SCHEMAS {
                let Ok(v) = serde_json::from_str::<Value>(text) else {
                    continue;
                };
                let Some(props) = v["properties"].as_object() else {
                    continue;
                };
                for (name, p) in props {
                    let keys = p.get("x-key").or_else(|| p["items"].get("x-key"));
                    if let Some(k) =
                        keys.and_then(|k| serde_json::from_value::<Vec<String>>(k.clone()).ok())
                    {
                        m.entry(t.to_string()).or_default().insert(name.clone(), k);
                    }
                }
            }
            m
        });
        ListKeys::keys(map, setting_type, list)
    }
}

/// A template's settings and the SHA-256 of its file.
pub fn template_settings(id: &str) -> Option<(Vec<Setting>, String)> {
    let (_, text) = POLICY_TEMPLATES.iter().find(|(name, _)| *name == id)?;
    let v: Value = serde_json::from_str(text).ok()?;
    let settings: Vec<Setting> = serde_json::from_value(v["settings"].clone()).ok()?;
    Some((settings, mdm_core::secrets::sha256_hex(text.as_bytes())))
}

fn envelope_settings(env: Value) -> ApiResult<Vec<Setting>> {
    let env: mdm_core::envelope::Envelope =
        serde_json::from_value(env).map_err(|e| ApiError::Internal(e.into()))?;
    let bytes = env
        .payload_bytes()
        .map_err(|e| ApiError::Internal(e.into()))?;
    let p: PolicyVersion =
        serde_json::from_slice(&bytes).map_err(|e| ApiError::Internal(e.into()))?;
    Ok(p.settings)
}

/// Every live policy's current bases, by policy.
async fn bases_by_policy(
    ex: impl sqlx::PgExecutor<'_>,
    st: &AppState,
) -> ApiResult<BTreeMap<Uuid, Vec<Base>>> {
    let mut m: BTreeMap<Uuid, Vec<Base>> = BTreeMap::new();
    for b in policy_stacks::current_bases(ex, st.tenant_id).await? {
        m.entry(b.policy_id).or_default().push(b);
    }
    Ok(m)
}

/// How many policy levels lie below `id` (0: plain), and whether `target` is among them.
fn depth_below(
    graph: &BTreeMap<Uuid, Vec<Base>>,
    id: Uuid,
    target: Uuid,
    seen: &mut BTreeSet<Uuid>,
) -> (usize, bool) {
    if !seen.insert(id) {
        return (0, false);
    }
    let mut depth = 0;
    let mut hit = false;
    for b in graph.get(&id).into_iter().flatten() {
        if let Some(p) = b.base_policy_id {
            if p == target {
                hit = true;
            }
            let (d, h) = depth_below(graph, p, target, seen);
            depth = depth.max(d + 1);
            hit |= h;
        } else {
            depth = depth.max(1);
        }
    }
    (depth, hit)
}

/// A stack's layers loaded, with the record of what it was resolved from.
pub struct Loaded {
    pub layers: Vec<Layer>,
    pub bases: Vec<Base>,
    /// The stack with every version filled in (as stored on the version).
    pub stack: Stack,
}

/// Loads the layers of `stack` for policy `id` (`own`: its own settings). Refuses a layer that
/// can't be loaded, itself, a cycle, a stack too deep and the group-managed policies.
pub async fn load(
    st: &AppState,
    conn: &mut sqlx::PgConnection,
    id: Option<Uuid>,
    stack: &Stack,
    own: &[Setting],
) -> ApiResult<Loaded> {
    if stack.layers.len() > MAX_LAYERS || stack.exceptions.len() > MAX_EXCEPTIONS {
        return Err(ApiError::BadRequest(format!(
            "a stack has at most {MAX_LAYERS} layers and {MAX_EXCEPTIONS} exceptions"
        )));
    }
    if stack
        .layers
        .iter()
        .filter(|l| **l == LayerSource::Own)
        .count()
        > 1
    {
        return Err(ApiError::BadRequest(
            "a stack has one `own` layer at most".into(),
        ));
    }
    let graph = bases_by_policy(&mut *conn, st).await?;
    let mut layers = Vec::new();
    let mut bases = Vec::new();
    let mut filled = stack.clone();
    for (i, l) in stack.layers.iter().enumerate() {
        match l {
            LayerSource::Own => layers.push(Layer {
                source: l.clone(),
                settings: own.to_vec(),
            }),
            LayerSource::Template { template_id, .. } => {
                let (settings, sha) = template_settings(template_id).ok_or_else(|| {
                    ApiError::BadRequest(format!("layer {}: no template `{template_id}`", i + 1))
                })?;
                filled.layers[i] = LayerSource::Template {
                    template_id: template_id.clone(),
                    sha256: Some(sha.clone()),
                };
                bases.push(Base {
                    policy_id: id.unwrap_or_default(),
                    version: 0,
                    layer: i as i32,
                    kind: "template".into(),
                    base_policy_id: None,
                    base_version: None,
                    follow_latest: false,
                    template_id: Some(template_id.clone()),
                    template_sha256: Some(sha),
                });
                layers.push(Layer {
                    source: filled.layers[i].clone(),
                    settings,
                });
            }
            LayerSource::Policy {
                policy_id,
                version,
                follow_latest,
            } => {
                if Some(*policy_id) == id {
                    return Err(ApiError::BadRequest(format!(
                        "layer {}: a policy can't be built on itself",
                        i + 1
                    )));
                }
                if let Some(me) = id {
                    let (depth, cycle) = depth_below(&graph, *policy_id, me, &mut BTreeSet::new());
                    if cycle {
                        return Err(ApiError::BadRequest(format!(
                            "layer {}: that policy is built on this one, which would make a loop",
                            i + 1
                        )));
                    }
                    if depth + 1 > MAX_DEPTH {
                        return Err(ApiError::BadRequest(format!(
                            "a stack can be at most {MAX_DEPTH} levels deep"
                        )));
                    }
                }
                if crate::policy::refuse_managed(&mut *conn, st, *policy_id)
                    .await
                    .is_err()
                {
                    return Err(ApiError::BadRequest(format!(
                        "layer {}: policies kept by MyDM for one group can't be built on",
                        i + 1
                    )));
                }
                let p = policies::get(&mut *conn, st.tenant_id, *policy_id)
                    .await?
                    .filter(|p| p.deleted_at.is_none() || version.is_some())
                    .ok_or_else(|| {
                        ApiError::BadRequest(format!("layer {}: no such policy", i + 1))
                    })?;
                let v = match version {
                    Some(v) if !follow_latest => *v,
                    _ => p.latest_version.ok_or_else(|| {
                        ApiError::BadRequest(format!(
                            "layer {}: `{}` has no published version yet",
                            i + 1,
                            p.name
                        ))
                    })?,
                };
                let row = policies::version(&mut *conn, st.tenant_id, *policy_id, v)
                    .await?
                    .ok_or_else(|| {
                        ApiError::BadRequest(format!(
                            "layer {}: `{}` has no version {v}",
                            i + 1,
                            p.name
                        ))
                    })?;
                filled.layers[i] = LayerSource::Policy {
                    policy_id: *policy_id,
                    version: Some(v),
                    follow_latest: *follow_latest,
                };
                bases.push(Base {
                    policy_id: id.unwrap_or_default(),
                    version: 0,
                    layer: i as i32,
                    kind: "policy".into(),
                    base_policy_id: Some(*policy_id),
                    base_version: Some(v),
                    follow_latest: *follow_latest,
                    template_id: None,
                    template_sha256: None,
                });
                layers.push(Layer {
                    source: filled.layers[i].clone(),
                    settings: envelope_settings(row.envelope)?,
                });
            }
            LayerSource::Unknown => {
                return Err(ApiError::BadRequest(format!(
                    "layer {}: unknown kind",
                    i + 1
                )));
            }
        }
    }
    // Own settings without an `own` layer still count, on top.
    if !own.is_empty() && !stack.layers.contains(&LayerSource::Own) {
        layers.push(Layer {
            source: LayerSource::Own,
            settings: own.to_vec(),
        });
        filled.layers.push(LayerSource::Own);
    }
    filled.own = own.to_vec();
    Ok(Loaded {
        layers,
        bases,
        stack: filled,
    })
}

/// A problem in words, naming the exception's setting.
pub fn problem_text(p: &Problem, stack: &Stack) -> String {
    let ex = |i: &usize| {
        stack
            .exceptions
            .get(*i)
            .map(|e| format!("exception {} ({} `{}`)", i + 1, e.setting_type, e.id))
            .unwrap_or_else(|| format!("exception {}", i + 1))
    };
    match p {
        Problem::UnknownLayer { layer } => format!("layer {}: unknown kind", layer + 1),
        Problem::Reason { exception } => {
            format!("{}: give a reason (at most 500 characters)", ex(exception))
        }
        Problem::UnknownOp { exception } => format!("{}: unknown operation", ex(exception)),
        Problem::StaleTarget { exception } => format!(
            "{}: no layer below sets this setting any more; remove the exception",
            ex(exception)
        ),
        Problem::NoList { exception, list } => {
            format!("{}: the setting has no list `{list}`", ex(exception))
        }
        Problem::NoKeys { exception, list } => format!(
            "{}: entries of `{list}` can't be named; change the setting with a field patch instead",
            ex(exception)
        ),
        Problem::StaleEntry { exception, key } => format!(
            "{}: the entry {key} is not in the list any more",
            ex(exception)
        ),
        Problem::EntryWithoutKey { exception } => {
            format!("{}: an added entry lacks a key field", ex(exception))
        }
        Problem::BadPatch { exception } => format!(
            "{}: the patch and the setting must be objects",
            ex(exception)
        ),
    }
}

/// Resolves a loaded stack; problems in words.
pub fn resolve_loaded(l: &Loaded) -> (Resolved, Vec<String>) {
    let r = resolve(&l.layers, &l.stack.exceptions, &SchemaKeys);
    let words = r
        .problems
        .iter()
        .map(|p| problem_text(p, &l.stack))
        .collect();
    (r, words)
}

/// Called by `publish_in` for a body with a stack: the settings to sign, or the first problem.
pub async fn prepare(
    st: &AppState,
    conn: &mut sqlx::PgConnection,
    id: Uuid,
    stack: &Stack,
    own: &[Setting],
) -> ApiResult<(Vec<Setting>, Loaded)> {
    let loaded = load(st, conn, Some(id), stack, own).await?;
    let (r, problems) = resolve_loaded(&loaded);
    if let Some(p) = problems.into_iter().next() {
        return Err(ApiError::BadRequest(p));
    }
    Ok((r.settings, loaded))
}

/// Called by `publish_in` after signing a stacked version: records the stack and bases, audits
/// the exceptions.
pub async fn record(
    st: &AppState,
    conn: &mut sqlx::PgConnection,
    id: Uuid,
    version: i64,
    loaded: &Loaded,
    actor: &str,
) -> ApiResult<()> {
    let bases: Vec<Base> = loaded
        .bases
        .iter()
        .cloned()
        .map(|mut b| {
            b.policy_id = id;
            b.version = version;
            b
        })
        .collect();
    policy_stacks::record(
        &mut *conn,
        st.tenant_id,
        id,
        version,
        &json!(loaded.stack),
        &bases,
    )
    .await?;
    audit::append(
        &mut *conn,
        st.tenant_id,
        actor,
        "policy.stack_published",
        &format!("policy:{id}"),
        json!({
            "version": version,
            "layers": loaded.stack.layers,
            "exceptions": loaded.stack.exceptions.iter().map(|e| json!({"type": e.setting_type, "id": e.id, "op": e.op, "reason": e.reason})).collect::<Vec<_>>(),
        }),
    )
    .await?;
    Ok(())
}

/// After any version of `base` is published: stacks that follow it get a draft with the stack
/// unchanged (so the next publish resolves the new base). Never publishes (decision 1).
pub async fn after_publish(
    st: &AppState,
    conn: &mut sqlx::PgConnection,
    base: Uuid,
    version: i64,
    actor: &str,
) -> ApiResult<()> {
    let graph = bases_by_policy(&st.pool, st).await?;
    for (pid, bs) in &graph {
        if !bs.iter().any(|b| {
            b.base_policy_id == Some(base) && b.follow_latest && b.base_version != Some(version)
        }) {
            continue;
        }
        if policies::draft(&st.pool, st.tenant_id, *pid)
            .await?
            .is_some()
        {
            // Someone is editing it: the console shows "base changed" from the bases instead.
            continue;
        }
        let Some(cur) = latest_body(st, conn, *pid).await? else {
            continue;
        };
        let etag = Uuid::new_v4().simple().to_string();
        let p = policies::get(&st.pool, st.tenant_id, *pid).await?;
        let _ = policies::save_draft(
            &mut *conn,
            st.tenant_id,
            *pid,
            &json!(cur),
            p.and_then(|p| p.latest_version),
            None,
            &etag,
            actor,
        )
        .await?;
        audit::append(
            &mut *conn,
            st.tenant_id,
            actor,
            "policy.draft_saved",
            &format!("policy:{pid}"),
            json!({"reason": "base changed", "base": base, "base_version": version}),
        )
        .await?;
    }
    Ok(())
}

/// The publish body of a stacked policy's latest version: its stack and its own settings.
pub async fn latest_body(
    st: &AppState,
    conn: &mut sqlx::PgConnection,
    id: Uuid,
) -> ApiResult<Option<PublishVersion>> {
    let Some(p) = policies::get(&mut *conn, st.tenant_id, id).await? else {
        return Ok(None);
    };
    let Some(v) = p.latest_version else {
        return Ok(None);
    };
    let Some(stack) = policy_stacks::stack_of(&mut *conn, st.tenant_id, id, v).await? else {
        return Ok(None);
    };
    let mut stack: Stack =
        serde_json::from_value(stack).map_err(|e| ApiError::Internal(e.into()))?;
    let own = std::mem::take(&mut stack.own);
    Ok(Some(PublishVersion {
        settings: own,
        confirm_warnings: false,
        sign_again: false,
        stack: Some(stack),
    }))
}

// ---- preview -----------------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct ResolveBody {
    /// The policy the stack is for (cycle check); none for a new policy.
    #[serde(default)]
    policy_id: Option<Uuid>,
    stack: Stack,
    /// The stack's own settings.
    #[serde(default)]
    settings: Vec<Setting>,
}

#[derive(Serialize)]
pub struct LayerOut {
    #[serde(flatten)]
    source: LayerSource,
    /// The base policy's name, or the template's.
    name: Option<String>,
    /// For a policy layer: the base's latest version now.
    latest_version: Option<i64>,
}

#[derive(Serialize)]
pub struct ResolveAnswer {
    settings: Vec<Setting>,
    trace: Vec<Trace>,
    removed: Vec<Trace>,
    relaxed_rules: Vec<mdm_core::policy_stack::RelaxedRule>,
    problems: Vec<String>,
    layers: Vec<LayerOut>,
}

async fn layer_out(st: &AppState, l: &LayerSource) -> ApiResult<LayerOut> {
    Ok(match l {
        LayerSource::Policy { policy_id, .. } => {
            let p = policies::get(&st.pool, st.tenant_id, *policy_id).await?;
            LayerOut {
                source: l.clone(),
                name: p.as_ref().map(|p| p.name.clone()),
                latest_version: p.and_then(|p| p.latest_version),
            }
        }
        LayerSource::Template { template_id, .. } => LayerOut {
            source: l.clone(),
            name: template_name(template_id),
            latest_version: None,
        },
        _ => LayerOut {
            source: l.clone(),
            name: None,
            latest_version: None,
        },
    })
}

fn template_name(id: &str) -> Option<String> {
    let (_, text) = POLICY_TEMPLATES.iter().find(|(name, _)| *name == id)?;
    serde_json::from_str::<Value>(text).ok()?["name"]
        .as_str()
        .map(str::to_owned)
}

/// `POST /api/v1/policy-stacks/resolve`.
pub async fn preview(
    State(st): State<AppState>,
    Json(body): Json<ResolveBody>,
) -> ApiResult<Json<ResolveAnswer>> {
    let mut conn = st.pool.acquire().await?;
    let loaded = load(&st, &mut conn, body.policy_id, &body.stack, &body.settings).await?;
    let (r, mut problems) = resolve_loaded(&loaded);
    if let Some(id) = body.policy_id {
        // What a publish would also refuse (schemas, content, warnings).
        let (_, more) = match crate::policy::check_settings(&st, id, r.settings.clone()).await {
            Ok(v) => v,
            Err(ApiError::BadRequest(m)) => (vec![], vec![m]),
            Err(e) => return Err(e),
        };
        problems.extend(more);
    }
    let mut layers = Vec::new();
    for l in &loaded.stack.layers {
        layers.push(layer_out(&st, l).await?);
    }
    Ok(Json(ResolveAnswer {
        settings: r.settings,
        trace: r.trace,
        removed: r.removed,
        relaxed_rules: r.relaxed_rules,
        problems,
        layers,
    }))
}

// ---- dependencies ------------------------------------------------------------------------------

#[derive(Serialize)]
pub struct Dependent {
    policy_id: Uuid,
    name: String,
    /// The latest version of the dependent.
    version: i64,
    /// The base version it uses (none for a template: its file hash).
    base_version: Option<i64>,
    template_sha256: Option<String>,
    follow_latest: bool,
    /// The base has moved on since (a newer version, or a changed template).
    base_changed: bool,
    has_draft: bool,
    groups: Vec<GroupRef>,
    used_by: Vec<Dependent>,
}

#[derive(Serialize)]
pub struct GroupRef {
    id: Uuid,
    name: String,
}

#[derive(Serialize)]
pub struct Dependencies {
    built_from: Vec<LayerOut>,
    /// Exceptions of the latest version (stacked policies only).
    exceptions: usize,
    used_by: Vec<Dependent>,
}

enum Of<'a> {
    Policy(Uuid),
    Template(&'a str),
}

async fn dependents(
    st: &AppState,
    graph: &BTreeMap<Uuid, Vec<Base>>,
    of: &Of<'_>,
    seen: &mut BTreeSet<Uuid>,
) -> ApiResult<Vec<Dependent>> {
    let mut out = Vec::new();
    for (pid, bs) in graph {
        let Some(b) = bs.iter().find(|b| match of {
            Of::Policy(id) => b.base_policy_id == Some(*id),
            Of::Template(t) => b.template_id.as_deref() == Some(*t),
        }) else {
            continue;
        };
        if !seen.insert(*pid) {
            continue;
        }
        let Some(p) = policies::get(&st.pool, st.tenant_id, *pid).await? else {
            continue;
        };
        let base_changed = match of {
            Of::Policy(id) => {
                let latest = policies::get(&st.pool, st.tenant_id, *id)
                    .await?
                    .and_then(|p| p.latest_version);
                latest > b.base_version
            }
            Of::Template(t) => template_settings(t)
                .map(|(_, sha)| Some(sha) != b.template_sha256)
                .unwrap_or(true),
        };
        let groups = policy_stacks::groups_of(&st.pool, st.tenant_id, *pid)
            .await?
            .into_iter()
            .map(|(id, name)| GroupRef { id, name })
            .collect();
        let used_by = Box::pin(dependents(st, graph, &Of::Policy(*pid), seen)).await?;
        out.push(Dependent {
            policy_id: *pid,
            name: p.name,
            version: b.version,
            base_version: b.base_version,
            template_sha256: b.template_sha256.clone(),
            follow_latest: b.follow_latest,
            base_changed,
            has_draft: policies::draft(&st.pool, st.tenant_id, *pid)
                .await?
                .is_some(),
            groups,
            used_by,
        });
    }
    Ok(out)
}

/// `GET /api/v1/policies/{id}/dependencies`.
pub async fn policy_dependencies(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Dependencies>> {
    let p = policies::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let graph = bases_by_policy(&st.pool, &st).await?;
    let mut built_from = Vec::new();
    let mut exceptions = 0;
    if let Some(v) = p.latest_version {
        let mut conn = st.pool.acquire().await?;
        if let Some(s) = policy_stacks::stack_of(&mut conn, st.tenant_id, id, v).await? {
            let s: Stack = serde_json::from_value(s).map_err(|e| ApiError::Internal(e.into()))?;
            exceptions = s.exceptions.len();
            for l in &s.layers {
                built_from.push(layer_out(&st, l).await?);
            }
        }
    }
    let used_by = dependents(&st, &graph, &Of::Policy(id), &mut BTreeSet::from([id])).await?;
    Ok(Json(Dependencies {
        built_from,
        exceptions,
        used_by,
    }))
}

/// `GET /api/v1/policy-templates/{id}/dependencies`.
pub async fn template_dependencies(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<Dependencies>> {
    if template_settings(&id).is_none() {
        return Err(ApiError::NotFound);
    }
    let graph = bases_by_policy(&st.pool, &st).await?;
    let used_by = dependents(&st, &graph, &Of::Template(&id), &mut BTreeSet::new()).await?;
    Ok(Json(Dependencies {
        built_from: vec![],
        exceptions: 0,
        used_by,
    }))
}

// ---- refresh dependents ------------------------------------------------------------------------

#[derive(Deserialize, Default)]
pub struct RefreshBody {
    /// Which dependents (every level); empty: all.
    #[serde(default)]
    policies: Vec<Uuid>,
    /// Pinned layers move to the base's latest version too.
    #[serde(default)]
    move_pins: bool,
    /// Publish them; otherwise leave drafts.
    #[serde(default)]
    publish: bool,
    #[serde(default)]
    confirm_warnings: bool,
    /// Only show what would change.
    #[serde(default)]
    dry_run: bool,
}

#[derive(Serialize)]
pub struct Refreshed {
    policy_id: Uuid,
    name: String,
    /// `published`, `drafted`, `skipped`, `unchanged` or `would_change` (dry run).
    outcome: &'static str,
    version: Option<i64>,
    /// Settings whose value changes (type and id).
    changed: Vec<String>,
    problems: Vec<String>,
}

#[derive(Serialize)]
pub struct RefreshAnswer {
    items: Vec<Refreshed>,
}

/// Dependents in the order to refresh them: a stack before the stacks built on it.
fn refresh_order(graph: &BTreeMap<Uuid, Vec<Base>>, roots: &[Uuid]) -> Vec<Uuid> {
    let mut order = Vec::new();
    let mut seen = BTreeSet::new();
    let mut frontier: Vec<Uuid> = roots.to_vec();
    while !frontier.is_empty() {
        let mut next = Vec::new();
        for (pid, bs) in graph {
            if bs
                .iter()
                .any(|b| b.base_policy_id.is_some_and(|p| frontier.contains(&p)))
                && seen.insert(*pid)
            {
                order.retain(|x| x != pid);
                order.push(*pid);
                next.push(*pid);
            }
        }
        frontier = next;
    }
    order
}

/// `POST /api/v1/policies/{id}/refresh-dependents`.
pub async fn refresh_policy(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    body: Option<Json<RefreshBody>>,
) -> ApiResult<(StatusCode, Json<RefreshAnswer>)> {
    policies::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    refresh(&st, Of::Policy(id), body.map(|b| b.0).unwrap_or_default()).await
}

/// `POST /api/v1/policy-templates/{id}/refresh-dependents`.
pub async fn refresh_template(
    State(st): State<AppState>,
    Path(id): Path<String>,
    body: Option<Json<RefreshBody>>,
) -> ApiResult<(StatusCode, Json<RefreshAnswer>)> {
    if template_settings(&id).is_none() {
        return Err(ApiError::NotFound);
    }
    refresh(
        &st,
        Of::Template(&id),
        body.map(|b| b.0).unwrap_or_default(),
    )
    .await
}

async fn refresh(
    st: &AppState,
    of: Of<'_>,
    body: RefreshBody,
) -> ApiResult<(StatusCode, Json<RefreshAnswer>)> {
    if body.publish && !body.dry_run && !crate::rbac::grants("policy.publish") {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message: "publishing the dependents needs policy.publish",
        });
    }
    let actor = crate::rbac::actor();
    let graph = bases_by_policy(&st.pool, st).await?;
    let direct: Vec<Uuid> = graph
        .iter()
        .filter(|(_, bs)| {
            bs.iter().any(|b| match &of {
                Of::Policy(id) => b.base_policy_id == Some(*id),
                Of::Template(t) => b.template_id.as_deref() == Some(*t),
            })
        })
        .map(|(p, _)| *p)
        .collect();
    let mut order = direct.clone();
    for p in refresh_order(&graph, &direct) {
        order.retain(|x| *x != p);
        order.push(p);
    }
    if !body.policies.is_empty() {
        order.retain(|p| body.policies.contains(p));
    }
    let mut items = Vec::new();
    let mut published_ids: Vec<Uuid> = vec![];
    for pid in order {
        let name = policies::get(&st.pool, st.tenant_id, pid)
            .await?
            .map(|p| p.name)
            .unwrap_or_default();
        let mut tx = st.pool.begin().await?;
        let Some(mut cur) = latest_body(st, &mut tx, pid).await? else {
            continue;
        };
        let mut stack = cur
            .stack
            .clone()
            .expect("latest_body returns stacked bodies");
        // Follow the new base: latest for followers (and pinned ones when asked); a base refreshed
        // in this run counts as moved.
        for l in stack.layers.iter_mut() {
            if let LayerSource::Policy {
                policy_id,
                version,
                follow_latest,
            } = l
            {
                let moved = matches!(of, Of::Policy(b) if b == *policy_id)
                    || published_ids.contains(policy_id);
                if *follow_latest || (body.move_pins && moved) {
                    *version = None;
                }
            }
            if let LayerSource::Template { sha256, .. } = l {
                *sha256 = None;
            }
        }
        cur.stack = Some(stack.clone());
        cur.confirm_warnings = body.confirm_warnings;
        let before = policies::get(&st.pool, st.tenant_id, pid)
            .await?
            .and_then(|p| p.latest_version);
        let old_settings = match before {
            Some(v) => policies::version(&mut tx, st.tenant_id, pid, v)
                .await?
                .map(|r| envelope_settings(r.envelope))
                .transpose()?
                .unwrap_or_default(),
            None => vec![],
        };
        let loaded = match load(st, &mut tx, Some(pid), &stack, &cur.settings).await {
            Ok(l) => l,
            Err(ApiError::BadRequest(m)) => {
                items.push(Refreshed {
                    policy_id: pid,
                    name,
                    outcome: "skipped",
                    version: None,
                    changed: vec![],
                    problems: vec![m],
                });
                continue;
            }
            Err(e) => return Err(e),
        };
        let (r, problems) = resolve_loaded(&loaded);
        let changed = changed_settings(&old_settings, &r.settings);
        if !problems.is_empty() {
            items.push(Refreshed {
                policy_id: pid,
                name,
                outcome: "skipped",
                version: None,
                changed,
                problems,
            });
            continue;
        }
        if changed.is_empty()
            && loaded.stack.layers == stack_layers_of(st, &mut tx, pid, before).await?
        {
            items.push(Refreshed {
                policy_id: pid,
                name,
                outcome: "unchanged",
                version: before,
                changed,
                problems: vec![],
            });
            continue;
        }
        if body.dry_run {
            items.push(Refreshed {
                policy_id: pid,
                name,
                outcome: "would_change",
                version: before,
                changed,
                problems: vec![],
            });
            continue;
        }
        if policies::draft(&st.pool, st.tenant_id, pid)
            .await?
            .is_some_and(|d| {
                d.updated_by != actor && !d.body.0.get("stack").is_some_and(|s| *s == json!(stack))
            })
        {
            items.push(Refreshed {
                policy_id: pid,
                name,
                outcome: "skipped",
                version: None,
                changed,
                problems: vec!["someone is editing its draft".into()],
            });
            continue;
        }
        if body.publish {
            match publish_in(st, &mut tx, pid, cur, &actor).await {
                Ok(p) => {
                    policies::delete_draft(&mut tx, st.tenant_id, pid).await?;
                    tx.commit().await?;
                    published_ids.push(pid);
                    items.push(Refreshed {
                        policy_id: pid,
                        name,
                        outcome: "published",
                        version: Some(p.version),
                        changed,
                        problems: vec![],
                    });
                }
                Err(ApiError::BadRequest(m)) => {
                    items.push(Refreshed {
                        policy_id: pid,
                        name,
                        outcome: "skipped",
                        version: None,
                        changed,
                        problems: vec![m],
                    });
                }
                Err(e) => return Err(e),
            }
        } else {
            let etag = Uuid::new_v4().simple().to_string();
            let _ = policies::save_draft(
                &mut tx,
                st.tenant_id,
                pid,
                &json!(cur),
                before,
                None,
                &etag,
                &actor,
            )
            .await?;
            tx.commit().await?;
            items.push(Refreshed {
                policy_id: pid,
                name,
                outcome: "drafted",
                version: before,
                changed,
                problems: vec![],
            });
        }
    }
    if !body.dry_run {
        let mut tx = st.pool.begin().await?;
        let target = match &of {
            Of::Policy(id) => format!("policy:{id}"),
            Of::Template(t) => format!("policy_template:{t}"),
        };
        audit::append(
            &mut tx,
            st.tenant_id,
            &actor,
            "policy.dependents_refreshed",
            &target,
            json!({"publish": body.publish, "move_pins": body.move_pins, "items": items.iter().map(|i| json!({"policy": i.policy_id, "outcome": i.outcome, "version": i.version})).collect::<Vec<_>>()}),
        )
        .await?;
        tx.commit().await?;
    }
    Ok((StatusCode::OK, Json(RefreshAnswer { items })))
}

async fn stack_layers_of(
    st: &AppState,
    conn: &mut sqlx::PgConnection,
    id: Uuid,
    v: Option<i64>,
) -> ApiResult<Vec<LayerSource>> {
    let Some(v) = v else { return Ok(vec![]) };
    Ok(
        match policy_stacks::stack_of(conn, st.tenant_id, id, v).await? {
            Some(s) => {
                serde_json::from_value::<Stack>(s)
                    .map_err(|e| ApiError::Internal(e.into()))?
                    .layers
            }
            None => vec![],
        },
    )
}

/// Settings (type and id) that are new, gone or different between two lists.
fn changed_settings(old: &[Setting], new: &[Setting]) -> Vec<String> {
    let key = |s: &Setting| {
        (
            split_type(&s.setting_type).0.to_owned(),
            s.id.clone(),
            s.scope,
        )
    };
    let a: BTreeMap<_, _> = old.iter().map(|s| (key(s), s)).collect();
    let b: BTreeMap<_, _> = new.iter().map(|s| (key(s), s)).collect();
    let mut out = Vec::new();
    for (k, s) in &b {
        if a.get(k)
            .map(|o| o.value != s.value || o.platforms != s.platforms)
            != Some(false)
        {
            out.push(format!("{} `{}`", s.setting_type, s.id));
        }
    }
    for (k, s) in &a {
        if !b.contains_key(k) {
            out.push(format!("{} `{}` (removed)", s.setting_type, s.id));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_keys_come_from_x_key() {
        assert_eq!(
            SchemaKeys.keys("windows.group_policy@1", "values"),
            Some(vec!["key".into(), "name".into()])
        );
        assert_eq!(
            SchemaKeys.keys("windows.security_policy@1", "user_rights"),
            Some(vec!["right".into()])
        );
        assert_eq!(SchemaKeys.keys("windows.group_policy@1", "nothing"), None);
    }

    #[test]
    fn untrusted_template_loads_and_resolves() {
        let (settings, sha) = template_settings("untrusted-device")
            .expect("the untrusted device template is embedded");
        assert_eq!(sha.len(), 64);
        let r = resolve(
            &[Layer {
                source: LayerSource::Own,
                settings: settings.clone(),
            }],
            &[],
            &SchemaKeys,
        );
        assert!(r.problems.is_empty());
        assert_eq!(r.settings.len(), settings.len());
    }

    #[test]
    fn refresh_goes_up_the_chain_in_order() {
        let (a, b, c) = (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3));
        let base = |p: Uuid, on: Uuid| Base {
            policy_id: p,
            version: 1,
            layer: 0,
            kind: "policy".into(),
            base_policy_id: Some(on),
            base_version: Some(1),
            follow_latest: true,
            template_id: None,
            template_sha256: None,
        };
        let graph = BTreeMap::from([(c, vec![base(c, b)]), (b, vec![base(b, a)])]);
        assert_eq!(refresh_order(&graph, &[a]), vec![b, c]);
        assert_eq!(depth_below(&graph, c, a, &mut BTreeSet::new()), (2, true));
    }
}
