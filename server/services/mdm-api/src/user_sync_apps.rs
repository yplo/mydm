// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `/api/v1/user-sync/apps`: settings sync app definitions (docs/design/user-settings-sync.md,
//! "Adding apps: definitions uploaded by admins"; contract docs/contracts/v1.md §36).
//!
//! Built-in definitions ship in `schema/user-sync/apps` (embedded); admins upload their own with
//! `user_sync.manage_apps`. Every upload passes the JSON Schema and the guard rails of
//! `mdm_core::user_sync::app_def::check` (the same code the device runs again), its version must
//! be higher than any before it, and it is stored insert-only. Definitions reach devices only
//! inside the signed policy: at publish [`stamp`] writes the full definition of every app a
//! `desktop.user_sync@1` setting allows into its `app_definitions`, so the policy signature
//! covers them.

use crate::answers::Items;
use crate::rbac;
use crate::AppState;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use mdm_core::policy::Setting;
use mdm_core::user_sync::app_def::{check, AppDef};
use mdm_db::{audit, user_sync as db};
use mdm_http::{ApiError, ApiResult};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::OnceLock;

const SETTING_TYPE: &str = "desktop.user_sync@1";
/// Largest definition accepted.
const MAX_DEFINITION_BYTES: usize = 64 * 1024;

fn validator() -> &'static jsonschema::Validator {
    static V: OnceLock<jsonschema::Validator> = OnceLock::new();
    V.get_or_init(|| {
        let schema: Value =
            serde_json::from_str(include_str!("../../../../schema/user-sync/app.schema.json"))
                .expect("app.schema.json parses");
        jsonschema::draft202012::new(&schema).expect("app.schema.json compiles")
    })
}

/// Parse and check a definition the way an upload is checked.
pub fn parse(v: &Value) -> Result<AppDef, String> {
    let errors: Vec<String> = validator()
        .iter_errors(v)
        .take(5)
        .map(|e| format!("{e} at {}", e.instance_path))
        .collect();
    if !errors.is_empty() {
        return Err(errors.join("; "));
    }
    let d: AppDef = serde_json::from_value(v.clone()).map_err(|e| e.to_string())?;
    check(&d).map_err(|e| e.to_string())?;
    Ok(d)
}

/// The built-in definitions, by id.
pub fn built_in() -> BTreeMap<String, Value> {
    crate::policy::USER_SYNC_APPS
        .iter()
        .map(|(id, text)| {
            (
                id.to_string(),
                serde_json::from_str(text).expect("built-in definitions parse"),
            )
        })
        .collect()
}

/// One app as the console lists it.
struct Current {
    definition: Option<Value>,
    source: &'static str,
    built_in_version: Option<u64>,
    uploaded: Option<db::UploadedApp>,
}

/// Every app with its current definition: an upload wins over the built-in when its version is
/// higher; a removed upload leaves the built-in (if any) in place.
async fn current(st: &AppState) -> ApiResult<BTreeMap<String, Current>> {
    let mut out: BTreeMap<String, Current> = built_in()
        .into_iter()
        .map(|(id, d)| {
            let v = d["version"].as_u64();
            (
                id,
                Current {
                    definition: Some(d),
                    source: "built_in",
                    built_in_version: v,
                    uploaded: None,
                },
            )
        })
        .collect();
    for u in db::uploaded_apps(&st.pool, st.tenant_id).await? {
        let e = out.entry(u.app_id.clone()).or_insert(Current {
            definition: None,
            source: "uploaded",
            built_in_version: None,
            uploaded: None,
        });
        if !u.removed && (u.version as u64) > e.built_in_version.unwrap_or(0) {
            e.definition = u.definition.clone();
            e.source = if e.built_in_version.is_some() {
                "uploaded_replaces_built_in"
            } else {
                "uploaded"
            };
        }
        e.uploaded = Some(u);
    }
    Ok(out)
}

/// What a definition touches, in plain words for the admin.
pub fn touches(d: &Value) -> Vec<String> {
    let mut out = vec![];
    for s in d["stores"].as_array().into_iter().flatten() {
        let kind = s["kind"].as_str().unwrap_or_default();
        let platform = s["platform"].as_str().unwrap_or_default();
        let loc = s["location"].as_str().unwrap_or_default();
        let what = match kind {
            "registry" => format!("registry key {loc}"),
            "dconf" => format!("dconf folder {loc}"),
            "xml_elements" => format!("XML elements in {loc}"),
            "folder" => format!(
                "files {} in {loc}",
                s["pattern"].as_str().unwrap_or_default()
            ),
            _ => format!("{kind} file {loc}"),
        };
        let secrets = s["secrets"].as_array().map(Vec::len).unwrap_or(0);
        let mut line = format!(
            "{platform}: {what}, {} allowed",
            s["allow"].as_array().map(Vec::len).unwrap_or(0)
        );
        if secrets > 0 {
            line += &format!(", {secrets} password value(s) synced as credentials");
        }
        if d["opt_in"] == true && out.is_empty() {
            out.push("used only when a policy names it".to_string());
        }
        if s["apply_when_closed"] == true {
            line += ", written only while the app is closed";
        }
        out.push(line);
    }
    out
}

#[derive(Serialize)]
pub struct AppSummary {
    id: String,
    /// Null, like the fields below, when the definition was removed.
    name: Option<String>,
    description: Option<String>,
    version: Option<u64>,
    platforms: Option<Value>,
    source: &'static str,
    built_in_version: Option<u64>,
    removed: bool,
    uploaded_by: Option<String>,
    uploaded_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The files and registry keys it syncs, in words.
    touches: Vec<String>,
}

fn summary(id: &str, c: &Current) -> AppSummary {
    let d = c.definition.as_ref();
    AppSummary {
        id: id.to_string(),
        name: d.and_then(|d| d["name"].as_str()).map(str::to_string),
        description: d
            .and_then(|d| d["description"].as_str())
            .map(str::to_string),
        version: d.and_then(|d| d["version"].as_u64()),
        platforms: d.map(|d| d["platforms"].clone()),
        source: c.source,
        built_in_version: c.built_in_version,
        removed: c.definition.is_none(),
        uploaded_by: c.uploaded.as_ref().map(|u| u.actor.clone()),
        uploaded_at: c.uploaded.as_ref().map(|u| u.created_at),
        touches: d.map(touches).unwrap_or_default(),
    }
}

/// `GET /api/v1/user-sync/apps`.
pub async fn list(State(st): State<AppState>) -> ApiResult<Json<Items<AppSummary>>> {
    let items = current(&st)
        .await?
        .iter()
        .map(|(id, c)| summary(id, c))
        .collect();
    Ok(Json(Items { items }))
}

#[derive(Serialize)]
pub struct AppDetail {
    #[serde(flatten)]
    summary: AppSummary,
    /// The whole definition (`user_sync_app@1`), or null when it was removed.
    definition: Option<Value>,
}

/// `GET /api/v1/user-sync/apps/{id}`: the summary and the whole current definition.
pub async fn get(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult<Json<AppDetail>> {
    let all = current(&st).await?;
    let c = all.get(&id).ok_or(ApiError::NotFound)?;
    Ok(Json(AppDetail {
        summary: summary(&id, c),
        definition: c.definition.clone(),
    }))
}

#[derive(Serialize)]
pub struct UploadedDefinition {
    id: String,
    version: u32,
    touches: Vec<String>,
}

/// `POST /api/v1/user-sync/apps`: upload a definition (new app, or a higher version of one).
pub async fn upload(
    State(st): State<AppState>,
    Json(body): Json<Value>,
) -> ApiResult<(StatusCode, Json<UploadedDefinition>)> {
    if serde_json::to_vec(&body).map(|b| b.len()).unwrap_or(0) > MAX_DEFINITION_BYTES {
        return Err(ApiError::BadRequest(format!(
            "a definition is at most {} KiB",
            MAX_DEFINITION_BYTES / 1024
        )));
    }
    let d = parse(&body).map_err(ApiError::BadRequest)?;
    let built_in_version = built_in()
        .get(&d.id)
        .and_then(|b| b["version"].as_u64())
        .unwrap_or(0);
    let actor = rbac::actor();
    let mut tx = st.pool.begin().await?;
    let highest = db::highest_app_version(&mut tx, st.tenant_id, &d.id).await? as u64;
    let floor = highest.max(built_in_version);
    if (d.version as u64) <= floor {
        return Err(ApiError::Conflict(format!(
            "version {} of `{}` is not higher than the current {floor}",
            d.version, d.id
        )));
    }
    // Store what was checked, re-serialised from the parsed definition (unknown fields dropped).
    let stored = serde_json::to_value(&d).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    db::insert_app(
        &mut tx,
        st.tenant_id,
        &d.id,
        d.version as i32,
        Some(&stored),
        &actor,
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        if highest == 0 && built_in_version == 0 {
            "user_sync.app_added"
        } else {
            "user_sync.app_updated"
        },
        &format!("user_sync_app:{}", d.id),
        json!({"version": d.version, "touches": touches(&stored)}),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(UploadedDefinition {
            id: d.id,
            version: d.version,
            touches: touches(&stored),
        }),
    ))
}

/// `DELETE /api/v1/user-sync/apps/{id}`: remove an uploaded definition. A built-in one comes back
/// in its place; built-in apps themselves are turned off per policy (`apps`), not removed.
pub async fn remove(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult<StatusCode> {
    let all = current(&st).await?;
    let c = all.get(&id).ok_or(ApiError::NotFound)?;
    let Some(u) = c.uploaded.as_ref().filter(|u| !u.removed) else {
        return Err(ApiError::Conflict(
            "only an uploaded definition can be removed; leave a built-in app out of the policy's apps instead".into(),
        ));
    };
    let actor = rbac::actor();
    let mut tx = st.pool.begin().await?;
    let highest = db::highest_app_version(&mut tx, st.tenant_id, &id).await?;
    db::insert_app(
        &mut tx,
        st.tenant_id,
        &id,
        highest.max(u.version),
        None,
        &actor,
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "user_sync.app_removed",
        &format!("user_sync_app:{id}"),
        json!({"version": u.version}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// At publish: fill `app_definitions` of every `desktop.user_sync@1` setting with the current
/// definition of each app it allows (all apps when `apps` is empty). Anything sent is replaced.
pub async fn stamp(st: &AppState, settings: &mut [Setting]) -> ApiResult<()> {
    if !settings.iter().any(|s| s.setting_type == SETTING_TYPE) {
        return Ok(());
    }
    let all = current(st).await?;
    for s in settings
        .iter_mut()
        .filter(|s| s.setting_type == SETTING_TYPE)
    {
        let wanted: Vec<String> = s.value["apps"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let mut defs = vec![];
        if wanted.is_empty() {
            defs.extend(all.values().filter_map(|c| c.definition.clone()));
        } else {
            for id in &wanted {
                match all.get(id).and_then(|c| c.definition.clone()) {
                    Some(d) => defs.push(d),
                    None => {
                        return Err(ApiError::BadRequest(format!(
                            "{SETTING_TYPE} `{}`: no app definition `{id}`",
                            s.id
                        )))
                    }
                }
            }
        }
        if let Some(o) = s.value.as_object_mut() {
            o.insert("app_definitions".into(), Value::Array(defs));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_in_definitions_pass_the_upload_checks() {
        let b = built_in();
        assert!(b.len() >= 10);
        for (id, d) in &b {
            let parsed = parse(d).unwrap_or_else(|e| panic!("{id}: {e}"));
            assert_eq!(&parsed.id, id);
            assert!(!touches(d).is_empty());
        }
    }

    #[test]
    fn an_upload_outside_the_guard_rails_is_refused() {
        let mut d = built_in()["winmerge"].clone();
        d["stores"][0]["location"] = json!(r"HKLM\Software\X");
        assert!(parse(&d).unwrap_err().contains("outside"));
        let mut d = built_in()["winmerge"].clone();
        d["stores"][0]["merge"] = json!("magic");
        assert!(parse(&d).is_err());
        let mut d = built_in()["winmerge"].clone();
        d["format"] = json!("user_sync_app@2");
        assert!(parse(&d).is_err());
    }
}
