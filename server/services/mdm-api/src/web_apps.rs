// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Web app catalogue and the server-filled fields of `desktop.web_app@1` / `android.web_app@1`
//! (docs/contracts/v1.md §28; PLAN.md "Web apps as installable apps"). `app.view` reads,
//! `app.upload` changes. The server never calls a web app's site: staging looks for its icon there
//! (`web_app_detect.rs`).

use crate::apps::{content_err, store};
use crate::AppState;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use mdm_core::policy::Setting;
use mdm_core::web_apps::{self, Fields, IconRef};
use mdm_db::{apps, audit, web_apps as db};
use mdm_http::{page_limit, page_offset, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::web_app_detect;
use crate::web_app_icons::{self, Made};

async fn http_hosts(st: &AppState) -> ApiResult<Vec<String>> {
    let v = st.settings.get(&st.pool, st.tenant_id).await?;
    Ok(v.str("web_apps.http_hosts")
        .split(',')
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect())
}

fn field_err(e: web_apps::FieldError) -> ApiError {
    ApiError::BadRequest(e.to_string())
}

/// Store a made icon set in the content store and register its blobs (inside `tx`).
pub(crate) async fn store_icons(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    made: Vec<Made>,
    actor: &str,
) -> ApiResult<Vec<IconRef>> {
    let cs = store(st)?;
    let mut out = Vec::with_capacity(made.len());
    for m in made {
        let stored = cs
            .put_bytes(&m.bytes, web_app_icons::MAX_PNG as u64)
            .await
            .map_err(content_err)?;
        let media = if m.format == "ico" {
            "image/x-icon"
        } else {
            "image/png"
        };
        apps::register_blob(
            tx,
            st.tenant_id,
            &stored.sha256,
            stored.size as i64,
            media,
            Some(&format!("web-app-icon-{}-{}.{}", m.purpose, m.px, m.format)),
            actor,
        )
        .await?;
        out.push(IconRef {
            sha256: stored.sha256,
            size: stored.size,
            px: m.px,
            format: m.format.into(),
            purpose: m.purpose.into(),
        });
    }
    Ok(out)
}

fn made(upload: Option<&[u8]>, f: &Fields) -> ApiResult<Vec<Made>> {
    web_app_icons::make(
        upload,
        f.theme_color.as_deref(),
        f.background_color.as_deref(),
    )
    .map_err(|e| ApiError::BadRequest(e.to_string()))
}

#[derive(Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    cursor: Option<Uuid>,
    #[serde(default)]
    limit: Option<i64>,
    /// Rows to skip, for numbered pages.
    #[serde(default)]
    offset: Option<i64>,
}

#[derive(Serialize)]
pub struct Page {
    items: Vec<db::WebApp>,
    next_cursor: Option<String>,
    /// Every web app the search matches, for numbered pages.
    total: i64,
}

/// `GET /api/v1/web-apps`
pub async fn list(State(st): State<AppState>, Query(q): Query<ListQuery>) -> ApiResult<Json<Page>> {
    let limit = page_limit(q.limit);
    let search =
        q.q.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 100);
    let offset = page_offset(q.offset);
    let items = db::list(&st.pool, st.tenant_id, search, q.cursor, limit, offset).await?;
    let total = db::count(&st.pool, st.tenant_id, search).await?;
    let next_cursor = (items.len() as i64 == limit)
        .then(|| items.last().map(|w| w.id.to_string()))
        .flatten();
    Ok(Json(Page {
        items,
        next_cursor,
        total,
    }))
}

pub(crate) fn with_etag(w: db::WebApp) -> Response {
    let tag = format!("\"{}\"", w.version);
    ([(header::ETAG, tag)], Json(w)).into_response()
}

/// `POST /api/v1/web-apps`: a new entry with a drawn icon until the one on its site is found or one
/// is uploaded.
pub async fn create(
    State(st): State<AppState>,
    Json(body): Json<Fields>,
) -> ApiResult<(StatusCode, Response)> {
    let f = web_apps::validate(&body, &http_hosts(&st).await?).map_err(field_err)?;
    let actor = crate::rbac::actor();
    let icons = made(None, &f)?;
    let mut tx = st.pool.begin().await?;
    let icons = store_icons(&st, &mut tx, icons, &actor).await?;
    let w = db::create(&mut tx, st.tenant_id, &f, &icons, &actor).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "web_app.create",
        &format!("web_app:{}", w.id),
        json!({"name": f.name, "start_url": f.start_url}),
    )
    .await?;
    web_app_detect::queue(&st, &mut tx, &w, &actor).await?;
    let w = db::get(&mut tx, st.tenant_id, w.id)
        .await?
        .ok_or(ApiError::NotFound)?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, with_etag(w)))
}

/// `GET /api/v1/web-apps/{id}` (deleted entries too: policy history names them).
pub async fn get(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<Response> {
    let mut conn = st.pool.acquire().await?;
    let w = db::get(&mut conn, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(with_etag(w))
}

pub(crate) fn if_match(headers: &HeaderMap) -> ApiResult<Option<i64>> {
    let Some(v) = headers.get(header::IF_MATCH) else {
        return Ok(None);
    };
    let s = v
        .to_str()
        .unwrap_or("")
        .trim()
        .trim_start_matches("W/")
        .trim_matches('"');
    s.parse()
        .map(Some)
        .map_err(|_| ApiError::BadRequest("If-Match must be the entry's version (its ETag)".into()))
}

/// `PATCH /api/v1/web-apps/{id}`: the given fields replace the stored ones (`null` clears an
/// optional one); the version goes up. `If-Match` with the ETag refuses a stale change (`412`).
pub async fn update(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Response> {
    let Value::Object(patch) = body else {
        return Err(ApiError::BadRequest("expected a JSON object".into()));
    };
    let expect = if_match(&headers)?;
    let actor = crate::rbac::actor();
    let hosts = http_hosts(&st).await?;
    let mut tx = st.pool.begin().await?;
    let cur = db::get(&mut tx, st.tenant_id, id)
        .await?
        .filter(|w| w.deleted_at.is_none())
        .ok_or(ApiError::NotFound)?;
    let mut merged =
        serde_json::to_value(cur.fields()).map_err(|e| ApiError::Internal(e.into()))?;
    for (k, v) in &patch {
        merged[k] = v.clone();
    }
    let wanted: Fields =
        serde_json::from_value(merged).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let f = web_apps::validate(&wanted, &hosts).map_err(field_err)?;
    let mut w = match db::update(&mut tx, st.tenant_id, id, &f, expect).await? {
        None => return Err(ApiError::NotFound),
        Some(Err(now)) => {
            return Err(ApiError::PreconditionFailed(format!(
                "the web app changed meanwhile (now version {now}); reload it"
            )))
        }
        Some(Ok(w)) => w,
    };
    // Icons the server drew or found follow the colours; an upload stays as it is.
    let colours_changed =
        cur.theme_color != f.theme_color || cur.background_color != f.background_color;
    let source = cur.icon_source_sha256.as_deref();
    let redrawn = match (colours_changed, source) {
        (true, None) => Some(made(None, &f)?),
        (true, Some(sha)) if cur.icon_origin == "detected" => {
            let bytes = match store(&st)?.path(sha) {
                Some(p) => tokio::fs::read(p).await.unwrap_or_default(),
                None => vec![],
            };
            // The file was readable when it was found; if it is gone, the icon stays.
            web_app_detect::found_set(vec![bytes], f.background_color.clone())
                .await
                .ok()
                .map(|(_, set)| set)
        }
        _ => None,
    };
    if let Some(set) = redrawn {
        let icons = store_icons(&st, &mut tx, set, &actor).await?;
        w = db::set_icons(
            &mut tx,
            st.tenant_id,
            id,
            source,
            &cur.icon_origin,
            &icons,
            cur.icon_publish,
        )
        .await?
        .ok_or(ApiError::NotFound)?;
    }
    if cur.start_url != f.start_url && cur.icon_origin != "uploaded" {
        web_app_detect::queue(&st, &mut tx, &w, &actor).await?;
        w = db::get(&mut tx, st.tenant_id, id)
            .await?
            .ok_or(ApiError::NotFound)?;
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "web_app.update",
        &format!("web_app:{id}"),
        json!({"changed": patch.keys().collect::<Vec<_>>(), "version": w.version}),
    )
    .await?;
    tx.commit().await?;
    Ok(with_etag(w))
}

/// `POST /api/v1/web-apps/{id}/icon`: body = a square PNG (≥ 512 px) or an SVG (≤ 1 MB); type
/// from the bytes. Makes and stores the whole set (§28.3), in place of a drawn or found icon.
pub async fn upload_icon(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    body: Bytes,
) -> ApiResult<Response> {
    if body.len() > web_app_icons::MAX_PNG {
        return Err(ApiError::BadRequest(
            "the icon is too large (PNG 8 MB, SVG 1 MB)".into(),
        ));
    }
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let cur = db::get(&mut tx, st.tenant_id, id)
        .await?
        .filter(|w| w.deleted_at.is_none())
        .ok_or(ApiError::NotFound)?;
    let f = cur.fields();
    let set = made(Some(&body), &f)?;
    // Keep the upload itself for later re-rendering (never sent to devices).
    let cs = store(&st)?;
    let src = cs
        .put_bytes(&body, web_app_icons::MAX_PNG as u64)
        .await
        .map_err(content_err)?;
    let media = if web_app_icons::is_png(&body) {
        "image/png"
    } else {
        "image/svg+xml"
    };
    apps::register_blob(
        &mut tx,
        st.tenant_id,
        &src.sha256,
        src.size as i64,
        media,
        Some("web-app-icon-source"),
        &actor,
    )
    .await?;
    let icons = store_icons(&st, &mut tx, set, &actor).await?;
    db::drop_lookup(&mut tx, st.tenant_id, id).await?;
    let w = db::set_icons(
        &mut tx,
        st.tenant_id,
        id,
        Some(&src.sha256),
        "uploaded",
        &icons,
        web_app_detect::may_publish(),
    )
    .await?
    .ok_or(ApiError::NotFound)?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "web_app.icon",
        &format!("web_app:{id}"),
        json!({"source_sha256": src.sha256, "media_type": media, "version": w.version}),
    )
    .await?;
    tx.commit().await?;
    Ok(with_etag(w))
}

/// `GET /api/v1/web-apps/{id}/manifest`: the W3C Web App Manifest made from the entry (for
/// checks; devices get the fields in the signed setting).
pub async fn manifest(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    let mut conn = st.pool.acquire().await?;
    let w = db::get(&mut conn, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(Json(web_apps::manifest(
        &w.id.to_string(),
        &w.fields(),
        &w.icons.0,
        |sha| format!("/api/v1/content/images/{sha}"),
    )))
}

fn uses(settings: &[Setting], id: Uuid) -> bool {
    let id = id.to_string();
    settings.iter().any(|s| {
        (s.setting_type == web_apps::DESKTOP_TYPE || s.setting_type == web_apps::ANDROID_TYPE)
            && s.value.pointer("/mdm/app_id").and_then(Value::as_str) == Some(id.as_str())
    })
}

#[derive(Serialize)]
pub struct DeletedWebApp {
    id: Uuid,
    deleted: bool,
}

/// `DELETE /api/v1/web-apps/{id}`: archive; refused (`409`, naming them) while the latest or an
/// assigned version of a policy uses it.
pub async fn delete(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<DeletedWebApp>> {
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let mut names = std::collections::BTreeSet::new();
    for (name, env) in db::current_envelopes(&mut tx, st.tenant_id).await? {
        let pv = crate::app_updates::payload_of(&env)?;
        if uses(&pv.settings, id) {
            names.insert(name);
        }
    }
    if !names.is_empty() {
        return Err(ApiError::Conflict(format!(
            "the web app is in use by {}: remove it from {} first",
            names.iter().cloned().collect::<Vec<_>>().join(", "),
            if names.len() == 1 {
                "that policy"
            } else {
                "those policies"
            }
        )));
    }
    if !db::archive(&mut tx, st.tenant_id, id, &actor).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "web_app.delete",
        &format!("web_app:{id}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(DeletedWebApp { id, deleted: true }))
}

/// At publish (§28.2): fill every server-filled field of web app settings from the catalogue entry
/// named by `mdm.app_id`, dropping what the request said; refuse an unknown or deleted entry. A
/// setting on the default id takes the web app's id; any other id must be it.
pub async fn stamp(st: &AppState, settings: &mut [Setting]) -> ApiResult<()> {
    let mut conn = None;
    for s in settings.iter_mut() {
        let desktop = s.setting_type == web_apps::DESKTOP_TYPE;
        if !desktop && s.setting_type != web_apps::ANDROID_TYPE {
            continue;
        }
        let id = s
            .value
            .pointer("/mdm/app_id")
            .and_then(Value::as_str)
            .and_then(|a| a.parse::<Uuid>().ok())
            .ok_or_else(|| {
                ApiError::BadRequest(format!(
                    "{} `{}`: mdm.app_id must name a web app",
                    s.setting_type, s.id
                ))
            })?;
        if conn.is_none() {
            conn = Some(st.pool.acquire().await?);
        }
        let c = conn.as_mut().expect("connection");
        let w = db::get(c, st.tenant_id, id)
            .await?
            .filter(|w| w.deleted_at.is_none())
            .ok_or_else(|| {
                ApiError::BadRequest(format!(
                    "{} `{}`: web app {id} doesn't exist or was deleted",
                    s.setting_type, s.id
                ))
            })?;
        // The console picks the web app inside the value; a setting still on the default id
        // takes the web app's id, so admins never type it.
        if s.id == "default" {
            s.id = id.to_string();
        }
        if s.id != id.to_string() {
            return Err(ApiError::BadRequest(format!(
                "{} `{}`: the setting id must be the web app's id ({id})",
                s.setting_type, s.id
            )));
        }
        let Some(o) = s.value.as_object_mut() else {
            return Err(ApiError::BadRequest(format!(
                "{} `{}`: expected an object",
                s.setting_type, s.id
            )));
        };
        let f = w.fields();
        let icons = serde_json::to_value(&w.icons.0).map_err(|e| ApiError::Internal(e.into()))?;
        let put = |o: &mut serde_json::Map<String, Value>, k: &str, v: Option<&String>| match v {
            Some(v) => {
                o.insert(k.into(), Value::String(v.clone()));
            }
            None => {
                o.remove(k);
            }
        };
        if desktop {
            put(o, "name", Some(&f.name));
            put(o, "short_name", f.short_name.as_ref());
            put(o, "description", f.description.as_ref());
            put(o, "publisher", f.publisher.as_ref());
            put(o, "category", f.category.as_ref());
            put(o, "start_url", Some(&f.start_url));
            put(o, "scope", f.scope.as_ref());
            put(o, "display", Some(&f.display));
            put(o, "theme_color", f.theme_color.as_ref());
            put(o, "background_color", f.background_color.as_ref());
        } else {
            put(o, "title", Some(&f.name));
            put(o, "startUrl", Some(&f.start_url));
            o.insert(
                "displayMode".into(),
                json!(web_apps::amapi_display(&f.display)),
            );
            o.insert("versionCode".into(), json!(w.version));
        }
        let m = o
            .entry("mdm")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or_else(|| {
                ApiError::BadRequest(format!(
                    "{} `{}`: mdm must be an object",
                    s.setting_type, s.id
                ))
            })?;
        m.insert("app_id".into(), json!(id.to_string()));
        m.insert("version".into(), json!(w.version));
        m.insert("icons".into(), icons);
        if !desktop {
            put(m, "scope", f.scope.as_ref());
            put(m, "themeColor", f.theme_color.as_ref());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uses_matches_only_web_app_settings_by_id() {
        let id = Uuid::now_v7();
        let s = |t: &str, app: &str| Setting {
            setting_type: t.into(),
            id: app.into(),
            scope: Default::default(),
            value: json!({"mdm": {"app_id": app}}),
            platforms: vec![],
        };
        assert!(uses(&[s(web_apps::DESKTOP_TYPE, &id.to_string())], id));
        assert!(uses(&[s(web_apps::ANDROID_TYPE, &id.to_string())], id));
        assert!(!uses(&[s("desktop.store_app@1", &id.to_string())], id));
        assert!(!uses(
            &[s(web_apps::DESKTOP_TYPE, &Uuid::now_v7().to_string())],
            id
        ));
    }
}
