// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `/api/v1/end-users`: device users, the people who use managed devices (PLAN.md, "Device
//! users"). Not console accounts (`/api/v1/users`). Devices enroll without a user; an admin creates
//! the user here (one by one or as a CSV import the console parses) and assigns devices with
//! `PATCH /api/v1/devices/{id}` `{"primary_user_id": …}`. Nothing here reaches devices, so agents of
//! every version are unaffected.

use crate::AppState;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use mdm_db::{audit, end_users};
use mdm_http::{check_len, page_limit, page_offset, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

/// Most rows one import may carry.
pub const IMPORT_MAX: usize = 5000;

#[derive(Serialize)]
pub struct Page<T> {
    items: Vec<T>,
    next_cursor: Option<String>,
    /// Every user the filter matches, for numbered pages.
    total: i64,
}

#[derive(Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    hide_disabled: bool,
    cursor: Option<Uuid>,
    limit: Option<i64>,
    /// Rows to skip, for numbered pages.
    #[serde(default)]
    offset: Option<i64>,
}

pub async fn list(
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Page<end_users::EndUser>>> {
    let limit = page_limit(q.limit);
    let filter = end_users::Filter {
        q: q.q
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 100),
        hide_disabled: q.hide_disabled,
        after: q.cursor,
        limit,
        offset: page_offset(q.offset),
    };
    let items = end_users::list(&st.pool, st.tenant_id, &filter).await?;
    let total = end_users::count(&st.pool, st.tenant_id, &filter).await?;
    let next_cursor = (items.len() as i64 == limit)
        .then(|| items.last().map(|u| u.id.to_string()))
        .flatten();
    Ok(Json(Page {
        items,
        next_cursor,
        total,
    }))
}

pub async fn get(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<end_users::EndUser>> {
    end_users::get(&st.pool, st.tenant_id, id)
        .await?
        .map(Json)
        .ok_or(ApiError::NotFound)
}

/// A user as written in a request. Optional fields left out or empty are stored as nothing.
#[derive(Deserialize, Default, Clone)]
pub struct UserBody {
    #[serde(default)]
    username: String,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    department: Option<String>,
    #[serde(default)]
    employee_id: Option<String>,
    #[serde(default)]
    notes: Option<String>,
    /// PATCH only: disable (true) or enable (false); left out = unchanged.
    #[serde(default)]
    disabled: Option<bool>,
}

fn opt(s: &Option<String>) -> Option<&str> {
    s.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

/// Check a body and return its fields, trimmed.
fn fields(b: &UserBody) -> Result<end_users::Fields<'_>, String> {
    let username = b.username.trim();
    if username.is_empty() {
        return Err("`username` is required".into());
    }
    if username.len() > 128 || username.chars().any(char::is_control) {
        return Err("`username` must be 1 to 128 characters without control characters".into());
    }
    for (name, v, max) in [
        ("display_name", &b.display_name, 200),
        ("email", &b.email, 254),
        ("department", &b.department, 200),
        ("employee_id", &b.employee_id, 64),
        ("notes", &b.notes, 2000),
    ] {
        check_len(name, v.as_deref(), max).map_err(|e| e.to_string())?;
    }
    if let Some(e) = opt(&b.email) {
        let ok = e.split_once('@').is_some_and(|(l, d)| {
            !l.is_empty() && !d.is_empty() && !e.contains(char::is_whitespace)
        });
        if !ok {
            return Err("`email` is not an email address".into());
        }
    }
    Ok(end_users::Fields {
        username,
        display_name: opt(&b.display_name).unwrap_or(""),
        email: opt(&b.email),
        department: opt(&b.department),
        employee_id: opt(&b.employee_id),
        notes: opt(&b.notes),
    })
}

fn detail(f: &end_users::Fields<'_>) -> serde_json::Value {
    json!({
        "username": f.username,
        "display_name": f.display_name,
        "email": f.email,
        "department": f.department,
        "employee_id": f.employee_id,
    })
}

fn taken() -> ApiError {
    ApiError::Conflict("another device user has this username".into())
}

pub async fn create(
    State(st): State<AppState>,
    Json(b): Json<UserBody>,
) -> ApiResult<(StatusCode, Json<end_users::EndUser>)> {
    let f = fields(&b).map_err(ApiError::BadRequest)?;
    let admins = mdm_db::company_admin::names(&st.pool, st.tenant_id).await?;
    if let Some(e) = crate::company_admin::clash(f.username, &admins) {
        return Err(ApiError::BadRequest(e));
    }
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let u = end_users::create(&mut tx, st.tenant_id, &f, &actor)
        .await?
        .ok_or_else(taken)?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "end_user.create",
        &format!("end_user:{}", u.id),
        detail(&f),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(u)))
}

/// `PATCH /api/v1/end-users/{id}`: fields left out keep their value; an empty string clears one.
pub async fn patch(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<UserBody>,
) -> ApiResult<Json<end_users::EndUser>> {
    let cur = end_users::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let pick = |new: &Option<String>, old: &Option<String>| new.clone().or_else(|| old.clone());
    let merged = UserBody {
        username: if b.username.trim().is_empty() {
            cur.username.clone()
        } else {
            b.username.clone()
        },
        display_name: b
            .display_name
            .clone()
            .or_else(|| Some(cur.display_name.clone())),
        email: pick(&b.email, &cur.email),
        department: pick(&b.department, &cur.department),
        employee_id: pick(&b.employee_id, &cur.employee_id),
        notes: pick(&b.notes, &cur.notes),
        disabled: None,
    };
    let f = fields(&merged).map_err(ApiError::BadRequest)?;
    if f.username != cur.username {
        let admins = mdm_db::company_admin::names(&st.pool, st.tenant_id).await?;
        if let Some(e) = crate::company_admin::clash(f.username, &admins) {
            return Err(ApiError::BadRequest(e));
        }
    }
    let disabled = b.disabled.unwrap_or(cur.disabled_at.is_some());
    let mut tx = st.pool.begin().await?;
    let u = match end_users::update(&mut tx, st.tenant_id, id, &f, disabled).await? {
        end_users::Update::Done(u) => *u,
        end_users::Update::NotFound => return Err(ApiError::NotFound),
        end_users::Update::UsernameTaken => return Err(taken()),
    };
    let mut d = detail(&f);
    d["disabled"] = json!(disabled);
    audit::append(
        &mut tx,
        st.tenant_id,
        &crate::rbac::actor(),
        "end_user.update",
        &format!("end_user:{id}"),
        d,
    )
    .await?;
    if disabled != cur.disabled_at.is_some() {
        // Disabled people are in no user group: their devices' policies change.
        let theirs = mdm_db::user_groups::devices_of_user(&mut tx, st.tenant_id, id).await?;
        mdm_db::user_groups::nudge(&mut tx, st.tenant_id, &theirs).await?;
    }
    tx.commit().await?;
    Ok(Json(u))
}

/// `DELETE /api/v1/end-users/{id}`: the user's devices stay enrolled and become unassigned.
/// Refused while the user has sign-in factors: their reset asks for a second step and tells the
/// devices. SSO sessions and tokens end, and the apps in them are told.
pub async fn delete(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<StatusCode> {
    let person = mdm_db::sso::person(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let mut tx = st.pool.begin().await?;
    let factors = mdm_db::signin_factors::active_of_user(&mut tx, st.tenant_id, id).await?;
    if factors > 0 {
        return Err(ApiError::Conflict(format!(
            "the user has {factors} sign-in factors: reset them first, so their devices drop them too"
        )));
    }
    let ended = mdm_db::sso::revoke_person(&mut tx, st.tenant_id, id, "person_deleted").await?;
    let devices = end_users::delete(&mut tx, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &crate::rbac::actor(),
        "end_user.delete",
        &format!("end_user:{id}"),
        json!({"devices_unassigned": devices, "sso_sessions_ended": ended.len()}),
    )
    .await?;
    mdm_db::user_groups::nudge(&mut tx, st.tenant_id, &devices).await?;
    tx.commit().await?;
    let ended = ended
        .into_iter()
        .map(|(session, _, apps)| (session, person.sso_subject, apps))
        .collect();
    crate::sso::provider::notify_apps(&st, ended);
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct ImportBody {
    users: Vec<UserBody>,
}

#[derive(Serialize)]
pub struct ImportRow {
    /// Position in the request, from 0.
    row: usize,
    username: String,
    /// `created`, `exists` (username already there, left unchanged) or `invalid`.
    result: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Serialize)]
pub struct ImportResult {
    created: usize,
    existing: usize,
    invalid: usize,
    rows: Vec<ImportRow>,
}

/// `POST /api/v1/end-users/import`: create many users at once (the console reads the CSV). Users
/// whose username exists already are left as they are; invalid rows are reported, not fatal. One
/// audit entry for the whole import.
pub async fn import(
    State(st): State<AppState>,
    Json(b): Json<ImportBody>,
) -> ApiResult<Json<ImportResult>> {
    if b.users.is_empty() || b.users.len() > IMPORT_MAX {
        return Err(ApiError::BadRequest(format!(
            "`users` must hold 1 to {IMPORT_MAX} rows"
        )));
    }
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let mut out = ImportResult {
        created: 0,
        existing: 0,
        invalid: 0,
        rows: Vec::with_capacity(b.users.len()),
    };
    let mut created_ids = Vec::new();
    let admins = mdm_db::company_admin::names(&st.pool, st.tenant_id).await?;
    for (row, u) in b.users.iter().enumerate() {
        let username = u.username.trim().to_string();
        let checked =
            fields(u).and_then(|f| match crate::company_admin::clash(f.username, &admins) {
                Some(e) => Err(e),
                None => Ok(f),
            });
        match checked {
            Err(e) => {
                out.invalid += 1;
                out.rows.push(ImportRow {
                    row,
                    username,
                    result: "invalid",
                    error: Some(e),
                });
            }
            Ok(f) => match end_users::create(&mut tx, st.tenant_id, &f, &actor).await? {
                Some(c) => {
                    out.created += 1;
                    created_ids.push(c.id);
                    out.rows.push(ImportRow {
                        row,
                        username,
                        result: "created",
                        error: None,
                    });
                }
                None => {
                    out.existing += 1;
                    out.rows.push(ImportRow {
                        row,
                        username,
                        result: "exists",
                        error: None,
                    });
                }
            },
        }
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "end_user.import",
        "end_users",
        json!({"created": created_ids, "existing": out.existing, "invalid": out.invalid}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(out))
}

// ---- MyDM passwords for signing in on devices (PLAN.md, User sign-in on enrolled devices) ----

/// `GET /api/v1/end-users/{id}/password`: whether the user has a password, must change it, is
/// locked. Never the hash.
pub async fn password_state(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<mdm_db::user_signin::PasswordState>> {
    Ok(Json(
        mdm_db::user_signin::password_state(&st.pool, st.tenant_id, id)
            .await?
            .ok_or(ApiError::NotFound)?,
    ))
}

#[derive(Deserialize)]
pub struct PasswordBody {
    /// The password to set; leave out with `generate: true`.
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    generate: bool,
    /// One-time password the person replaces at their first sign-in on a device (default true).
    #[serde(default = "yes")]
    must_change: bool,
}

fn yes() -> bool {
    true
}

#[derive(Serialize)]
pub struct PasswordSet {
    /// Only for a generated password, shown this once.
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<String>,
    must_change: bool,
}

/// `POST /api/v1/end-users/{id}/password`: set or generate the user's MyDM password. Stored only
/// as an Argon2id hash; audited without the password.
pub async fn set_password(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<PasswordBody>,
) -> ApiResult<Json<PasswordSet>> {
    let min = st
        .settings
        .get(&st.pool, st.tenant_id)
        .await?
        .int("user_signin.password_min_length") as usize;
    let (password, generated) = match (b.password, b.generate) {
        (Some(_), true) => {
            return Err(ApiError::BadRequest(
                "give `password` or `generate`, not both".into(),
            ))
        }
        (Some(p), false) => (p, false),
        (None, true) => (mdm_core::vault::generate_password(min.max(16), false), true),
        (None, false) => {
            return Err(ApiError::BadRequest(
                "`password` or `generate: true` is required".into(),
            ))
        }
    };
    if password.chars().count() < min
        || password.len() > mdm_core::user_signin::MAX_PASSWORD
        || password.chars().any(char::is_control)
    {
        return Err(ApiError::BadRequest(format!(
            "passwords need at least {min} characters, without control characters"
        )));
    }
    let mut tx = st.pool.begin().await?;
    let hash = mdm_db::passwords::hash(&password);
    if !mdm_db::user_signin::set_password(&mut tx, st.tenant_id, id, &hash, b.must_change).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &crate::rbac::actor(),
        "end_user.password_set",
        &format!("end_user:{id}"),
        json!({"generated": generated, "must_change": b.must_change}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(PasswordSet {
        password: generated.then_some(password),
        must_change: b.must_change,
    }))
}

/// `DELETE /api/v1/end-users/{id}/password`: the user can no longer sign in on devices. Accounts
/// already on devices keep their local password.
pub async fn clear_password(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let mut tx = st.pool.begin().await?;
    if !mdm_db::user_signin::clear_password(&mut tx, st.tenant_id, id).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &crate::rbac::actor(),
        "end_user.password_cleared",
        &format!("end_user:{id}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
pub struct DeviceSignin {
    accounts: Vec<mdm_db::user_signin::Account>,
    events: Vec<mdm_db::user_signin::Event>,
}

/// `GET /api/v1/devices/{id}/user-signin`: local accounts the sign-in created on the device and the
/// latest 50 attempts.
pub async fn device_signin(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<DeviceSignin>> {
    mdm_db::devices::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(Json(DeviceSignin {
        accounts: mdm_db::user_signin::accounts_for_device(&st.pool, st.tenant_id, id).await?,
        events: mdm_db::user_signin::events_for_device(&st.pool, st.tenant_id, id, 50).await?,
    }))
}
