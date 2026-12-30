// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Local console accounts with second factors (PLAN.md, "Console sign-in: local accounts and second
//! factors"). Sign-in is two steps: username and password give a short-lived challenge
//! (`mdmlch_…`, 5 minutes, 5 attempts); a second factor turns it into the same hashed 12-hour
//! `mdmses_` session that OIDC sign-in uses. A first sign-in without any factor enrols TOTP and
//! hands out recovery codes. Factor secrets are sealed under the KEK.
//!
//! WebAuthn/FIDO2 security keys (`webauthn.rs`) need `MDM_CONSOLE_URL`. An account flagged
//! `require_phishing_resistant` must use its key once it has one. With `roles.two_admin` on, making
//! an account or giving one more rights waits for a second admin (`role_approval.rs`).

use crate::break_glass;
use crate::otp;
use crate::rbac::{actor, Role};
use crate::role_approval::{gate, mixed_up, Answer, Op, Outcome, RoleHeld, Run};
use crate::webauthn;
use crate::AppState;
use argon2::password_hash::{
    rand_core::OsRng as PhcRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString,
};
use argon2::Argon2;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use chrono::{Duration, Utc};
use mdm_core::secrets;
use mdm_db::{audit, users};
use mdm_http::{check_len, ApiError, ApiResult};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

/// Defaults of `auth.lockout_failures`, `auth.lockout_minutes` and `auth.password_min_length`;
/// the effective values come from the global settings ([`Policy`]).
pub const MAX_FAILED_LOGINS: i32 = 10;
pub const LOCK_MINUTES: i32 = 15;
pub const MIN_PASSWORD: usize = 10;

/// Sign-in limits from the global settings (PLAN.md, Global server settings page).
struct Policy {
    min_password: usize,
    max_failed: i32,
    lock_minutes: i32,
    session_hours: i64,
    step_up_minutes: i32,
    require_second_factor: bool,
}

async fn policy(st: &AppState) -> ApiResult<Policy> {
    let v = crate::settings::values(st).await?;
    Ok(Policy {
        min_password: v.int("auth.password_min_length") as usize,
        max_failed: v.int("auth.lockout_failures") as i32,
        lock_minutes: v.int("auth.lockout_minutes") as i32,
        session_hours: v.int("auth.session_hours"),
        step_up_minutes: v.int("auth.step_up_minutes") as i32,
        require_second_factor: v.bool("auth.require_second_factor"),
    })
}
const RECOVERY_CODES: usize = 10;
const ISSUER: &str = "MyDM";

// ---- passwords (Argon2id, scheme-prefixed so parameters can be raised later) ----

pub fn hash_password(pw: &str) -> String {
    let salt = SaltString::generate(&mut PhcRng);
    let phc = Argon2::default()
        .hash_password(pw.as_bytes(), &salt)
        .expect("argon2")
        .to_string();
    format!("a2id${phc}")
}

pub fn verify_password(pw: &str, stored: &str) -> bool {
    let Some(phc) = stored.strip_prefix("a2id$") else {
        return false;
    };
    PasswordHash::new(phc)
        .is_ok_and(|h| Argon2::default().verify_password(pw.as_bytes(), &h).is_ok())
}

/// Spent when the username doesn't exist, so timing doesn't tell names apart.
fn dummy_verify(pw: &str) {
    static DUMMY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let h = DUMMY.get_or_init(|| hash_password("dummy-password-for-timing"));
    let _ = verify_password(pw, h);
}

pub(crate) fn check_password(pw: &str, min: usize) -> ApiResult<()> {
    if pw.chars().count() < min || pw.len() > 256 {
        return Err(ApiError::BadRequest(format!(
            "passwords need at least {min} characters"
        )));
    }
    Ok(())
}

fn kek(st: &AppState) -> ApiResult<&mdm_signer::Kek> {
    Ok(&st
        .signer
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("MDM_KEK is not set".into()))?
        .kek)
}

/// The `otpauth://` link as a QR code (SVG) for authenticator apps to scan: dark modules on white
/// with a quiet zone, rendered here so the console needs no QR library and no outside service.
/// `None` only if the link doesn't fit; the typed key still works then.
fn otpauth_qr(uri: &str) -> Option<String> {
    let code =
        qrcode::QrCode::with_error_correction_level(uri.as_bytes(), qrcode::EcLevel::M).ok()?;
    Some(
        code.render::<qrcode::render::svg::Color>()
            .min_dimensions(220, 220)
            .dark_color(qrcode::render::svg::Color("#000000"))
            .light_color(qrcode::render::svg::Color("#ffffff"))
            .quiet_zone(true)
            .build(),
    )
}

/// The fields for a new TOTP secret: the key, its `otpauth://` link and that link as a QR code.
fn totp_setup(username: &str, b32: &str) -> Value {
    let uri = otp::otpauth_uri("totp", ISSUER, username, b32);
    json!({"secret": b32, "otpauth_qr_svg": otpauth_qr(&uri), "otpauth_uri": uri})
}

fn aad(user: Uuid) -> String {
    format!("user_factor:{user}")
}

fn random_secret() -> Vec<u8> {
    let mut b = vec![0u8; 20];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b
}

fn recovery_codes() -> (Vec<String>, Vec<String>) {
    let codes: Vec<String> = (0..RECOVERY_CODES)
        .map(|_| {
            let mut b = [0u8; 5];
            rand::rngs::OsRng.fill_bytes(&mut b);
            let s = otp::base32_encode(&b).to_lowercase();
            format!("{}-{}", &s[..4], &s[4..8])
        })
        .collect();
    let hashes = codes
        .iter()
        .map(|c| secrets::hash_secret(&c.replace('-', "")))
        .collect();
    (codes, hashes)
}

// ---- admin: accounts (Owner) ----

#[derive(Deserialize)]
pub struct NewUser {
    username: String,
    #[serde(default)]
    display: Option<String>,
    role: String,
    password: String,
    #[serde(default)]
    device_group_ids: Option<Vec<Uuid>>,
    #[serde(default)]
    require_phishing_resistant: bool,
}

/// A console account with its confirmed sign-in factor kinds.
#[derive(Serialize)]
pub struct AccountView {
    pub user: users::User,
    pub factors: Vec<String>,
}

/// Answer of `POST /api/v1/admin-users/import`.
#[derive(Serialize)]
pub struct ImportAnswer {
    pub dry_run: bool,
    pub created: usize,
    pub existing: usize,
    pub invalid: usize,
    pub rows: Vec<ImportRow>,
}

pub async fn list(State(st): State<AppState>) -> ApiResult<Json<Vec<AccountView>>> {
    let mut out = vec![];
    for u in users::list(&st.pool, st.tenant_id).await? {
        let f = users::factors(&st.pool, u.id).await?;
        let factors = f
            .iter()
            .filter(|f| f.confirmed)
            .map(|f| f.kind.clone())
            .collect();
        out.push(AccountView { user: u, factors });
    }
    Ok(Json(out))
}

/// The device groups an account is limited to must be groups of this tenant.
async fn check_groups(st: &AppState, groups: &[Uuid]) -> ApiResult<()> {
    if groups.len() > 500 {
        return Err(ApiError::BadRequest("too many device groups".into()));
    }
    let known: Vec<Uuid> = mdm_db::groups::list(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .map(|g| g.id)
        .collect();
    if groups.iter().any(|x| !known.contains(x)) {
        return Err(ApiError::BadRequest("unknown device group".into()));
    }
    Ok(())
}

/// A new account as it is made, without its password.
#[derive(Clone, Serialize, Deserialize)]
pub struct NewAccount {
    pub(crate) username: String,
    pub(crate) display: String,
    pub(crate) role: String,
    pub(crate) device_group_ids: Option<Vec<Uuid>>,
    pub(crate) require_phishing_resistant: bool,
}

/// Make a console account. While a second admin must approve it, nobody can sign in with it.
pub async fn create(
    State(st): State<AppState>,
    Json(b): Json<NewUser>,
) -> ApiResult<RoleHeld<users::User>> {
    let username = parse_username(&b.username).map_err(ApiError::BadRequest)?;
    check_len("display", b.display.as_deref(), 200)?;
    check_password(&b.password, policy(&st).await?.min_password)?;
    if let Some(g) = &b.device_group_ids {
        check_groups(&st, g).await?;
    }
    kek(&st)?;
    let held = json!({"password_hash": hash_password(&b.password)});
    let a = NewAccount {
        display: b.display.unwrap_or_else(|| username.clone()),
        username,
        role: b.role,
        device_group_ids: b.device_group_ids,
        require_phishing_resistant: b.require_phishing_resistant,
    };
    gate(&st, Op::CreateAccount(a), Some(held))
        .await?
        .account(StatusCode::CREATED)
}

async fn insert(
    st: &AppState,
    conn: &mut sqlx::PgConnection,
    a: &NewAccount,
    password_hash: &str,
) -> ApiResult<users::User> {
    let role = crate::roles::assign(&mut *conn, st.tenant_id, &a.role).await?;
    users::create(
        &mut *conn,
        st.tenant_id,
        &a.username,
        &a.display,
        password_hash,
        role,
        a.device_group_ids.as_deref(),
        a.require_phishing_resistant,
        &actor(),
    )
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(d) if d.is_unique_violation() => {
            ApiError::Conflict(format!("the username `{}` is taken", a.username))
        }
        e => e.into(),
    })
}

pub(crate) async fn do_create(
    st: &AppState,
    conn: &mut sqlx::PgConnection,
    a: &NewAccount,
    password_hash: &str,
    run: &Run,
) -> ApiResult<users::User> {
    let u = insert(st, &mut *conn, a, password_hash).await?;
    audit::append(
        &mut *conn,
        st.tenant_id,
        &actor(),
        "user.create",
        &format!("user:{}", u.id),
        run.detail(json!({"username": u.username, "role": u.role})),
    )
    .await?;
    Ok(u)
}

#[derive(Deserialize)]
pub struct Reset {
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    disabled: Option<bool>,
}

/// `POST /api/v1/users/{id}/reset`: new password and/or all factors removed (the user enrols again
/// at the next sign-in), or disable/enable.
pub async fn reset(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<Reset>,
) -> ApiResult<RoleHeld<users::User>> {
    if let Some(pw) = &b.password {
        check_password(pw, policy(&st).await?.min_password)?;
    }
    let held = b
        .password
        .as_deref()
        .map(|pw| json!({"password_hash": hash_password(pw)}));
    let op = Op::ResetAccount {
        id,
        password: b.password.is_some(),
        disabled: b.disabled,
    };
    gate(&st, op, held).await?.account(StatusCode::OK)
}

pub(crate) async fn do_reset(
    st: &AppState,
    conn: &mut sqlx::PgConnection,
    id: Uuid,
    password_hash: Option<&str>,
    disabled: Option<bool>,
    run: &Run,
) -> ApiResult<users::User> {
    let u = users::lock(&mut *conn, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    break_glass::not_here(&u)?;
    if disabled == Some(true) && u.disabled_at.is_none() {
        keep_an_owner(&mut *conn, st, &u).await?;
    }
    // Sessions carry what they were opened with: a new password or a disabled account ends them.
    if password_hash.is_some() || disabled == Some(true) {
        users::end_sessions(&mut *conn, st.tenant_id, u.id).await?;
    }
    if let Some(hash) = password_hash {
        users::set_password(&mut *conn, u.id, hash).await?;
        let n = users::delete_all_factors(&mut *conn, u.id).await?;
        users::login_ok(&mut *conn, u.id).await?;
        // The account starts over: ask about a second step again.
        users::set_prompt_off(&mut *conn, u.id, false).await?;
        audit::append(
            &mut *conn,
            st.tenant_id,
            &actor(),
            "user.reset",
            &format!("user:{}", u.id),
            run.detail(json!({"factors_removed": n})),
        )
        .await?;
    }
    let Some(d) = disabled else { return Ok(u) };
    let r = users::set_disabled(&mut *conn, st.tenant_id, u.id, d)
        .await?
        .ok_or(ApiError::NotFound)?;
    audit::append(
        &mut *conn,
        st.tenant_id,
        &actor(),
        if d { "user.disable" } else { "user.enable" },
        &format!("user:{}", u.id),
        run.detail(json!({})),
    )
    .await?;
    Ok(r)
}

/// Refuse to take away the last enabled Owner account (by demoting, disabling or deleting it), so
/// the console always has someone who can manage keys, accounts and Owner-only settings.
async fn keep_an_owner(
    tx: &mut sqlx::PgConnection,
    st: &AppState,
    u: &users::User,
) -> ApiResult<()> {
    if u.role == Role::Owner.as_str()
        && u.disabled_at.is_none()
        && users::other_owners(tx, st.tenant_id, u.id).await? == 0
    {
        return Err(ApiError::Conflict(
            "this is the last Owner account: make another account Owner first".into(),
        ));
    }
    Ok(())
}

pub(crate) fn parse_username(raw: &str) -> Result<String, String> {
    let name = raw.trim().to_ascii_lowercase();
    if name.len() < 2
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-@".contains(c))
    {
        return Err("`username`: 2-64 of a-z 0-9 . _ - @".into());
    }
    Ok(name)
}

/// Absent = `None`, `null` = `Some(None)`.
fn double_option<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d).map(Some)
}

#[derive(Clone, Serialize, Deserialize)]
pub struct UserPatch {
    #[serde(default)]
    pub(crate) display: Option<String>,
    #[serde(default)]
    pub(crate) role: Option<String>,
    /// Absent: unchanged; `null`: every group; a list: only these groups.
    #[serde(
        default,
        deserialize_with = "double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) device_group_ids: Option<Option<Vec<Uuid>>>,
    #[serde(default)]
    pub(crate) require_phishing_resistant: Option<bool>,
}

/// `PATCH /api/v1/users/{id}`: name, role, device-group scope, security-key requirement. A change
/// of role or scope ends the account's sessions (they carry the old ones).
pub async fn update(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(mut b): Json<UserPatch>,
) -> ApiResult<RoleHeld<users::User>> {
    check_len("display", b.display.as_deref(), 200)?;
    b.display = b.display.map(|d| d.trim().to_string());
    if b.display.as_deref() == Some("") {
        return Err(ApiError::BadRequest("`display` can't be empty".into()));
    }
    if let Some(Some(g)) = &b.device_group_ids {
        check_groups(&st, g).await?;
    }
    gate(&st, Op::UpdateAccount { id, change: b }, None)
        .await?
        .account(StatusCode::OK)
}

pub(crate) async fn do_update(
    st: &AppState,
    conn: &mut sqlx::PgConnection,
    id: Uuid,
    b: &UserPatch,
    run: &Run,
) -> ApiResult<users::User> {
    for g in b.device_group_ids.iter().flatten().flatten() {
        if !mdm_db::groups::exists(&mut *conn, st.tenant_id, *g).await? {
            return Err(ApiError::BadRequest("unknown device group".into()));
        }
    }
    let u = users::lock(&mut *conn, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    break_glass::not_here(&u)?;
    let role = match &b.role {
        Some(r) => Some(crate::roles::assign(&mut *conn, st.tenant_id, r).await?),
        None => None,
    };
    if role.is_some_and(|r| r != Role::Owner.as_str()) && u.role == Role::Owner.as_str() {
        keep_an_owner(&mut *conn, st, &u).await?;
    }
    let out = users::update(
        &mut *conn,
        st.tenant_id,
        id,
        b.display.as_deref(),
        role,
        b.device_group_ids.as_ref().map(|o| o.as_deref()),
        b.require_phishing_resistant,
    )
    .await?
    .ok_or(ApiError::NotFound)?;
    let ended = out.role != u.role || out.device_group_ids != u.device_group_ids;
    if ended {
        users::end_sessions(&mut *conn, st.tenant_id, id).await?;
    }
    audit::append(
        &mut *conn,
        st.tenant_id,
        &actor(),
        "user.update",
        &format!("user:{id}"),
        run.detail(
            json!({"username": u.username, "display": b.display, "role": b.role,
               "from_role": u.role, "device_group_ids": b.device_group_ids,
               "require_phishing_resistant": b.require_phishing_resistant,
               "sessions_ended": ended}),
        ),
    )
    .await?;
    Ok(out)
}

/// `DELETE /api/v1/users/{id}`: the account can no longer sign in, its sessions end and its
/// username is free again; its history stays in the audit log. Never the last Owner.
pub async fn delete(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<StatusCode> {
    let u = users::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    break_glass::not_here(&u)?;
    let mut tx = st.pool.begin().await?;
    keep_an_owner(&mut tx, &st, &u).await?;
    if !users::delete(&mut tx, st.tenant_id, id).await? {
        return Err(ApiError::NotFound);
    }
    let sessions = users::end_sessions(&mut tx, st.tenant_id, id).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor(),
        "user.delete",
        &format!("user:{id}"),
        json!({"username": u.username, "role": u.role, "sessions_ended": sessions}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Most accounts in one import.
const IMPORT_MAX: usize = 500;

#[derive(Deserialize)]
pub struct ImportUser {
    username: String,
    #[serde(default)]
    display: Option<String>,
    role: String,
    /// Device group names; empty = every group.
    #[serde(default)]
    device_groups: Vec<String>,
    #[serde(default)]
    require_phishing_resistant: bool,
}

#[derive(Deserialize)]
pub struct ImportBody {
    users: Vec<ImportUser>,
    /// Only check the rows and say what would happen.
    #[serde(default)]
    dry_run: bool,
}

#[derive(serde::Serialize)]
pub struct ImportRow {
    row: usize,
    username: String,
    /// `created` (`would_create` in a dry run, `waiting` while a second admin must approve it),
    /// `exists` (left unchanged) or `invalid`.
    result: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    /// The first password of a created account, shown once; the person sets up their second step
    /// at the first sign-in.
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<String>,
}

impl ImportRow {
    fn new(row: usize, username: String, result: &'static str) -> Self {
        ImportRow {
            row,
            username,
            result,
            error: None,
            password: None,
        }
    }
}

/// A first password for an imported account: at least 16 characters (more when the minimum length
/// setting asks for it), 5 random bits each.
fn first_password(min: usize) -> String {
    let len = min.clamp(16, 200);
    let mut b = vec![0u8; len.div_ceil(8) * 5];
    rand::rngs::OsRng.fill_bytes(&mut b);
    otp::base32_encode(&b).to_lowercase()[..len].to_string()
}

fn import_row(
    r: &ImportUser,
    groups: &[mdm_db::groups::DeviceGroup],
    custom: &[mdm_db::custom_roles::CustomRole],
) -> Result<(String, String, Option<Vec<Uuid>>), String> {
    let name = parse_username(&r.username)?;
    if r.display.as_deref().is_some_and(|d| d.len() > 200) {
        return Err("`display` is longer than 200 characters".into());
    }
    // "Help desk", "policy-author", "Read only" are built-in roles; a custom role goes by its key
    // or its name.
    let wanted = r.role.trim();
    let role = crate::roles::built_in_named(wanted)
        .map(|x| x.as_str().to_string())
        .or_else(|| {
            custom
                .iter()
                .find(|c| c.key == wanted || c.name.to_lowercase() == wanted.to_lowercase())
                .map(|c| c.key.clone())
        })
        .ok_or_else(|| format!("unknown role `{}`", r.role))?;
    let mut ids = vec![];
    for g in r
        .device_groups
        .iter()
        .map(|g| g.trim())
        .filter(|g| !g.is_empty())
    {
        ids.push(
            groups
                .iter()
                .find(|x| x.name.eq_ignore_ascii_case(g))
                .ok_or_else(|| format!("unknown device group `{g}`"))?
                .id,
        );
    }
    Ok((name, role, (!ids.is_empty()).then_some(ids)))
}

/// `POST /api/v1/users/import`: create many console accounts (the console reads the CSV). Existing
/// usernames are left as they are; invalid rows are reported. A dry run changes nothing.
pub async fn import(
    State(st): State<AppState>,
    Json(b): Json<ImportBody>,
) -> ApiResult<RoleHeld<ImportAnswer>> {
    if b.users.is_empty() || b.users.len() > IMPORT_MAX {
        return Err(ApiError::BadRequest(format!(
            "`users` must hold 1 to {IMPORT_MAX} rows"
        )));
    }
    if !b.dry_run {
        kek(&st)?;
    }
    let min = policy(&st).await?.min_password;
    let groups = mdm_db::groups::list(&st.pool, st.tenant_id).await?;
    let custom = mdm_db::custom_roles::list(&st.pool, st.tenant_id).await?;
    let mut rows = Vec::with_capacity(b.users.len());
    let mut seen = std::collections::BTreeSet::new();
    let mut accounts = vec![];
    let mut hashes = vec![];
    for (row, r) in b.users.iter().enumerate() {
        let (name, role, scope) = match import_row(r, &groups, &custom) {
            Ok(v) => v,
            Err(e) => {
                let mut x = ImportRow::new(row, r.username.trim().into(), "invalid");
                x.error = Some(e);
                rows.push(x);
                continue;
            }
        };
        if !seen.insert(name.clone())
            || users::by_username(&st.pool, st.tenant_id, &name)
                .await?
                .is_some()
        {
            rows.push(ImportRow::new(row, name, "exists"));
            continue;
        }
        if b.dry_run {
            rows.push(ImportRow::new(row, name, "would_create"));
            continue;
        }
        let pw = first_password(min);
        hashes.push(hash_password(&pw));
        let display = r
            .display
            .as_deref()
            .map(str::trim)
            .filter(|d| !d.is_empty())
            .unwrap_or(&name)
            .to_string();
        accounts.push(NewAccount {
            username: name.clone(),
            display,
            role,
            device_group_ids: scope,
            require_phishing_resistant: r.require_phishing_resistant,
        });
        let mut x = ImportRow::new(row, name, "created");
        x.password = Some(pw);
        rows.push(x);
    }
    if !accounts.is_empty() {
        let held = json!({"password_hashes": hashes});
        match gate(&st, Op::ImportAccounts { accounts }, Some(held)).await? {
            Outcome::Done(Answer::Accounts) => {}
            Outcome::Waiting(r) => {
                for x in rows.iter_mut().filter(|x| x.result == "created") {
                    x.result = "waiting";
                }
                let mut held = RoleHeld::waiting(r);
                if let RoleHeld::Waiting(w) = &mut held {
                    w.rows = Some(rows);
                }
                return Ok(held);
            }
            Outcome::Done(_) => return mixed_up(),
        }
    }
    let count = |k: &str| rows.iter().filter(|r| r.result == k).count();
    Ok(RoleHeld::Done(
        StatusCode::OK,
        Box::new(ImportAnswer {
            dry_run: b.dry_run,
            created: count("created") + count("would_create"),
            existing: count("exists"),
            invalid: count("invalid"),
            rows,
        }),
    ))
}

/// Make the accounts of an import, all or none.
pub(crate) async fn do_import(
    st: &AppState,
    conn: &mut sqlx::PgConnection,
    accounts: &[NewAccount],
    password_hashes: &[&str],
    run: &Run,
) -> ApiResult<()> {
    let mut created = vec![];
    for (a, hash) in accounts.iter().zip(password_hashes) {
        let u = insert(st, &mut *conn, a, hash).await?;
        created.push(json!({"id": u.id, "username": u.username, "role": u.role}));
    }
    audit::append(
        &mut *conn,
        st.tenant_id,
        &actor(),
        "user.import",
        "users",
        run.detail(json!({"created": created})),
    )
    .await?;
    Ok(())
}

// ---- sign-in (public) ----

#[derive(Deserialize)]
pub struct Login {
    /// May be left out with `emergency`.
    #[serde(default)]
    username: String,
    password: String,
    /// Sign in with the emergency account's password alone, whatever the account is called.
    #[serde(default)]
    emergency: bool,
}

pub async fn login(
    State(st): State<AppState>,
    client: Option<Extension<mdm_http::guard::Context>>,
    Json(b): Json<Login>,
) -> ApiResult<Json<Value>> {
    const BAD: ApiError = ApiError::Forbidden {
        code: "invalid_login",
        message: "wrong username or password",
    };
    if b.username.len() > 64 || b.password.len() > 256 {
        return Err(BAD);
    }
    // Without an emergency account the answer is the one for a wrong password.
    let found = if b.emergency {
        mdm_db::break_glass::account(&st.pool, st.tenant_id).await?
    } else {
        users::by_username(&st.pool, st.tenant_id, b.username.trim()).await?
    };
    let Some(u) = found else {
        dummy_verify(&b.password);
        return Err(BAD);
    };
    if u.break_glass {
        let ip = client.and_then(|c| c.ip);
        return break_glass::login(&st, &u, &b.password, ip).await;
    }
    if u.locked_until.is_some_and(|t| t > Utc::now()) {
        return Err(ApiError::Forbidden {
            code: "locked",
            message: "too many failed sign-ins; try again in 15 minutes",
        });
    }
    if !verify_password(&b.password, &u.password_hash) || u.disabled_at.is_some() {
        let p = policy(&st).await?;
        users::login_failed(&st.pool, u.id, p.max_failed, p.lock_minutes).await?;
        let mut tx = st.pool.begin().await?;
        audit::append(
            &mut tx,
            st.tenant_id,
            &format!("user:{}", u.username),
            "admin.sign_in_failed",
            &format!("user:{}", u.id),
            json!({"step": "password"}),
        )
        .await?;
        tx.commit().await?;
        return Err(BAD);
    }
    let factors = users::factors(&st.pool, u.id).await?;
    let confirmed: Vec<&str> = factors
        .iter()
        .filter(|f| f.confirmed)
        .map(|f| f.kind.as_str())
        .collect();
    let challenge = secrets::generate_secret("mdmlch");
    let keys: Vec<&users::Factor> = factors
        .iter()
        .filter(|f| f.confirmed && f.kind == "webauthn")
        .collect();
    let wa = match (&st.webauthn_rp, keys.is_empty()) {
        (Some(rp), false) => {
            let c = webauthn::b64(&random_secret());
            Some((
                c.clone(),
                json!({"challenge": c, "rpId": rp.id, "userVerification": if u.require_phishing_resistant { "required" } else { "preferred" },
                "allowCredentials": keys.iter().filter_map(|k| k.credential_id.as_ref()).map(|id| json!({"type": "public-key", "id": id})).collect::<Vec<_>>(), "timeout": 120000}),
            ))
        }
        _ => None,
    };
    users::start_challenge(
        &st.pool,
        st.tenant_id,
        u.id,
        &secrets::hash_secret(&challenge),
        wa.as_ref().map(|w| w.0.as_str()),
    )
    .await?;
    // An account that must use a security key is offered only that once it has one.
    let offered: Vec<&str> = if u.require_phishing_resistant && wa.is_some() {
        vec!["webauthn"]
    } else {
        confirmed.clone()
    };
    let mut out = json!({"challenge": challenge, "factors": offered});
    if let Some((_, opts)) = &wa {
        out["webauthn"] = opts.clone();
    }
    if !confirmed.iter().any(|k| *k != "recovery") {
        // First sign-in (or after a reset): enrol an authenticator app now.
        let secret = random_secret();
        let mut tx = st.pool.begin().await?;
        for f in factors.iter().filter(|f| !f.confirmed) {
            users::delete_factor(&mut tx, u.id, f.id).await?;
        }
        users::add_factor(
            &mut tx,
            st.tenant_id,
            u.id,
            "totp",
            "Authenticator app",
            Some(&kek(&st)?.seal(&aad(u.id), &secret)),
            0,
            None,
            false,
        )
        .await?;
        tx.commit().await?;
        let b32 = otp::base32_encode(&secret);
        let mut enroll = totp_setup(&u.username, &b32);
        enroll["kind"] = json!("totp");
        out["enroll"] = enroll;
        // With `auth.require_second_factor` off, the setup may be skipped for now (verify, kind `skip`).
        let skip = may_skip(&st, &u).await?;
        out["skip_allowed"] = json!(skip);
        // The person chose not to be asked again: the console then skips by itself.
        out["skip_remembered"] = json!(skip && users::prompt_off(&st.pool, u.id).await?);
    }
    Ok(Json(out))
}

/// Whether this account may sign in without setting up a second step: `auth.require_second_factor`
/// is off and the account isn't one that must use a security key.
async fn may_skip(st: &AppState, u: &users::User) -> ApiResult<bool> {
    Ok(!u.require_phishing_resistant && !policy(st).await?.require_second_factor)
}

#[derive(Deserialize)]
pub struct Verify {
    challenge: String,
    kind: String,
    code: String,
    /// With `kind` `skip`: don't ask this account to set up a second step at later sign-ins either.
    /// Counts only while `auth.require_second_factor` is off.
    #[serde(default)]
    dont_ask_again: bool,
}

/// Check a code against the user's factors of `kind`; on success records the use. Unconfirmed TOTP
/// counts only while the user has no confirmed factor (first enrolment).
async fn check_code(
    st: &AppState,
    user: Uuid,
    kind: &str,
    code: &str,
) -> ApiResult<Option<(Uuid, bool)>> {
    let code = code.trim().replace([' ', '-'], "");
    let factors = users::factors(&st.pool, user).await?;
    let enrolling = !factors.iter().any(|f| f.confirmed && f.kind != "recovery");
    let kek = kek(st)?;
    for f in factors
        .iter()
        .filter(|f| f.kind == kind && (f.confirmed || (enrolling && kind == "totp")))
    {
        let Some(sealed) = &f.secret_enc else {
            continue;
        };
        let secret = kek
            .open(&aad(user), sealed)
            .map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
        let hit = match kind {
            "totp" => otp::totp_verify(&secret, &code, Utc::now().timestamp(), f.counter),
            "hotp" => otp::hotp_verify(&secret, &code, f.counter.max(0) as u64).map(|c| c as i64),
            "recovery" => {
                let mut hashes: Vec<String> = serde_json::from_slice(&secret).unwrap_or_default();
                let want = secrets::hash_secret(&code.to_lowercase().replace(['-', ' '], ""));
                match hashes
                    .iter()
                    .position(|h| secrets::constant_time_eq(h.as_bytes(), want.as_bytes()))
                {
                    Some(i) => {
                        hashes.remove(i);
                        let resealed =
                            kek.seal(&aad(user), &serde_json::to_vec(&hashes).unwrap_or_default());
                        let mut tx = st.pool.begin().await?;
                        users::factor_used(&mut tx, f.id, hashes.len() as i64, Some(&resealed))
                            .await?;
                        tx.commit().await?;
                        return Ok(Some((f.id, false)));
                    }
                    None => None,
                }
            }
            _ => None,
        };
        if let Some(counter) = hit {
            let mut tx = st.pool.begin().await?;
            users::factor_used(&mut tx, f.id, counter, None).await?;
            tx.commit().await?;
            return Ok(Some((f.id, !f.confirmed)));
        }
    }
    Ok(None)
}

/// A WebAuthn assertion, sent as JSON in `code`: `credential_id`, `client_data_json`,
/// `authenticator_data`, `signature` (base64url).
async fn check_assertion(
    st: &AppState,
    u: &users::User,
    challenge: Option<&str>,
    code: &str,
) -> ApiResult<Option<(Uuid, bool)>> {
    let (Some(rp), Some(challenge)) = (&st.webauthn_rp, challenge) else {
        return Ok(None);
    };
    let v: Value = serde_json::from_str(code)
        .map_err(|_| ApiError::BadRequest("`code` must be the assertion JSON".into()))?;
    let field = |k: &str| {
        v[k].as_str()
            .map(webauthn::unb64)
            .transpose()
            .map_err(ApiError::BadRequest)
            .and_then(|x| x.ok_or_else(|| ApiError::BadRequest(format!("missing `{k}`"))))
    };
    let cred = v["credential_id"].as_str().unwrap_or_default().to_string();
    let factors = users::factors(&st.pool, u.id).await?;
    let Some(f) = factors.iter().find(|f| {
        f.confirmed && f.kind == "webauthn" && f.credential_id.as_deref() == Some(cred.as_str())
    }) else {
        return Ok(None);
    };
    let pk = webauthn::unb64(f.public_key.as_deref().unwrap_or_default())
        .map_err(ApiError::BadRequest)?;
    match webauthn::verify_assertion(
        &field("client_data_json")?,
        &field("authenticator_data")?,
        &field("signature")?,
        &pk,
        f.counter.max(0) as u32,
        challenge,
        rp,
        u.require_phishing_resistant,
    ) {
        Ok(count) => {
            let mut tx = st.pool.begin().await?;
            users::factor_used(&mut tx, f.id, i64::from(count), None).await?;
            tx.commit().await?;
            Ok(Some((f.id, false)))
        }
        Err(e) => {
            tracing::info!(user = %u.username, error = %e, "security key sign-in refused");
            Ok(None)
        }
    }
}

pub async fn verify(
    State(st): State<AppState>,
    client: Option<Extension<mdm_http::guard::Context>>,
    Json(b): Json<Verify>,
) -> ApiResult<Json<Value>> {
    const BAD: ApiError = ApiError::Forbidden {
        code: "invalid_code",
        message: "that code is not valid",
    };
    let hashes = secrets::hash_secret_all(&b.challenge);
    let (tenant, user_id, wa_challenge) =
        users::challenge(&st.pool, &hashes)
            .await?
            .ok_or(ApiError::Forbidden {
                code: "expired",
                message: "this sign-in expired; start again",
            })?;
    let u = users::get(&st.pool, tenant, user_id).await?.ok_or(BAD)?;
    if u.break_glass {
        let ip = client.and_then(|c| c.ip);
        return break_glass::sign_in(&st, &u, &hashes, &b.kind, ip).await;
    }
    if u.disabled_at.is_some() || u.locked_until.is_some_and(|t| t > Utc::now()) {
        return Err(BAD);
    }
    let has_key = users::factors(&st.pool, u.id)
        .await?
        .iter()
        .any(|f| f.confirmed && f.kind == "webauthn");
    if u.require_phishing_resistant && has_key && b.kind != "webauthn" {
        return Err(ApiError::Forbidden {
            code: "security_key_required",
            message: "this account must sign in with its security key",
        });
    }
    let checked = match b.kind.as_str() {
        // Sign in without a second step: only while the account has none and the setting allows it.
        // The password was checked when the challenge was made.
        "skip" => {
            let has_factor = users::factors(&st.pool, u.id)
                .await?
                .iter()
                .any(|f| f.confirmed && f.kind != "recovery");
            if has_factor || !may_skip(&st, &u).await? {
                return Err(ApiError::Forbidden {
                    code: "second_factor_required",
                    message: "this account must sign in with a second step",
                });
            }
            Some((Uuid::nil(), false))
        }
        "totp" | "hotp" | "recovery" if b.code.len() <= 32 => {
            check_code(&st, u.id, &b.kind, &b.code).await?
        }
        "webauthn" if b.code.len() <= 16_384 => {
            check_assertion(&st, &u, wa_challenge.as_deref(), &b.code).await?
        }
        _ => return Err(BAD),
    };
    let Some((factor, enrolled)) = checked else {
        let p = policy(&st).await?;
        users::login_failed(&st.pool, u.id, p.max_failed, p.lock_minutes).await?;
        let mut tx = st.pool.begin().await?;
        audit::append(
            &mut tx,
            tenant,
            &format!("user:{}", u.username),
            "admin.sign_in_failed",
            &format!("user:{}", u.id),
            json!({"step": b.kind}),
        )
        .await?;
        tx.commit().await?;
        return Err(BAD);
    };
    let mut out = json!({});
    let mut tx = st.pool.begin().await?;
    if enrolled {
        // First factor confirmed: hand out recovery codes once.
        let (codes, hashes) = recovery_codes();
        users::add_factor(
            &mut tx,
            tenant,
            u.id,
            "recovery",
            "Recovery codes",
            Some(&kek(&st)?.seal(&aad(u.id), &serde_json::to_vec(&hashes).unwrap_or_default())),
            RECOVERY_CODES as i64,
            None,
            true,
        )
        .await?;
        out["recovery_codes"] = json!(codes);
    }
    let token = secrets::generate_secret("mdmses");
    let s = mdm_db::oidc::create_session(
        &mut tx,
        tenant,
        &secrets::hash_secret(&token),
        &format!("local:{}", u.id),
        &u.username,
        &u.role,
        u.device_group_ids.as_deref(),
        Utc::now() + Duration::hours(policy(&st).await?.session_hours),
    )
    .await?;
    users::login_ok(&mut tx, u.id).await?;
    users::end_challenge(&mut tx, &hashes).await?;
    if b.kind == "skip" {
        if b.dont_ask_again {
            users::set_prompt_off(&mut tx, u.id, true).await?;
        }
        audit::append(
            &mut tx,
            tenant,
            &format!("user:{}", u.username),
            "admin.second_factor_skipped",
            &format!("user:{}", u.id),
            json!({"session": s.id, "dont_ask_again": b.dont_ask_again}),
        )
        .await?;
        out["warning"] =
            json!("you signed in without a second step; set one up under Your account (your name in the menu)");
    }
    audit::append(
        &mut tx,
        tenant,
        &format!("user:{}", u.username),
        "admin.sign_in",
        &format!("session:{}", s.id),
        json!({"method": "local", "factor": b.kind, "factor_id": factor, "enrolled": enrolled}),
    )
    .await?;
    tx.commit().await?;
    if b.kind == "recovery" {
        out["warning"] =
            json!("you signed in with a recovery code; add a new authenticator under your account");
    }
    out["token"] = json!(token);
    Ok(Json(out))
}

// ---- the signed-in user's own factors ----

/// The local user behind the current session, or 403 for other callers (tokens, OIDC users).
async fn me(st: &AppState) -> ApiResult<users::User> {
    let subject = crate::rbac::PRINCIPAL
        .try_with(|p| p.subject.clone())
        .ok()
        .flatten();
    let id: Uuid = subject
        .as_deref()
        .and_then(|s| s.strip_prefix("local:"))
        .and_then(|s| s.parse().ok())
        .ok_or(ApiError::Forbidden {
            code: "not_local",
            message: "only local accounts have factors here",
        })?;
    users::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)
}

pub async fn my_factors(State(st): State<AppState>) -> ApiResult<Json<Vec<users::Factor>>> {
    let u = me(&st).await?;
    Ok(Json(users::factors(&st.pool, u.id).await?))
}

#[derive(Deserialize)]
pub struct NewFactor {
    kind: String,
    #[serde(default)]
    label: Option<String>,
    /// HOTP: the token's seed (base32), from its vendor.
    #[serde(default)]
    secret: Option<String>,
}

pub async fn add_factor(
    State(st): State<AppState>,
    Json(b): Json<NewFactor>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let u = me(&st).await?;
    break_glass::not_here(&u)?;
    check_len("label", b.label.as_deref(), 100)?;
    let kek = kek(&st)?;
    let mut tx = st.pool.begin().await?;
    let out = match b.kind.as_str() {
        "totp" | "hotp" => {
            let secret =
                match (&b.kind[..], &b.secret) {
                    ("hotp", Some(s)) => otp::base32_decode(s)
                        .filter(|s| s.len() >= 10)
                        .ok_or_else(|| {
                            ApiError::BadRequest("`secret` must be base32, at least 80 bits".into())
                        })?,
                    ("hotp", None) => {
                        return Err(ApiError::BadRequest(
                            "HOTP needs the token's `secret`".into(),
                        ))
                    }
                    _ => random_secret(),
                };
            let label = b.label.clone().unwrap_or_else(|| {
                if b.kind == "totp" {
                    "Authenticator app".into()
                } else {
                    "Hardware token".into()
                }
            });
            let f = users::add_factor(
                &mut tx,
                st.tenant_id,
                u.id,
                &b.kind,
                &label,
                Some(&kek.seal(&aad(u.id), &secret)),
                0,
                None,
                false,
            )
            .await?;
            let b32 = otp::base32_encode(&secret);
            let mut out = if b.kind == "totp" {
                totp_setup(&u.username, &b32)
            } else {
                json!({"secret": null, "otpauth_uri": null, "otpauth_qr_svg": null})
            };
            out["factor"] = json!(f);
            out["confirm_with"] = json!("POST /api/v1/me/factors/{id}/confirm with a current code");
            out
        }
        "recovery" => {
            for f in users::factors(&st.pool, u.id)
                .await?
                .iter()
                .filter(|f| f.kind == "recovery")
            {
                users::delete_factor(&mut tx, u.id, f.id).await?;
            }
            let (codes, hashes) = recovery_codes();
            let f = users::add_factor(
                &mut tx,
                st.tenant_id,
                u.id,
                "recovery",
                "Recovery codes",
                Some(&kek.seal(&aad(u.id), &serde_json::to_vec(&hashes).unwrap_or_default())),
                RECOVERY_CODES as i64,
                None,
                true,
            )
            .await?;
            json!({"factor": f, "recovery_codes": codes})
        }
        "webauthn" => {
            let rp = st.webauthn_rp.as_ref().ok_or_else(|| {
                ApiError::Unavailable("security keys need MDM_CONSOLE_URL on the server".into())
            })?;
            let challenge = webauthn::b64(&random_secret());
            let existing: Vec<Value> = users::factors(&st.pool, u.id)
                .await?
                .iter()
                .filter_map(|f| f.credential_id.as_ref())
                .map(|id| json!({"type": "public-key", "id": id}))
                .collect();
            let label = b.label.clone().unwrap_or_else(|| "Security key".into());
            let f = users::add_factor(
                &mut tx,
                st.tenant_id,
                u.id,
                "webauthn",
                &label,
                Some(&kek.seal(&aad(u.id), challenge.as_bytes())),
                0,
                None,
                false,
            )
            .await?;
            json!({"factor": f, "webauthn": {
                "challenge": challenge,
                "rp": {"id": rp.id, "name": "MyDM"},
                "user": {"id": webauthn::b64(u.id.as_bytes()), "name": u.username, "displayName": u.display},
                "pubKeyCredParams": [{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -8}, {"type": "public-key", "alg": -257}],
                "authenticatorSelection": {"userVerification": if u.require_phishing_resistant { "required" } else { "preferred" }, "residentKey": "discouraged"},
                "attestation": "none",
                "excludeCredentials": existing,
                "timeout": 120000
            }, "confirm_with": "POST /api/v1/me/factors/{id}/confirm with client_data_json and attestation_object"})
        }
        _ => {
            return Err(ApiError::BadRequest(
                "`kind` must be totp, hotp, webauthn or recovery".into(),
            ))
        }
    };
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor(),
        "user.factor_add",
        &format!("user:{}", u.id),
        json!({"kind": b.kind}),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(out)))
}

#[derive(Deserialize)]
pub struct Confirm {
    #[serde(default)]
    code: String,
    /// WebAuthn registration (base64url).
    #[serde(default)]
    client_data_json: Option<String>,
    #[serde(default)]
    attestation_object: Option<String>,
}

pub async fn confirm_factor(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<Confirm>,
) -> ApiResult<Json<users::Factor>> {
    let u = me(&st).await?;
    let f = users::factors(&st.pool, u.id)
        .await?
        .into_iter()
        .find(|f| f.id == id)
        .ok_or(ApiError::NotFound)?;
    let secret = kek(&st)?
        .open(&aad(u.id), f.secret_enc.as_deref().unwrap_or_default())
        .map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
    if f.kind == "webauthn" {
        let rp = st.webauthn_rp.as_ref().ok_or_else(|| {
            ApiError::Unavailable("security keys need MDM_CONSOLE_URL on the server".into())
        })?;
        let dec = |o: &Option<String>, k: &str| {
            o.as_deref()
                .map(webauthn::unb64)
                .transpose()
                .map_err(ApiError::BadRequest)?
                .ok_or_else(|| ApiError::BadRequest(format!("`{k}` is required")))
        };
        let challenge = String::from_utf8_lossy(&secret).into_owned();
        let r = webauthn::verify_registration(
            &dec(&b.client_data_json, "client_data_json")?,
            &dec(&b.attestation_object, "attestation_object")?,
            &challenge,
            rp,
            u.require_phishing_resistant,
        )
        .map_err(ApiError::BadRequest)?;
        let cred = webauthn::b64(&r.credential_id);
        if users::factors(&st.pool, u.id)
            .await?
            .iter()
            .any(|x| x.credential_id.as_deref() == Some(cred.as_str()))
        {
            return Err(ApiError::Conflict("this key is already registered".into()));
        }
        let mut tx = st.pool.begin().await?;
        users::set_webauthn(
            &mut tx,
            f.id,
            &cred,
            &webauthn::b64(&r.public_key),
            &r.aaguid,
            i64::from(r.sign_count),
        )
        .await?;
        audit::append(
            &mut tx,
            st.tenant_id,
            &actor(),
            "user.factor_confirm",
            &format!("user:{}", u.id),
            json!({"kind": "webauthn", "factor": f.id, "aaguid": r.aaguid}),
        )
        .await?;
        tx.commit().await?;
        return Ok(Json(
            users::factors(&st.pool, u.id)
                .await?
                .into_iter()
                .find(|x| x.id == id)
                .ok_or(ApiError::NotFound)?,
        ));
    }
    let code = b.code.trim().replace(' ', "");
    let counter = match f.kind.as_str() {
        "totp" => otp::totp_verify(&secret, &code, Utc::now().timestamp(), f.counter),
        "hotp" => otp::hotp_verify(&secret, &code, f.counter.max(0) as u64).map(|c| c as i64),
        _ => None,
    }
    .ok_or(ApiError::BadRequest("that code is not valid".into()))?;
    let mut tx = st.pool.begin().await?;
    users::factor_used(&mut tx, f.id, counter, None).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor(),
        "user.factor_confirm",
        &format!("user:{}", u.id),
        json!({"kind": f.kind, "factor": f.id}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(
        users::factors(&st.pool, u.id)
            .await?
            .into_iter()
            .find(|x| x.id == id)
            .ok_or(ApiError::NotFound)?,
    ))
}

pub async fn delete_factor(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let u = me(&st).await?;
    let all = users::factors(&st.pool, u.id).await?;
    let f = all.iter().find(|f| f.id == id).ok_or(ApiError::NotFound)?;
    let others = all
        .iter()
        .filter(|x| x.id != id && x.confirmed && x.kind != "recovery")
        .count();
    if f.confirmed && f.kind != "recovery" && others == 0 {
        return Err(ApiError::Conflict(
            "add another factor before removing your last one".into(),
        ));
    }
    let mut tx = st.pool.begin().await?;
    users::delete_factor(&mut tx, u.id, id).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor(),
        "user.factor_remove",
        &format!("user:{}", u.id),
        json!({"kind": f.kind, "factor": id}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- step-up: a fresh second factor for one sensitive action ----

/// A second factor given with a sensitive request (viewing a vault password): `kind` is `totp`,
/// `hotp` or `webauthn`; for `webauthn`, `challenge` comes from `POST /api/v1/me/step-up` and
/// `code` is the assertion JSON. Recovery codes are not accepted here.
#[derive(Debug, Deserialize)]
pub struct SecondFactor {
    pub kind: String,
    pub code: String,
    #[serde(default)]
    pub challenge: Option<String>,
}

const NO_STEP_UP: ApiError = ApiError::Forbidden {
    code: "step_up_unavailable",
    message: "the emergency account can't do this: use a normal account with a second step",
};

/// `POST /api/v1/me/step-up`: start a step-up for the signed-in local account. Returns which
/// factors it may use and, when it has security keys, a WebAuthn challenge to sign.
pub async fn start_step_up(State(st): State<AppState>) -> ApiResult<Json<Value>> {
    let (subject, session) = crate::rbac::PRINCIPAL
        .try_with(|p| (p.subject.clone(), p.session_id))
        .unwrap_or((None, None));
    if let (Some(sub), Some(sid)) = (subject, session) {
        if !sub.starts_with("local:") {
            // Single sign-on: re-authenticate at the identity provider in a new window.
            let url = crate::oidc::authorize_url(&st, Some(sid)).await?;
            return Ok(Json(json!({"factors": ["oidc"], "oidc_url": url.as_str()})));
        }
    }
    let u = me(&st).await?;
    if u.break_glass {
        return Err(NO_STEP_UP);
    }
    let factors = users::factors(&st.pool, u.id).await?;
    let keys: Vec<&users::Factor> = factors
        .iter()
        .filter(|f| f.confirmed && f.kind == "webauthn")
        .collect();
    let mut kinds: Vec<&str> = factors
        .iter()
        .filter(|f| f.confirmed && matches!(f.kind.as_str(), "totp" | "hotp" | "webauthn"))
        .map(|f| f.kind.as_str())
        .collect();
    kinds.dedup();
    if u.require_phishing_resistant && !keys.is_empty() {
        kinds = vec!["webauthn"];
    }
    let mut out = json!({"factors": kinds});
    if let (Some(rp), false) = (&st.webauthn_rp, keys.is_empty()) {
        let challenge = secrets::generate_secret("mdmlch");
        let c = webauthn::b64(&random_secret());
        users::start_challenge(
            &st.pool,
            st.tenant_id,
            u.id,
            &secrets::hash_secret(&challenge),
            Some(&c),
        )
        .await?;
        out["challenge"] = json!(challenge);
        out["webauthn"] = json!({"challenge": c, "rpId": rp.id, "userVerification": if u.require_phishing_resistant { "required" } else { "preferred" },
            "allowCredentials": keys.iter().filter_map(|k| k.credential_id.as_ref()).map(|id| json!({"type": "public-key", "id": id})).collect::<Vec<_>>(), "timeout": 120000});
    }
    Ok(Json(out))
}

/// Check a fresh second factor of the calling local account. Only local accounts can step up
/// (tokens have no second factor; OIDC users step up at their identity provider, not done yet).
/// A wrong code counts towards the account lockout and is audited. Returns the factor kind used.
pub async fn check_step_up(st: &AppState, f: &SecondFactor, purpose: &str) -> ApiResult<String> {
    const BAD: ApiError = ApiError::Forbidden {
        code: "step_up_failed",
        message: "that second-factor code is not valid",
    };
    if f.kind == "oidc" {
        // Single sign-on users: a re-authentication at the identity provider in the last few
        // minutes (POST /me/step-up, then the provider's page), used once.
        let (subject, session) = crate::rbac::PRINCIPAL
            .try_with(|p| (p.subject.clone(), p.session_id))
            .unwrap_or((None, None));
        let ok = match (subject, session) {
            (Some(sub), Some(sid)) if !sub.starts_with("local:") => {
                mdm_db::oidc::take_step_up(&st.pool, sid, policy(st).await?.step_up_minutes).await?
            }
            _ => false,
        };
        if !ok {
            return Err(ApiError::Forbidden {
                code: "step_up_required",
                message:
                    "confirm it is you at your identity provider first (it opens in a new window)",
            });
        }
        return Ok("oidc".into());
    }
    let u = me(st).await.map_err(|_| ApiError::Forbidden {
        code: "step_up_unavailable",
        message:
            "this needs a fresh second factor: sign in with a local console account that has one",
    })?;
    if u.break_glass {
        return Err(NO_STEP_UP);
    }
    if u.disabled_at.is_some() || u.locked_until.is_some_and(|t| t > Utc::now()) {
        return Err(BAD);
    }
    let factors = users::factors(&st.pool, u.id).await?;
    if !factors
        .iter()
        .any(|x| x.confirmed && matches!(x.kind.as_str(), "totp" | "hotp" | "webauthn"))
    {
        return Err(ApiError::Forbidden {
            code: "step_up_unavailable",
            message: "add an authenticator app or security key to your account first",
        });
    }
    let has_key = factors.iter().any(|x| x.confirmed && x.kind == "webauthn");
    if u.require_phishing_resistant && has_key && f.kind != "webauthn" {
        return Err(ApiError::Forbidden {
            code: "security_key_required",
            message: "this account must use its security key",
        });
    }
    let ok = match f.kind.as_str() {
        "totp" | "hotp" if f.code.len() <= 32 => {
            // Only confirmed factors: check_code accepts an unconfirmed TOTP only while enrolling,
            // which can't be the case here (a confirmed factor exists).
            check_code(st, u.id, &f.kind, &f.code).await?.is_some()
        }
        "webauthn" if f.code.len() <= 16_384 => {
            let hashes = secrets::hash_secret_all(f.challenge.as_deref().unwrap_or_default());
            match users::challenge(&st.pool, &hashes).await? {
                Some((tenant, user, wa)) if tenant == st.tenant_id && user == u.id => {
                    let r = check_assertion(st, &u, wa.as_deref(), &f.code).await?;
                    let mut tx = st.pool.begin().await?;
                    users::end_challenge(&mut tx, &hashes).await?;
                    tx.commit().await?;
                    r.is_some()
                }
                _ => false,
            }
        }
        _ => false,
    };
    if !ok {
        let p = policy(st).await?;
        users::login_failed(&st.pool, u.id, p.max_failed, p.lock_minutes).await?;
        let mut tx = st.pool.begin().await?;
        audit::append(
            &mut tx,
            st.tenant_id,
            &actor(),
            "admin.step_up_failed",
            &format!("user:{}", u.id),
            json!({"kind": f.kind, "purpose": purpose}),
        )
        .await?;
        tx.commit().await?;
        return Err(BAD);
    }
    Ok(f.kind.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_need_ten_characters() {
        assert!(check_password("123456789", MIN_PASSWORD).is_err());
        assert!(check_password("1234567890", MIN_PASSWORD).is_ok());
        // Characters, not bytes: ten accented letters pass.
        assert!(check_password("éééééééééé", MIN_PASSWORD).is_ok());
        assert!(check_password(&"x".repeat(257), MIN_PASSWORD).is_err());
    }

    #[test]
    fn passwords() {
        let h = hash_password("correct horse battery");
        assert!(h.starts_with("a2id$$argon2id$"));
        assert!(verify_password("correct horse battery", &h));
        assert!(!verify_password("wrong", &h));
        assert!(!verify_password("correct horse battery", "s1$abc"));
    }
}
