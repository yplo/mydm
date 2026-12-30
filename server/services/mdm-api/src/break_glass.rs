// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The emergency ("break-glass") Owner account (docs/design/role-based-access-control-for-admins.md,
//! "Build spec: break-glass owner account"; security path): the way into the console when the
//! identity provider is down or every Owner lost their second factor. An Owner chooses its password
//! ([`check_chosen`]) or the server makes one and shows it once; only the Argon2id hash is stored. Signing in needs no second step and is never
//! locked, lasts an hour, and every Owner sees it until one with a normal account confirms it. What
//! asks for a fresh second factor or a second admin refuses it ([`refuse_as_second_admin`]).

use crate::accounts::{
    check_step_up, hash_password, parse_username, verify_password, SecondFactor,
};
use crate::rbac::{actor, PRINCIPAL};
use crate::{otp, AppState};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Duration, Utc};
use mdm_core::secrets;
use mdm_db::{audit, break_glass as db, users};
use mdm_http::{check_len, ApiError, ApiResult};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::IpAddr;
use uuid::Uuid;

/// How long a session of the emergency account lasts, whatever `auth.session_hours` says.
const SESSION_MINUTES: i64 = 60;
const DISPLAY: &str = "Emergency account";
/// The account's name unless the Owner gives another.
const USERNAME: &str = "emergency";
/// Fewest characters of a chosen password, counted as [`typed`] keeps them: nothing else than the
/// password protects this account, which has no second step and never locks.
const MIN_CHOSEN: usize = 16;

/// A new password as it is printed: 160 random bits, 32 letters and digits in groups of four.
fn new_password() -> String {
    let mut b = [0u8; 20];
    rand::rngs::OsRng.fill_bytes(&mut b);
    let s: Vec<char> = otp::base32_encode(&b).chars().collect();
    s.chunks(4)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
}

/// What is hashed: the characters alone, so spaces, dashes and lower case typed from paper count.
fn typed(pw: &str) -> String {
    pw.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect::<String>()
        .to_ascii_uppercase()
}

/// Refuse a chosen password that is easy to guess or that can't be typed on every keyboard. Judged on
/// what is hashed ([`typed`]), so case, spaces and dashes add nothing.
fn check_chosen(pw: &str, username: &str) -> Result<(), String> {
    const ROWS: [&str; 5] = [
        "0123456789",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "QWERTYUIOP",
        "ASDFGHJKL",
        "ZXCVBNM",
    ];
    if pw.len() > 128 {
        return Err("the emergency password can have at most 128 characters".into());
    }
    if !pw.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
        return Err(
            "use only letters, digits and signs that every keyboard has (no accents or emoji) in \
             the emergency password"
                .into(),
        );
    }
    let all = typed(pw);
    let mut counted = all.clone();
    for word in [&typed(username), "EMERGENCY", "PASSWORD", "MYDM"] {
        if !word.is_empty() {
            counted = counted.replace(word, "");
        }
    }
    if counted.len() < MIN_CHOSEN {
        return Err(format!(
            "the emergency password needs at least {MIN_CHOSEN} characters; spaces, dashes, the \
             username and the words emergency, password and MyDM don't count"
        ));
    }
    let b = counted.as_bytes();
    let mut different = b.to_vec();
    different.sort_unstable();
    different.dedup();
    let next_to = |x: u8, y: u8| {
        x == y
            || ROWS.iter().any(|row| {
                row.as_bytes()
                    .windows(2)
                    .any(|w| (w[0], w[1]) == (x, y) || (w[1], w[0]) == (x, y))
            })
    };
    let in_a_row = b.windows(2).filter(|w| next_to(w[0], w[1])).count();
    let repeats = (1..=b.len() / 2).any(|n| b.iter().zip(&b[n..]).all(|(x, y)| x == y));
    if different.len() < 8 || in_a_row * 2 > b.len() || repeats {
        return Err(
            "that emergency password is too easy to guess: use several unrelated words, or let \
             MyDM make one"
                .into(),
        );
    }
    Ok(())
}

/// The password to store: the chosen one, once it passed, or a new one, which the answer shows.
fn chosen_or_new(chosen: Option<&str>, username: &str) -> ApiResult<(String, Option<String>)> {
    match chosen {
        Some(pw) => {
            check_chosen(pw, username).map_err(ApiError::BadRequest)?;
            Ok((typed(pw), None))
        }
        None => {
            let pw = new_password();
            Ok((typed(&pw), Some(pw)))
        }
    }
}

/// Whether the current caller is signed in with the emergency account.
pub(crate) async fn is_caller(st: &AppState) -> ApiResult<bool> {
    let id = PRINCIPAL
        .try_with(|p| p.subject.clone())
        .ok()
        .flatten()
        .and_then(|s| s.strip_prefix("local:")?.parse::<Uuid>().ok());
    Ok(match id {
        Some(id) => users::get(&st.pool, st.tenant_id, id)
            .await?
            .is_some_and(|u| u.break_glass),
        None => false,
    })
}

/// Refuse the emergency account where a second admin gives their approval: whoever holds the sheet
/// must not be the second person.
pub async fn refuse_as_second_admin(st: &AppState) -> ApiResult<()> {
    if is_caller(st).await? {
        return Err(ApiError::Forbidden {
            code: "break_glass",
            message: "the emergency account can't give an approval: use a normal account",
        });
    }
    Ok(())
}

/// Only a signed-in person with a normal account manages the emergency account, or signs in as
/// another one (`impersonate.rs`).
pub(crate) async fn normal_account(st: &AppState) -> ApiResult<()> {
    if !PRINCIPAL
        .try_with(|p| p.session_id.is_some())
        .unwrap_or(false)
    {
        return Err(ApiError::Forbidden {
            code: "session_required",
            message: "sign in with your own account: tokens can't do this",
        });
    }
    if is_caller(st).await? {
        return Err(ApiError::Forbidden {
            code: "break_glass",
            message: "the emergency account can't do this: use a normal account",
        });
    }
    Ok(())
}

/// Refuse a change through the endpoints for normal accounts.
pub fn not_here(u: &users::User) -> ApiResult<()> {
    if u.break_glass {
        return Err(ApiError::Conflict(
            "the emergency account can't be changed this way: replace its password or remove it \
             under Settings, Console accounts"
                .into(),
        ));
    }
    Ok(())
}

#[derive(Serialize)]
pub struct Account {
    username: String,
    created_by: String,
    created_at: DateTime<Utc>,
    password_set_at: Option<DateTime<Utc>>,
    /// Someone signed in with the current password, so it should be replaced.
    password_used: bool,
    /// The password is older than `auth.break_glass_max_age_days`.
    password_old: bool,
}

#[derive(Serialize)]
pub struct Overview {
    account: Option<Account>,
    /// Sign-ins with it, newest first: all unconfirmed ones and the latest confirmed ones.
    uses: Vec<db::Use>,
    /// Days after which the password counts as old; 0 = never.
    max_age_days: i64,
    /// The caller is signed in with the emergency account.
    you: bool,
    /// The server still accepts a bootstrap token (`MDM_ADMIN_TOKENS`), which this account replaces.
    bootstrap_token: bool,
}

/// The emergency account, its password's age and the sign-ins with it.
pub async fn get(State(st): State<AppState>) -> ApiResult<Json<Overview>> {
    let max_age_days = crate::settings::values(&st)
        .await?
        .int("auth.break_glass_max_age_days");
    let uses = db::uses(&st.pool, st.tenant_id).await?;
    let account = db::account(&st.pool, st.tenant_id).await?.map(|u| Account {
        password_used: uses
            .iter()
            .any(|x| u.password_set_at.is_none_or(|t| x.used_at >= t)),
        password_old: max_age_days > 0
            && u.password_set_at
                .is_none_or(|t| t + Duration::days(max_age_days) < Utc::now()),
        username: u.username,
        created_by: u.created_by,
        created_at: u.created_at,
        password_set_at: u.password_set_at,
    });
    Ok(Json(Overview {
        account,
        uses,
        max_age_days,
        you: is_caller(&st).await?,
        bootstrap_token: !st.admin_token_hashes.is_empty(),
    }))
}

#[derive(Deserialize)]
pub struct CreateBreakGlass {
    /// Default `emergency`.
    #[serde(default)]
    username: Option<String>,
    /// The password the Owner chose; without it the server makes one.
    #[serde(default)]
    password: Option<String>,
    second_factor: SecondFactor,
}

/// The account's name and, when the server made it, its new password, shown in this answer only.
#[derive(Serialize)]
pub struct Sheet {
    username: String,
    /// `null` when the Owner chose the password.
    password: Option<String>,
}

/// Make the emergency account; the answer holds the password if the server made it, once.
pub async fn create(
    State(st): State<AppState>,
    Json(b): Json<CreateBreakGlass>,
) -> ApiResult<(StatusCode, Json<Sheet>)> {
    normal_account(&st).await?;
    crate::role_approval::refuse_emergency_password(&st).await?;
    let username =
        parse_username(b.username.as_deref().unwrap_or(USERNAME)).map_err(ApiError::BadRequest)?;
    // Before the second factor, so a refused password doesn't use up the code.
    let (secret, password) = chosen_or_new(b.password.as_deref(), &username)?;
    let exists = || ApiError::Conflict("there is an emergency account already".into());
    if db::account(&st.pool, st.tenant_id).await?.is_some() {
        return Err(exists());
    }
    let method = check_step_up(&st, &b.second_factor, "break_glass.create").await?;
    let hash = hash_password(&secret);
    let mut tx = st.pool.begin().await?;
    let u = db::create(&mut tx, st.tenant_id, &username, DISPLAY, &hash, &actor())
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(d) if d.constraint() == Some("admin_users_one_break_glass") => {
                exists()
            }
            sqlx::Error::Database(d) if d.is_unique_violation() => {
                ApiError::Conflict("that username is taken".into())
            }
            e => e.into(),
        })?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor(),
        "break_glass.create",
        &format!("user:{}", u.id),
        json!({"username": username, "step_up": method, "password": made_by(&password)}),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(Sheet { username, password })))
}

/// For the audit log: who made the password, never the password.
fn made_by(shown: &Option<String>) -> &'static str {
    if shown.is_some() {
        "generated"
    } else {
        "chosen"
    }
}

#[derive(Deserialize)]
pub struct ReplacePassword {
    /// The password the Owner chose; without it the server makes one.
    #[serde(default)]
    password: Option<String>,
    second_factor: SecondFactor,
}

#[derive(Deserialize)]
pub struct StepUpBody {
    second_factor: SecondFactor,
}

/// Replace the emergency account's password: the old one and its sessions end at once, a new
/// one that the server made is in this answer only.
pub async fn replace_password(
    State(st): State<AppState>,
    Json(b): Json<ReplacePassword>,
) -> ApiResult<Json<Sheet>> {
    normal_account(&st).await?;
    crate::role_approval::refuse_emergency_password(&st).await?;
    let now = db::account(&st.pool, st.tenant_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let (secret, password) = chosen_or_new(b.password.as_deref(), &now.username)?;
    let method = check_step_up(&st, &b.second_factor, "break_glass.replace_password").await?;
    // Whoever knows the old password must not get in again with it. Checked after the second factor,
    // or an open session could try passwords here.
    if verify_password(&secret, &now.password_hash) {
        return Err(ApiError::BadRequest(
            "that is the emergency account's password already: choose another".into(),
        ));
    }
    let hash = hash_password(&secret);
    let mut tx = st.pool.begin().await?;
    let u = db::lock(&mut tx, st.tenant_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    users::set_password(&mut tx, u.id, &hash).await?;
    db::drop_challenges(&mut tx, u.id).await?;
    let ended = users::end_sessions(&mut tx, st.tenant_id, u.id).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor(),
        "break_glass.replace_password",
        &format!("user:{}", u.id),
        json!({"username": u.username, "step_up": method, "sessions_ended": ended,
            "password": made_by(&password)}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(Sheet {
        username: u.username,
        password,
    }))
}

/// Remove the emergency account; its sessions end at once and its uses stay on record.
pub async fn remove(
    State(st): State<AppState>,
    Json(b): Json<StepUpBody>,
) -> ApiResult<StatusCode> {
    normal_account(&st).await?;
    db::account(&st.pool, st.tenant_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let method = check_step_up(&st, &b.second_factor, "break_glass.remove").await?;
    let mut tx = st.pool.begin().await?;
    let u = db::lock(&mut tx, st.tenant_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    // The server wouldn't start again with nobody left who can sign in (`way_in::check`).
    if st.admin_token_hashes.is_empty()
        && users::other_owners(&mut tx, st.tenant_id, u.id).await? == 0
    {
        return Err(ApiError::Conflict(
            "this is the only way in: there is no enabled Owner account and no token in \
             MDM_ADMIN_TOKENS; make an Owner account first"
                .into(),
        ));
    }
    users::delete(&mut tx, st.tenant_id, u.id).await?;
    let ended = users::end_sessions(&mut tx, st.tenant_id, u.id).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor(),
        "break_glass.remove",
        &format!("user:{}", u.id),
        json!({"username": u.username, "step_up": method, "sessions_ended": ended}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct ConfirmUse {
    reason: String,
}

/// Confirm a sign-in with the emergency account, with the reason for it; its warning goes away.
pub async fn confirm(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<ConfirmUse>,
) -> ApiResult<StatusCode> {
    normal_account(&st).await?;
    let reason = b.reason.trim();
    check_len("reason", Some(reason), 500)?;
    if reason.chars().count() < 3 {
        return Err(ApiError::BadRequest("`reason` is required".into()));
    }
    let mut tx = st.pool.begin().await?;
    if !db::confirm(&mut tx, st.tenant_id, id, &actor(), reason)
        .await?
        .ok_or(ApiError::NotFound)?
    {
        return Err(ApiError::Conflict("this use is confirmed already".into()));
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor(),
        "break_glass.confirm",
        &format!("break_glass_use:{id}"),
        json!({"reason": reason}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- sign-in, called by `accounts::login` and `accounts::verify` ----

/// The password step. A wrong one is audited and answered like any other account's, and never
/// counts towards a lockout: the address limits (`protection.*`) are what slows guessing down.
pub async fn login(
    st: &AppState,
    u: &users::User,
    password: &str,
    ip: Option<IpAddr>,
) -> ApiResult<Json<Value>> {
    let right = verify_password(&typed(password), &u.password_hash) && u.disabled_at.is_none();
    let challenge = secrets::generate_secret("mdmlch");
    let mut tx = st.pool.begin().await?;
    if !right || !db::start(&mut tx, u, &secrets::hash_secret(&challenge)).await? {
        audit::append(
            &mut tx,
            st.tenant_id,
            &format!("user:{}", u.username),
            "break_glass.sign_in_failed",
            &format!("user:{}", u.id),
            json!({"address": ip}),
        )
        .await?;
        tx.commit().await?;
        return Err(ApiError::Forbidden {
            code: "invalid_login",
            message: "wrong username or password",
        });
    }
    tx.commit().await?;
    Ok(Json(
        json!({"challenge": challenge, "factors": [], "break_glass": true}),
    ))
}

/// The second step, which for this account asks for nothing (`kind` is `break_glass`): opens the
/// one-hour session and records the use in the same transaction.
pub async fn sign_in(
    st: &AppState,
    u: &users::User,
    challenge: &[String],
    kind: &str,
    ip: Option<IpAddr>,
) -> ApiResult<Json<Value>> {
    const EXPIRED: ApiError = ApiError::Forbidden {
        code: "expired",
        message: "this sign-in expired; start again",
    };
    if kind != "break_glass" {
        return Err(ApiError::Forbidden {
            code: "invalid_code",
            message: "the emergency account has no second step",
        });
    }
    let mut tx = st.pool.begin().await?;
    // Waits for a replacement or removal in progress, which deletes the challenge.
    let u = db::lock(&mut tx, u.tenant_id)
        .await?
        .filter(|c| c.id == u.id && c.disabled_at.is_none())
        .ok_or(EXPIRED)?;
    if !db::take_challenge(&mut tx, challenge).await? {
        return Err(EXPIRED);
    }
    let token = secrets::generate_secret("mdmses");
    let expires = Utc::now() + Duration::minutes(SESSION_MINUTES);
    let s = mdm_db::oidc::create_session(
        &mut tx,
        u.tenant_id,
        &secrets::hash_secret(&token),
        &format!("local:{}", u.id),
        &u.username,
        &u.role,
        None,
        expires,
    )
    .await?;
    let address = ip.map(|i| i.to_string());
    let used = db::record_use(&mut tx, &u, s.id, expires, address.as_deref()).await?;
    audit::append(
        &mut tx,
        u.tenant_id,
        &format!("user:{}", u.username),
        "break_glass.sign_in",
        &format!("session:{}", s.id),
        json!({"address": address, "use": used, "expires_at": expires}),
    )
    .await?;
    tx.commit().await?;
    tracing::warn!(username = %u.username, ?address, "sign-in with the emergency account");
    Ok(Json(json!({
        "token": token,
        "expires_at": expires,
        "warning": "you signed in with the emergency account: the session ends after one hour and every Owner sees this sign-in",
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_are_typed_from_paper() {
        let p = new_password();
        assert_eq!(p.len(), 39, "{p}");
        assert_eq!(p.split('-').count(), 8);
        assert_eq!(typed(&p).len(), 32);
        assert_ne!(p, new_password());
        let sloppy = format!(" {} ", p.to_lowercase().replace('-', " "));
        assert_eq!(typed(&sloppy), typed(&p));
    }

    #[test]
    fn chosen_passwords_must_be_hard_to_guess() {
        let ok = |p: &str| check_chosen(p, "emergency").is_ok();
        assert!(ok("correct horse battery staple"));
        assert!(ok("Lantern-Otter-47-Velvet!"));
        assert!(ok(&new_password()));
        // Counted without spaces, dashes and the words everybody would try.
        assert!(!ok("lantern otter 4"));
        assert!(!ok("a-b-c-d-e-f-g-h-k-m"));
        assert!(!ok("Emergency password 2026"));
        assert!(check_chosen("rescue-lantern-otter", "rescue").is_err());
        // Long, but guessable: repeated, few different characters, rows of the keyboard.
        assert!(!ok("lantern7lantern7lantern7"));
        assert!(!ok("aaaaaaaabbbbbbbbcccc"));
        assert!(!ok("1234567890123456"));
        assert!(!ok("qwertyuiopasdfghjkl"));
        // Can't be typed everywhere, or too long to sign in with.
        assert!(!ok("Laterne Otter Größe Samt 47"));
        assert!(!ok(&"correct horse battery staple ".repeat(5)));
    }
}
