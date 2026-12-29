// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `/api/v1/me`, API tokens and the audit view (PLAN.md, "Role-based access control for admins").

use crate::rbac::{self, Role};
use crate::role_approval::{gate, mixed_up, Answer, Op, Outcome, RoleHeld, Run};
use crate::AppState;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Duration, Utc};
use mdm_core::secrets;
use mdm_db::{api_tokens, audit, groups, preferences};
use mdm_http::{check_len, page_limit, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

/// Answer of `GET /api/v1/me`.
#[derive(Serialize)]
pub struct Me {
    pub actor: String,
    pub role: String,
    pub role_name: Option<String>,
    pub permissions: Vec<String>,
    /// Device groups the caller is limited to; `null` = all.
    pub device_groups: Option<Vec<Uuid>>,
    pub preferences: preferences::Preferences,
    /// Whose rights the caller is using, while signed in as another account.
    pub impersonating: Option<crate::impersonate::Impersonating>,
    /// When a console session ends by itself (added 14 Dec 2026, for the sign-out notice); `null` for
    /// API and bootstrap tokens. Older consoles ignore it.
    pub session: Option<SessionTimes>,
}

/// The caller's session limits: `expires_at` is fixed (`auth.session_hours`); the idle timeout
/// (`idle_minutes`, 0 = off) counts from `last_active_at`. The console warns `warn_minutes` before.
#[derive(Serialize)]
pub struct SessionTimes {
    pub expires_at: DateTime<Utc>,
    pub last_active_at: DateTime<Utc>,
    pub idle_minutes: i64,
    pub warn_minutes: i64,
}

/// The console language saved for the caller.
#[derive(Serialize)]
pub struct Locale {
    pub locale: Option<String>,
}

/// Answer of `POST /api/v1/api-tokens`: the secret, shown only here.
#[derive(Serialize)]
pub struct CreatedToken {
    pub token: String,
    pub api_token: api_tokens::ApiToken,
}

/// Whether the audit log's hash chain verifies, and the first row that breaks it.
#[derive(Serialize)]
pub struct Chain {
    pub chain_ok: bool,
    pub first_bad_id: Option<i64>,
}

/// Answer of `GET /api/v1/audit`; without `verify=false` it also checks the chain.
#[derive(Serialize)]
pub struct AuditAnswer {
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub chain: Option<Chain>,
    pub items: Vec<audit::AuditEntry>,
    pub total: i64,
}

/// Who am I and what may I do (the console hides what the role can't do; the server still checks).
/// `preferences` (added 30 Nov 2026) holds the person's console language; older consoles ignore it.
/// `impersonating` is set while the person uses another account's rights (`impersonate.rs`).
pub async fn me(State(st): State<AppState>) -> ApiResult<Json<Me>> {
    let (actor, role, scope, impersonating, session_id) = rbac::PRINCIPAL
        .try_with(|p| {
            (
                p.actor.clone(),
                p.role.clone(),
                p.device_groups.clone(),
                p.impersonating.clone(),
                p.session_id,
            )
        })
        .unwrap_or_else(|_| ("system".into(), Role::ReadOnly.into(), None, None, None));
    let prefs = preferences::get(&st.pool, st.tenant_id, &preference_key()).await?;
    let session = match session_id {
        Some(id) => match mdm_db::oidc::session_times(&st.pool, id).await? {
            Some((expires_at, last_active_at)) => {
                let v = crate::settings::values(&st).await?;
                Some(SessionTimes {
                    expires_at,
                    last_active_at,
                    idle_minutes: v.int("auth.idle_minutes"),
                    warn_minutes: v.int("auth.idle_warn_minutes"),
                })
            }
            None => None,
        },
        None => None,
    };
    Ok(Json(Me {
        role: role.key().to_string(),
        role_name: role.name().map(str::to_string),
        permissions: role.permissions().into_iter().map(str::to_string).collect(),
        actor,
        device_groups: scope,
        preferences: prefs,
        impersonating,
        session,
    }))
}

/// Whose preferences: the session subject (stable across sessions), else the audit actor (tokens).
fn preference_key() -> String {
    rbac::PRINCIPAL
        .try_with(|p| p.subject.clone().unwrap_or_else(|| p.actor.clone()))
        .unwrap_or_else(|_| "system".into())
}

#[derive(Deserialize)]
pub struct PreferencesBody {
    /// BCP 47 tag (`de`, `pt-BR`), `system`, or null to forget the choice. Any tag is stored, so a
    /// console with more languages than this server knows still works.
    #[serde(default)]
    locale: Option<String>,
}

/// Valid console language value: `system` or a BCP 47-shaped tag.
pub fn valid_locale(s: &str) -> bool {
    if s == "system" {
        return true;
    }
    let mut parts = s.split('-');
    let lang = parts.next().unwrap_or("");
    (2..=3).contains(&lang.len())
        && lang.bytes().all(|b| b.is_ascii_alphabetic())
        && s.len() <= 35
        && parts.all(|p| (1..=8).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// Save the caller's console preferences (PLAN.md, "Languages and translations").
pub async fn put_preferences(
    State(st): State<AppState>,
    Json(b): Json<PreferencesBody>,
) -> ApiResult<Json<Locale>> {
    let locale = b.locale.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if let Some(l) = locale {
        if !valid_locale(l) {
            return Err(ApiError::BadRequest(
                "`locale` must be a language tag such as `de` or `system`".into(),
            ));
        }
    }
    let who = preference_key();
    let mut tx = st.pool.begin().await?;
    preferences::set_locale(&mut tx, st.tenant_id, &who, locale).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "preferences.update",
        &format!("admin:{who}"),
        json!({"locale": locale}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(Locale {
        locale: locale.map(str::to_string),
    }))
}

#[derive(Clone, Serialize, Deserialize)]
pub struct NewToken {
    pub(crate) name: String,
    pub(crate) role: String,
    #[serde(default)]
    pub(crate) device_group_ids: Option<Vec<Uuid>>,
    /// Default 365 days (PLAN.md: expiry required, default 1 year); at most 730.
    #[serde(default)]
    pub(crate) ttl_days: Option<i64>,
}

/// Make an API token. Its secret is in this answer only; while a second admin must approve it, the
/// secret works from the approval on.
pub async fn create(
    State(st): State<AppState>,
    Json(mut b): Json<NewToken>,
) -> ApiResult<RoleHeld<CreatedToken>> {
    b.name = b.name.trim().to_string();
    b.ttl_days = Some(b.ttl_days.unwrap_or(365));
    let secret = secrets::generate_secret("mdmapi");
    let held = json!({"token_hash": secrets::hash_secret(&secret)});
    match gate(&st, Op::CreateToken(b), Some(held)).await? {
        Outcome::Done(Answer::Token(t)) => Ok(RoleHeld::Done(
            StatusCode::CREATED,
            Box::new(CreatedToken {
                token: secret,
                api_token: *t,
            }),
        )),
        Outcome::Waiting(r) => {
            let mut held = RoleHeld::waiting(r);
            if let RoleHeld::Waiting(w) = &mut held {
                w.token = Some(secret);
            }
            Ok(held)
        }
        Outcome::Done(_) => mixed_up(),
    }
}

/// Make a token with the hash of its secret; its lifetime starts now.
pub(crate) async fn do_create(
    st: &AppState,
    conn: &mut sqlx::PgConnection,
    b: &NewToken,
    hash: &str,
    run: &Run,
) -> ApiResult<api_tokens::ApiToken> {
    let name = b.name.as_str();
    if name.is_empty() {
        return Err(ApiError::BadRequest("`name` is required".into()));
    }
    check_len("name", Some(name), 100)?;
    if b.role == Role::Owner.as_str() {
        return Err(ApiError::BadRequest(
            "API tokens can't be owners; use a narrower role".into(),
        ));
    }
    let days = b.ttl_days.unwrap_or(365);
    if !(1..=730).contains(&days) {
        return Err(ApiError::BadRequest("`ttl_days` must be 1-730".into()));
    }
    let role = crate::roles::assign(&mut *conn, st.tenant_id, &b.role).await?;
    if let Some(gs) = &b.device_group_ids {
        if gs.is_empty() || gs.len() > 100 {
            return Err(ApiError::BadRequest(
                "`device_group_ids` must list 1-100 groups, or be left out".into(),
            ));
        }
        for g in gs {
            if !groups::exists(&mut *conn, st.tenant_id, *g).await? {
                return Err(ApiError::BadRequest(format!(
                    "device group {g} does not exist"
                )));
            }
        }
    }
    // Callers can't hand out more than they hold: a scoped caller can only make tokens inside its scope.
    if let Some(mine) = rbac::scope() {
        let theirs = b.device_group_ids.clone().unwrap_or_default();
        if theirs.is_empty() || !theirs.iter().all(|g| mine.contains(g)) {
            return Err(ApiError::Forbidden {
                code: "scope",
                message: "a token can't reach outside your own device groups",
            });
        }
    }
    let row = api_tokens::create(
        &mut *conn,
        st.tenant_id,
        name,
        hash,
        role,
        b.device_group_ids.as_deref(),
        Utc::now() + Duration::days(days),
        &rbac::actor(),
    )
    .await?;
    audit::append(
        &mut *conn,
        st.tenant_id,
        &rbac::actor(),
        "api_token.create",
        &format!("api_token:{}", row.id),
        run.detail(
            json!({"name": name, "role": role, "device_group_ids": row.device_group_ids,
            "expires_at": row.expires_at}),
        ),
    )
    .await?;
    Ok(row)
}

pub async fn list(State(st): State<AppState>) -> ApiResult<Json<Vec<api_tokens::ApiToken>>> {
    Ok(Json(api_tokens::list(&st.pool, st.tenant_id).await?))
}

pub async fn revoke(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<api_tokens::ApiToken>> {
    let mut tx = st.pool.begin().await?;
    let t = api_tokens::revoke(&mut tx, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "api_token.revoke",
        &format!("api_token:{id}"),
        json!({"name": t.name}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(t))
}

#[derive(Deserialize)]
pub struct AuditQuery {
    #[serde(default)]
    limit: Option<i64>,
    /// Only entries of this actor, as the log writes it (`user:ana`).
    #[serde(default)]
    actor: Option<String>,
    /// Only entries from this time on (RFC 3339).
    #[serde(default)]
    from: Option<DateTime<Utc>>,
    /// Only entries up to this time (RFC 3339).
    #[serde(default)]
    until: Option<DateTime<Utc>>,
    /// Rows to skip, for numbered pages.
    #[serde(default)]
    offset: Option<i64>,
    /// `false` leaves out the check of the hash chain (and `chain_ok`, `first_bad_id`): it reads
    /// the whole log, so a reader turning pages asks for it once.
    #[serde(default)]
    verify: Option<bool>,
}

/// Newest audit entries and how many there are, plus whether the hash chain still verifies.
pub async fn audit(
    State(st): State<AppState>,
    Query(q): Query<AuditQuery>,
) -> ApiResult<Json<AuditAnswer>> {
    let filter = audit::Filter {
        actor: q.actor,
        from: q.from,
        until: q.until,
    };
    let (limit, offset) = (page_limit(q.limit), mdm_http::page_offset(q.offset));
    let entries = audit::recent(&st.pool, st.tenant_id, limit, offset, &filter).await?;
    let total = audit::count(&st.pool, st.tenant_id, &filter).await?;
    if q.verify == Some(false) {
        return Ok(Json(AuditAnswer {
            chain: None,
            items: entries,
            total,
        }));
    }
    let broken_at = audit::verify_chain(&st.pool, st.tenant_id).await?;
    Ok(Json(AuditAnswer {
        chain: Some(Chain {
            chain_ok: broken_at.is_none(),
            first_bad_id: broken_at,
        }),
        items: entries,
        total,
    }))
}

#[cfg(test)]
mod locale_tests {
    use super::valid_locale;

    #[test]
    fn locale_values() {
        for ok in ["de", "en", "pt-BR", "zh-Hant-TW", "system", "gsw"] {
            assert!(valid_locale(ok), "{ok}");
        }
        for bad in [
            "",
            "d",
            "deutsch",
            "de_DE",
            "de-",
            "<script>",
            "de-toolongsubtag",
        ] {
            assert!(!valid_locale(bad), "{bad}");
        }
    }
}
