// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Signing in as another console account (docs/design/role-based-access-control-for-admins.md,
//! "Build spec: signing in as another account"; security path): an Owner or Admin uses the console
//! with another account's role and device groups for a limited time, an Admin only with accounts that
//! are neither Owner nor Admin ([`may_use`]). The person stays themselves: the
//! audit actor, preferences and second factor are their own, so approvals by a second person keep
//! working, and every entry names the account as `acting_as`. Managing accounts, roles, tokens and
//! one's own factors needs the own account ([`refused`], checked for every request).

use crate::answers::Items;
use crate::rbac::{actor, CallerRole, Role, PRINCIPAL};
use crate::{break_glass, AppState};
use axum::{
    extract::{Path, State},
    http::{Method, StatusCode},
    Json,
};
use chrono::{DateTime, Duration, Utc};
use mdm_core::secrets;
use mdm_db::{audit, impersonation as db, users};
use mdm_http::{check_len, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

/// Whose rights the current session has, beside who the person is.
#[derive(Debug, Clone, Serialize)]
pub struct Impersonating {
    pub user_id: Uuid,
    pub username: String,
    /// When the session ends by itself.
    pub until: DateTime<Utc>,
}

/// What a session with another account's rights may not do, whatever that account may: change
/// accounts, roles, tokens or sign-in, start another such session, or touch anyone's own factors.
pub fn refused(method: &Method, path: &str, perm: &str) -> bool {
    path.starts_with("/api/v1/me/factors")
        || path.starts_with("/api/v1/me/command-line")
        || (method != Method::GET
            && matches!(
                perm,
                "token.manage" | "role.manage" | "user.break_glass" | "user.impersonate"
            ))
}

/// Whether someone with role `mine`, limited to the device groups `scope`, may use an account with
/// this role and these groups: never more than their own rights. An Owner's role covers every other.
/// An Admin's covers all but Owner's (test `an_admin_holds_what_lesser_roles_hold`), and other
/// Admins' accounts are left to Owners.
fn may_use(
    mine: &CallerRole,
    scope: Option<&[Uuid]>,
    role: &str,
    groups: Option<&[Uuid]>,
) -> ApiResult<()> {
    let theirs = Role::parse(role);
    let covered = match mine {
        CallerRole::BuiltIn(Role::Owner) => true,
        CallerRole::BuiltIn(Role::Admin) => !matches!(theirs, Some(Role::Owner | Role::Admin)),
        _ => false,
    };
    if !covered {
        return Err(ApiError::Forbidden {
            code: "role",
            message: "only an Owner can sign in as an Owner or Admin",
        });
    }
    let within = match (scope, groups) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(mine), Some(theirs)) => theirs.iter().all(|g| mine.contains(g)),
    };
    if !within {
        return Err(ApiError::Forbidden {
            code: "scope",
            message: "this account reaches device groups that yours doesn't",
        });
    }
    Ok(())
}

/// An account the caller may sign in as.
#[derive(Serialize)]
pub struct ImpersonationAccount {
    id: Uuid,
    username: String,
    display: String,
    role: String,
    /// The account's device groups; `null` = all of them.
    device_group_ids: Option<Vec<Uuid>>,
}

/// The console accounts the caller may sign in as: enabled ones within their own rights.
pub async fn accounts(State(st): State<AppState>) -> ApiResult<Json<Items<ImpersonationAccount>>> {
    let p = PRINCIPAL
        .try_with(Clone::clone)
        .map_err(|_| ApiError::Unauthorized)?;
    let mut items = vec![];
    // None from inside such a session: it can't start another.
    if p.impersonating.is_none() {
        for u in users::list(&st.pool, st.tenant_id).await? {
            let own = p.subject == Some(format!("local:{}", u.id));
            let groups = u.device_group_ids.as_deref();
            if own
                || u.break_glass
                || u.disabled_at.is_some()
                || may_use(&p.role, p.device_groups.as_deref(), &u.role, groups).is_err()
            {
                continue;
            }
            items.push(ImpersonationAccount {
                id: u.id,
                username: u.username,
                display: u.display,
                role: u.role,
                device_group_ids: u.device_group_ids,
            });
        }
    }
    Ok(Json(Items { items }))
}

#[derive(Deserialize)]
pub struct StartImpersonation {
    /// Why, for the audit log.
    #[serde(default)]
    reason: Option<String>,
}

/// The session with the other account's rights; its token is in this answer only.
#[derive(Serialize)]
pub struct ImpersonationSession {
    token: String,
    username: String,
    role: String,
    expires_at: DateTime<Utc>,
}

/// Sign in as another console account: a session with its role and device groups.
pub async fn start(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<StartImpersonation>,
) -> ApiResult<(StatusCode, Json<ImpersonationSession>)> {
    break_glass::normal_account(&st).await?;
    let reason = b.reason.as_deref().map(str::trim).filter(|r| !r.is_empty());
    check_len("reason", reason, 500)?;
    let minutes = crate::settings::values(&st)
        .await?
        .int("auth.impersonation_minutes");
    if minutes == 0 {
        return Err(ApiError::Forbidden {
            code: "impersonation_off",
            message: "signing in as another account is turned off in the settings",
        });
    }
    let me = PRINCIPAL
        .try_with(Clone::clone)
        .map_err(|_| ApiError::Unauthorized)?;
    let own = me.session_id.ok_or(ApiError::Unauthorized)?;
    let u = users::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if me.subject == Some(format!("local:{id}")) {
        return Err(ApiError::BadRequest("this is your own account".into()));
    }
    if u.break_glass || u.disabled_at.is_some() {
        return Err(ApiError::Conflict(
            "nobody can sign in as a disabled account or the emergency account".into(),
        ));
    }
    let token = secrets::generate_secret("mdmses");
    let mut tx = st.pool.begin().await?;
    let s = db::start(
        &mut tx,
        st.tenant_id,
        own,
        id,
        &secrets::hash_secret(&token),
        Utc::now() + Duration::minutes(minutes),
    )
    .await?
    .ok_or_else(|| ApiError::Conflict("the account changed just now; try again".into()))?;
    // Checked on the session made, so a change of the account at the same time can't slip past; an
    // error leaves the transaction, and with it the session, undone.
    may_use(
        &me.role,
        me.device_groups.as_deref(),
        &s.role,
        s.device_group_ids.as_deref(),
    )?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor(),
        "admin.impersonate_start",
        &format!("user:{id}"),
        json!({"username": u.username, "role": s.role, "session": s.id,
               "expires_at": s.expires_at, "reason": reason}),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(ImpersonationSession {
            token,
            username: u.username,
            role: s.role,
            expires_at: s.expires_at,
        }),
    ))
}

/// Return to your own account: ends the session with the other account's rights.
pub async fn end(State(st): State<AppState>) -> ApiResult<StatusCode> {
    let (sid, who) = PRINCIPAL
        .try_with(|p| (p.session_id, p.impersonating.clone()))
        .unwrap_or_default();
    let (Some(sid), Some(who)) = (sid, who) else {
        return Err(ApiError::Conflict(
            "you are using your own account already".into(),
        ));
    };
    let mut tx = st.pool.begin().await?;
    db::end(&mut tx, st.tenant_id, sid).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor(),
        "admin.impersonate_end",
        &format!("user:{}", who.user_id),
        json!({"username": who.username, "session": sid}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What lets an Admin use every account below Owner and Admin, custom roles included (they hold
    /// only what `rbac::assignable` allows): nothing is gained by it.
    #[test]
    fn an_admin_holds_what_lesser_roles_hold() {
        for r in Role::ALL.into_iter().filter(|r| *r != Role::Owner) {
            for p in r.permissions() {
                assert!(
                    Role::Admin.grants(p),
                    "{} has {p}, Admin doesn't",
                    r.as_str()
                );
            }
        }
    }

    #[test]
    fn who_may_use_whom() {
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let ok = |mine: CallerRole, scope: Option<&[Uuid]>, role: &str, groups: Option<&[Uuid]>| {
            may_use(&mine, scope, role, groups).is_ok()
        };
        for r in Role::ALL {
            assert!(ok(Role::Owner.into(), None, r.as_str(), None));
            let below = !matches!(r, Role::Owner | Role::Admin);
            assert_eq!(ok(Role::Admin.into(), None, r.as_str(), None), below);
            assert!(!ok(Role::Helpdesk.into(), None, r.as_str(), None));
        }
        assert!(ok(Role::Admin.into(), None, "custom:x", None));
        let custom = CallerRole::Custom {
            key: "custom:x".into(),
            name: "X".into(),
            permissions: vec!["user.impersonate".into()],
        };
        assert!(!ok(custom, None, "read_only", None));
        assert!(ok(
            Role::Admin.into(),
            Some(&[a, b]),
            "helpdesk",
            Some(&[b])
        ));
        assert!(!ok(
            Role::Admin.into(),
            Some(&[a]),
            "helpdesk",
            Some(&[a, b])
        ));
        assert!(!ok(Role::Owner.into(), Some(&[a]), "helpdesk", None));
    }
}
