// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Custom roles and the permission catalogue: `/api/v1/roles`, `/api/v1/permissions`
//! (docs/design/role-based-access-control-for-admins.md, "Build spec: custom roles"). Owners only
//! (`role.manage`). What a custom role may hold is decided by `rbac::assignable`, when it is stored
//! and again whenever it is used.

use crate::rbac::{actor, assignable, CallerRole, Role};
use crate::role_approval::{gate, mixed_up, Answer, Op, Outcome, RoleHeld, Run};
use crate::AppState;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use mdm_db::{audit, custom_roles};
use mdm_http::{check_len, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

/// Every permission with its area and plain words, in the order the console shows them.
/// `catalogue_is_complete` fails when a route or a role uses one that isn't here.
pub const PERMISSIONS: &[(&str, &str, &str)] = &[
    (
        "device.view",
        "Devices",
        "See devices, inventory and compliance",
    ),
    (
        "device.command",
        "Devices",
        "Send commands, rename, move and quarantine devices",
    ),
    ("device.wipe", "Devices", "Wipe and unenroll devices"),
    (
        "device.replace",
        "Devices",
        "Replace a device with new hardware",
    ),
    (
        "device.locate",
        "Devices",
        "See where devices are and ask them for their location",
    ),
    (
        "device.lost_mode",
        "Devices",
        "Put devices in lost mode and take them out",
    ),
    (
        "location.manage",
        "Devices",
        "Create, change and delete location sites",
    ),
    (
        "ransomware.view",
        "Devices",
        "See ransomware incidents, with file names",
    ),
    (
        "ransomware.manage",
        "Devices",
        "Resolve ransomware incidents, release programs and cut devices off the network",
    ),
    (
        "device.offline_code",
        "Devices",
        "Create offline unlock codes",
    ),
    (
        "device.admin_access",
        "Devices",
        "Grant, deny and revoke temporary admin rights",
    ),
    (
        "device.password_reset",
        "Devices",
        "Reset local account passwords and phone passcodes",
    ),
    (
        "device.reconnect",
        "Devices",
        "Let a device with an ended certificate back into its record",
    ),
    (
        "device.setup",
        "Devices",
        "Approve installing packages that settings need",
    ),
    (
        "secret.view_admin_password",
        "Device secrets",
        "View managed administrator passwords",
    ),
    (
        "secret.view_recovery_key",
        "Device secrets",
        "View disk recovery keys (needs the administrator password permission too)",
    ),
    (
        "secret.view_breakglass",
        "Device secrets",
        "View break-glass codes (needs the administrator password permission too)",
    ),
    ("group.view", "Device groups", "See device groups"),
    (
        "group.edit",
        "Device groups",
        "Create, change and delete device groups",
    ),
    (
        "group.assign",
        "Device groups",
        "Assign policies to device groups",
    ),
    ("policy.view", "Policies", "See policies"),
    ("policy.edit", "Policies", "Create policies and edit drafts"),
    ("policy.publish", "Policies", "Publish policies"),
    (
        "app.view",
        "Apps and updates",
        "See apps, feeds and updates",
    ),
    (
        "app.upload",
        "Apps and updates",
        "Upload apps and edit their details",
    ),
    (
        "app.feed.manage",
        "Apps and updates",
        "Manage feeds, tracked apps and approval rules",
    ),
    (
        "app.update.approve",
        "Apps and updates",
        "Approve app, Windows and driver updates",
    ),
    (
        "content.upload",
        "Apps and updates",
        "Upload files to the content store",
    ),
    (
        "agent_release.upload",
        "Apps and updates",
        "Upload agent releases",
    ),
    (
        "agent_update.manage",
        "Apps and updates",
        "Manage the agent rollout",
    ),
    (
        "app_control.view",
        "App control",
        "See app lists, events and requests",
    ),
    (
        "app_control.manage",
        "App control",
        "Edit and publish app lists",
    ),
    (
        "app_control.train",
        "App control",
        "Train or suspend app control on a device",
    ),
    (
        "app_control.exception",
        "App control",
        "Approve and deny requests for blocked apps",
    ),
    (
        "usb.view",
        "USB control",
        "See USB devices plugged in, blocks and requests",
    ),
    (
        "usb.manage",
        "USB control",
        "Allow USB devices, suspend USB blocking and decide requests",
    ),
    ("script.view", "Scripts", "See scripts and their runs"),
    ("script.view_output", "Scripts", "Read what scripts wrote"),
    ("script.edit", "Scripts", "Write scripts"),
    ("script.run", "Scripts", "Run approved scripts"),
    ("script.run_adhoc", "Scripts", "Run any command on devices"),
    ("script.approve", "Scripts", "Approve scripts"),
    (
        "enrollment.view",
        "Enrollment and network boot",
        "See enrollment tokens",
    ),
    (
        "enrollment.create",
        "Enrollment and network boot",
        "Create and revoke enrollment tokens",
    ),
    (
        "boot.view",
        "Enrollment and network boot",
        "See network boot",
    ),
    (
        "boot.manage",
        "Enrollment and network boot",
        "Manage boot images, profiles and hardware",
    ),
    (
        "boot.approve",
        "Enrollment and network boot",
        "Approve network installs and reinstalls (erases disks)",
    ),
    ("user.view", "Device users", "See device users"),
    (
        "user.manage",
        "Device users",
        "Create, change and assign device users",
    ),
    (
        "end_user.factors.manage",
        "Device users",
        "Reset sign-in factors and assign hardware tokens",
    ),
    (
        "end_user.tokens.import",
        "Device users",
        "Import hardware tokens",
    ),
    ("user_sync.view", "Device users", "See settings sync"),
    (
        "user_sync.manage",
        "Device users",
        "Manage people's settings sync",
    ),
    (
        "user_sync.manage_apps",
        "Device users",
        "Manage settings sync app definitions",
    ),
    (
        "sso.apps.view",
        "Single sign-on for web apps",
        "See web apps and their sign-ins",
    ),
    (
        "sso.apps.manage",
        "Single sign-on for web apps",
        "Register and change web apps and who may use them",
    ),
    (
        "sso.sessions.manage",
        "Single sign-on for web apps",
        "Sign people out of web apps",
    ),
    ("setting.view", "Server", "See server settings"),
    ("setting.edit", "Server", "Change server settings"),
    ("site.view", "Server", "See sites and edges"),
    ("site.manage", "Server", "Manage sites and edges"),
    ("key.view", "Server", "See signing keys and certificates"),
    ("audit.view", "Server", "Read the audit log"),
    (
        "setting.edit_security",
        "Owner only",
        "Change security settings and run backups",
    ),
    (
        "key.manage",
        "Owner only",
        "Manage signing keys and certificates",
    ),
    ("server.update", "Owner only", "Update the server"),
    (
        "token.manage",
        "Owner only",
        "Manage console accounts, API tokens and single sign-on",
    ),
    ("role.manage", "Owner only", "Manage roles"),
    (
        "user.break_glass",
        "Owner only",
        "Manage the emergency account",
    ),
    (
        "user.impersonate",
        "Owner and Admin only",
        "Sign in as another console account",
    ),
    (
        "policy.app_elevation",
        "Owner and Admin only",
        "Let chosen apps start as administrator without asking",
    ),
];

fn built_in_name(r: Role) -> &'static str {
    match r {
        Role::Owner => "Owner",
        Role::Admin => "Admin",
        Role::PolicyAuthor => "Policy author",
        Role::AppManager => "App manager",
        Role::Helpdesk => "Helpdesk",
        Role::Auditor => "Auditor",
        Role::ReadOnly => "Read-only",
    }
}

/// The built-in role a person means by "Help desk", "policy-author" or "Read only": letters and
/// digits only, case ignored.
pub fn built_in_named(name: &str) -> Option<Role> {
    let plain = |x: &str| -> String {
        x.chars()
            .filter(char::is_ascii_alphanumeric)
            .collect::<String>()
            .to_ascii_lowercase()
    };
    Role::ALL
        .into_iter()
        .find(|x| plain(x.as_str()) == plain(name))
}

/// The role a stored value stands for, when a request is authenticated. Read from the database
/// each time, so a changed role counts at once, for API tokens too. A value that is neither a
/// built-in role nor a custom role that still exists refuses the caller.
pub async fn resolve(st: &AppState, stored: &str) -> ApiResult<CallerRole> {
    if let Some(r) = Role::parse(stored) {
        return Ok(r.into());
    }
    let r = custom_roles::get(&st.pool, st.tenant_id, stored)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    Ok(CallerRole::Custom {
        key: r.key,
        name: r.name,
        permissions: r.permissions,
    })
}

/// Check that `role` can be given to an account, token, mapping or session. A custom role is held
/// until the transaction ends, so it can't be deleted in between.
pub async fn assign<'a>(
    conn: &mut sqlx::PgConnection,
    tenant_id: Uuid,
    role: &'a str,
) -> ApiResult<&'a str> {
    if Role::parse(role).is_some() || custom_roles::hold(conn, tenant_id, role).await? {
        Ok(role)
    } else {
        Err(ApiError::BadRequest(format!("unknown role `{role}`")))
    }
}

/// A built-in role.
#[derive(Serialize)]
pub struct BuiltInRole {
    pub key: &'static str,
    pub name: &'static str,
    /// Always `true`.
    pub built_in: bool,
    pub permissions: &'static [&'static str],
    pub used_by: custom_roles::RoleUse,
}

/// A custom role.
#[derive(Serialize)]
pub struct CustomRoleView {
    #[serde(flatten)]
    pub role: custom_roles::CustomRole,
    /// Always `false`.
    pub built_in: bool,
    pub used_by: custom_roles::RoleUse,
}

/// A role, built-in or custom.
#[derive(Serialize)]
#[serde(untagged)]
pub enum RoleView {
    BuiltIn(BuiltInRole),
    Custom(CustomRoleView),
}

/// A permission in the catalogue.
#[derive(Serialize)]
pub struct PermissionInfo {
    pub permission: &'static str,
    pub area: &'static str,
    pub title: &'static str,
    /// Whether a custom role may hold it.
    pub assignable: bool,
}

fn built_in_json(r: Role, used_by: &custom_roles::RoleUse) -> RoleView {
    RoleView::BuiltIn(BuiltInRole {
        key: r.as_str(),
        name: built_in_name(r),
        built_in: true,
        permissions: r.permissions(),
        used_by: used_by.clone(),
    })
}

fn custom_json(r: &custom_roles::CustomRole, used_by: &custom_roles::RoleUse) -> RoleView {
    RoleView::Custom(CustomRoleView {
        role: r.clone(),
        built_in: false,
        used_by: used_by.clone(),
    })
}

/// Every role, built-in ones first, with its permissions and who holds it.
pub async fn list(State(st): State<AppState>) -> ApiResult<Json<Vec<RoleView>>> {
    let mut conn = st.pool.acquire().await?;
    let mut out = vec![];
    for r in Role::ALL {
        let used = custom_roles::used_by(&mut conn, st.tenant_id, r.as_str()).await?;
        out.push(built_in_json(r, &used));
    }
    for r in custom_roles::list(&mut *conn, st.tenant_id).await? {
        let used = custom_roles::used_by(&mut conn, st.tenant_id, &r.key).await?;
        out.push(custom_json(&r, &used));
    }
    Ok(Json(out))
}

/// What a role is called and what it allows, for `GET /api/v1/me/roles`.
#[derive(Serialize)]
pub struct RoleRights {
    pub key: String,
    /// A custom role's name; the console names built-in roles in the person's language.
    pub name: Option<String>,
    /// `*` = everything (Owner).
    pub permissions: Vec<String>,
}

impl From<CallerRole> for RoleRights {
    fn from(r: CallerRole) -> Self {
        RoleRights {
            key: r.key().to_string(),
            name: r.name().map(str::to_string),
            permissions: r.permissions().into_iter().map(str::to_string).collect(),
        }
    }
}

/// Every role and what it allows, for every signed-in caller: the console's process diagrams name
/// who can do a step the caller can't (docs/design/process-diagrams.md). Never who holds a role;
/// that, descriptions and history stay with `role.manage`.
pub async fn rights(State(st): State<AppState>) -> ApiResult<Json<Vec<RoleRights>>> {
    let custom = custom_roles::list(&st.pool, st.tenant_id).await?;
    Ok(Json(
        Role::ALL
            .into_iter()
            .map(CallerRole::from)
            .chain(custom.into_iter().map(|r| CallerRole::Custom {
                key: r.key,
                name: r.name,
                permissions: r.permissions,
            }))
            .map(RoleRights::from)
            .collect(),
    ))
}

/// One role, by its key.
pub async fn get(State(st): State<AppState>, Path(key): Path<String>) -> ApiResult<Json<RoleView>> {
    let mut conn = st.pool.acquire().await?;
    let used = custom_roles::used_by(&mut conn, st.tenant_id, &key).await?;
    if let Some(r) = Role::parse(&key) {
        return Ok(Json(built_in_json(r, &used)));
    }
    let r = custom_roles::get(&mut *conn, st.tenant_id, &key)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(Json(custom_json(&r, &used)))
}

/// The permission catalogue: what each permission allows, and whether a custom role may hold it.
pub async fn permissions() -> Json<Vec<PermissionInfo>> {
    Json(
        PERMISSIONS
            .iter()
            .map(|&(p, area, title)| PermissionInfo {
                permission: p,
                area,
                title,
                assignable: assignable(p),
            })
            .collect(),
    )
}

#[derive(Clone, Serialize, Deserialize)]
pub struct NewRole {
    pub(crate) name: String,
    /// `custom:<slug>`; made from the name when left out.
    #[serde(default)]
    pub(crate) key: Option<String>,
    #[serde(default)]
    description: String,
    pub(crate) permissions: Vec<String>,
    /// The role it was copied from, for information only.
    #[serde(default)]
    based_on: Option<String>,
}

fn check_name(raw: &str) -> ApiResult<String> {
    let name = raw.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest("`name` is required".into()));
    }
    check_len("name", Some(name), 100)?;
    if built_in_named(name).is_some() {
        return Err(ApiError::Conflict(format!(
            "`{name}` is the name of a built-in role"
        )));
    }
    if name.to_ascii_lowercase().starts_with("custom:") {
        return Err(ApiError::BadRequest(
            "`name` can't start with `custom:`".into(),
        ));
    }
    Ok(name.to_string())
}

/// The permissions sorted and without repeats, if a custom role may hold every one of them.
fn check_permissions(list: &[String]) -> ApiResult<Vec<String>> {
    if list.is_empty() {
        return Err(ApiError::BadRequest(
            "`permissions` must name at least one permission".into(),
        ));
    }
    for p in list {
        if !PERMISSIONS.iter().any(|(k, _, _)| k == p) {
            return Err(ApiError::BadRequest(format!("unknown permission `{p}`")));
        }
        if !assignable(p) {
            return Err(ApiError::BadRequest(format!(
                "`{p}` is for Owners only and can't be in a custom role"
            )));
        }
    }
    let set: std::collections::BTreeSet<&String> = list.iter().collect();
    Ok(set.into_iter().cloned().collect())
}

fn slug(name: &str) -> String {
    let mut s = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            s.push(c.to_ascii_lowercase());
        } else if !s.is_empty() && !s.ends_with('-') {
            s.push('-');
        }
    }
    s.truncate(40);
    let s = s.trim_end_matches('-');
    if s.is_empty() { "role" } else { s }.to_string()
}

fn valid_key(key: &str) -> bool {
    key.strip_prefix("custom:").is_some_and(|s| {
        (1..=50).contains(&s.len())
            && !s.starts_with('-')
            && !s.ends_with('-')
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

fn taken(e: sqlx::Error) -> ApiError {
    match e {
        sqlx::Error::Database(d) if d.is_unique_violation() => {
            ApiError::Conflict("a role with that name or key exists already".into())
        }
        e => e.into(),
    }
}

/// Make a custom role.
pub async fn create(
    State(st): State<AppState>,
    Json(mut b): Json<NewRole>,
) -> ApiResult<RoleHeld<RoleView>> {
    b.name = check_name(&b.name)?;
    b.description = b.description.trim().to_string();
    b.permissions = check_permissions(&b.permissions)?;
    b.key = Some(match b.key {
        Some(k) if !valid_key(&k) => {
            return Err(ApiError::BadRequest(
                "`key` must be `custom:` and up to 50 of a-z 0-9 -".into(),
            ))
        }
        Some(k) => k,
        None => {
            let mut conn = st.pool.acquire().await?;
            let base = format!("custom:{}", slug(&b.name));
            let mut key = base.clone();
            let mut n = 2;
            // Keys of deleted roles are never used again.
            while custom_roles::key_taken(&mut conn, st.tenant_id, &key).await? {
                key = format!("{base}-{n}");
                n += 1;
            }
            key
        }
    });
    gate(&st, Op::CreateRole(b), None)
        .await?
        .role(StatusCode::CREATED)
}

/// Make a custom role whose key is chosen.
pub(crate) async fn do_create(
    st: &AppState,
    conn: &mut sqlx::PgConnection,
    b: &NewRole,
    run: &Run,
) -> ApiResult<RoleView> {
    let name = check_name(&b.name)?;
    check_len("description", Some(&b.description), 500)?;
    check_len("based_on", b.based_on.as_deref(), 100)?;
    let permissions = check_permissions(&b.permissions)?;
    let Some(key) = b.key.as_deref().filter(|k| valid_key(k)) else {
        return Err(ApiError::BadRequest("`key` is required".into()));
    };
    let r = custom_roles::create(
        &mut *conn,
        st.tenant_id,
        &custom_roles::NewRole {
            key,
            name: &name,
            description: &b.description,
            permissions: &permissions,
            based_on: b.based_on.as_deref(),
        },
        &actor(),
    )
    .await
    .map_err(taken)?;
    audit::append(
        &mut *conn,
        st.tenant_id,
        &actor(),
        "role.create",
        &format!("role:{key}"),
        run.detail(json!({"name": name, "based_on": r.based_on, "permissions": permissions})),
    )
    .await?;
    Ok(custom_json(&r, &Default::default()))
}

#[derive(Clone, Serialize, Deserialize)]
pub struct RolePatch {
    #[serde(default)]
    pub(crate) name: Option<String>,
    #[serde(default)]
    pub(crate) description: Option<String>,
    #[serde(default)]
    pub(crate) permissions: Option<Vec<String>>,
}

impl RolePatch {
    /// Whether the role would differ from `r`.
    pub(crate) fn changes(&self, r: &custom_roles::CustomRole) -> bool {
        self.name.as_ref().is_some_and(|n| *n != r.name)
            || self
                .description
                .as_ref()
                .is_some_and(|d| *d != r.description)
            || self
                .permissions
                .as_ref()
                .is_some_and(|p| *p != r.permissions)
    }
}

fn not_built_in(key: &str) -> ApiResult<()> {
    if Role::parse(key).is_some() {
        return Err(ApiError::Conflict(
            "built-in roles can't be changed or deleted; copy it instead".into(),
        ));
    }
    Ok(())
}

/// Change a custom role. New permissions count at once and end the sessions of everyone holding it.
pub async fn update(
    State(st): State<AppState>,
    Path(key): Path<String>,
    Json(b): Json<RolePatch>,
) -> ApiResult<RoleHeld<RoleView>> {
    not_built_in(&key)?;
    let change = RolePatch {
        name: b.name.as_deref().map(check_name).transpose()?,
        description: b.description.map(|d| d.trim().to_string()),
        permissions: b
            .permissions
            .as_deref()
            .map(check_permissions)
            .transpose()?,
    };
    check_len("description", change.description.as_deref(), 500)?;
    gate(&st, Op::UpdateRole { key, change }, None)
        .await?
        .role(StatusCode::OK)
}

pub(crate) async fn do_update(
    st: &AppState,
    conn: &mut sqlx::PgConnection,
    key: &str,
    b: &RolePatch,
    run: &Run,
) -> ApiResult<RoleView> {
    not_built_in(key)?;
    let old = custom_roles::get_for_update(&mut *conn, st.tenant_id, key)
        .await?
        .ok_or(ApiError::NotFound)?;
    let used = custom_roles::used_by(&mut *conn, st.tenant_id, key).await?;
    if !b.changes(&old) {
        return Ok(custom_json(&old, &used));
    }
    let name = b.name.clone().unwrap_or_else(|| old.name.clone());
    let description = b
        .description
        .clone()
        .unwrap_or_else(|| old.description.clone());
    let permissions = match &b.permissions {
        Some(p) => check_permissions(p)?,
        None => old.permissions.clone(),
    };
    let r = custom_roles::update(
        &mut *conn,
        old.id,
        &name,
        &description,
        &permissions,
        &actor(),
    )
    .await
    .map_err(taken)?;
    let minus = |a: &[String], b: &[String]| -> Vec<String> {
        a.iter().filter(|p| !b.contains(p)).cloned().collect()
    };
    let added = minus(&permissions, &old.permissions);
    let removed = minus(&old.permissions, &permissions);
    let ended = if added.is_empty() && removed.is_empty() {
        0
    } else {
        custom_roles::end_sessions(&mut *conn, st.tenant_id, key).await?
    };
    audit::append(
        &mut *conn,
        st.tenant_id,
        &actor(),
        "role.update",
        &format!("role:{key}"),
        run.detail(
            json!({"name": name, "from_name": old.name, "added": added, "removed": removed,
               "version": r.version, "sessions_ended": ended}),
        ),
    )
    .await?;
    Ok(custom_json(&r, &used))
}

/// Delete a custom role nobody holds.
pub async fn delete(
    State(st): State<AppState>,
    Path(key): Path<String>,
) -> ApiResult<RoleHeld<()>> {
    not_built_in(&key)?;
    match gate(&st, Op::DeleteRole { key }, None).await? {
        Outcome::Done(Answer::RoleDeleted) => {
            Ok(RoleHeld::Done(StatusCode::NO_CONTENT, Box::new(())))
        }
        Outcome::Waiting(r) => Ok(RoleHeld::waiting(r)),
        Outcome::Done(_) => mixed_up(),
    }
}

pub(crate) async fn do_delete(
    st: &AppState,
    conn: &mut sqlx::PgConnection,
    key: &str,
    run: &Run,
) -> ApiResult<()> {
    not_built_in(key)?;
    let r = custom_roles::get_for_update(&mut *conn, st.tenant_id, key)
        .await?
        .ok_or(ApiError::NotFound)?;
    let used = custom_roles::used_by(&mut *conn, st.tenant_id, key).await?;
    if !used.is_empty() {
        let mut who = vec![];
        for (what, names) in [
            ("accounts", &used.accounts),
            ("API tokens", &used.api_tokens),
            ("identity provider groups", &used.idp_groups),
        ] {
            if !names.is_empty() {
                let more = names.len().saturating_sub(20);
                let mut s = names
                    .iter()
                    .take(20)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ");
                if more > 0 {
                    s.push_str(&format!(" and {more} more"));
                }
                who.push(format!("{what}: {s}"));
            }
        }
        return Err(ApiError::Conflict(format!(
            "this role is in use; give them another role first ({})",
            who.join("; ")
        )));
    }
    custom_roles::delete(&mut *conn, r.id, &actor()).await?;
    // Single sign-on sessions opened before the group mapping was changed.
    let ended = custom_roles::end_sessions(&mut *conn, st.tenant_id, key).await?;
    audit::append(
        &mut *conn,
        st.tenant_id,
        &actor(),
        "role.delete",
        &format!("role:{key}"),
        run.detail(json!({"name": r.name, "permissions": r.permissions, "sessions_ended": ended})),
    )
    .await?;
    Ok(())
}

/// Every change of a custom role, newest first (also after it was deleted).
pub async fn history(
    State(st): State<AppState>,
    Path(key): Path<String>,
) -> ApiResult<Json<Vec<custom_roles::RoleVersion>>> {
    let h = custom_roles::history(&st.pool, st.tenant_id, &key).await?;
    if h.is_empty() && Role::parse(&key).is_none() {
        return Err(ApiError::NotFound);
    }
    Ok(Json(h))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn catalogue_is_complete() {
        let known = |p: &str| PERMISSIONS.iter().any(|(k, _, _)| *k == p);
        for r in Role::ALL {
            for p in r.permissions() {
                assert!(*p == "*" || known(p), "{p} is not in PERMISSIONS");
            }
        }
        let doc: Value = serde_json::from_str(crate::OPENAPI_FULL).unwrap();
        for (path, ops) in doc["paths"].as_object().unwrap() {
            for method in ops.as_object().unwrap().keys() {
                let m = method.to_ascii_uppercase().parse().unwrap();
                if let Some(p) = crate::rbac::required(&m, path) {
                    assert!(
                        p == "session" || known(p),
                        "{p} ({path}) is not in PERMISSIONS"
                    );
                }
            }
        }
        let mut names: Vec<_> = PERMISSIONS.iter().map(|(k, _, _)| k).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), PERMISSIONS.len());
        for (p, area, _) in PERMISSIONS {
            assert_eq!(assignable(p), !area.ends_with(" only"), "{p}");
        }
    }

    #[test]
    fn keys_and_names() {
        assert_eq!(slug("Field techs (Asia)"), "field-techs-asia");
        assert_eq!(slug("客服"), "role");
        for n in [
            "Field techs",
            "客服",
            "A very long name that goes on and on, and on and on",
        ] {
            assert!(valid_key(&format!("custom:{}", slug(n))), "{n}");
        }
        for k in ["owner", "custom:", "custom:-a", "custom:A", "custom:a b"] {
            assert!(!valid_key(k), "{k}");
        }
        assert_eq!(built_in_named("Help desk"), Some(Role::Helpdesk));
        assert!(check_name("help-desk").is_err() && check_name("custom:x").is_err());
        assert!(check_permissions(&[]).is_err());
        assert!(check_permissions(&["token.manage".into()]).is_err());
        assert!(check_permissions(&["*".into()]).is_err());
    }
}
