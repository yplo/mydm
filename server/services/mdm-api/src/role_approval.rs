// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! A second admin for changes of roles and accounts (setting `roles.two_admin`, off by default;
//! docs/design/role-based-access-control-for-admins.md, "Build spec: a second admin for roles";
//! security path). Every endpoint that changes a custom role or can give somebody more rights goes
//! through [`gate`]. With the setting on, such a change is tried, rolled back and stored as a
//! request, which a different Owner approves; then it is done exactly as stored, once, by the same
//! functions, in the transaction that closes the request. Taking rights away never waits
//! ([`gives_more`]). A new password, token or client secret is kept only hashed or sealed, and is
//! forgotten when the request is closed.

use crate::accounts::{self, ImportRow, NewAccount, UserPatch};
use crate::answers::Items;
use crate::oidc::OidcPlan;
use crate::rbac::{actor, CallerRole, Role, PRINCIPAL};
use crate::roles::{self, NewRole, RolePatch, RoleView};
use crate::saml::SamlPlan;
use crate::tokens::{self, NewToken};
use crate::{break_glass, oidc, saml, AppState};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use chrono::{Duration, Utc};
use mdm_db::groups::{self, DeviceGroup};
use mdm_db::role_requests::{self as db, NewRoleRequest, RoleRequest};
use mdm_db::settings::{self as reg, Change, Def, Values};
use mdm_db::{api_tokens, audit, custom_roles, users};
use mdm_http::{page_limit, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sqlx::PgConnection;
use uuid::Uuid;

/// The setting.
pub const TWO_ADMIN: &str = "roles.two_admin";

/// One change, with everything it needs except secrets. `{operation, body}` is what a request
/// stores and shows, and what its digest covers.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "operation", content = "body", rename_all = "snake_case")]
pub enum Op {
    CreateRole(NewRole),
    UpdateRole {
        key: String,
        change: RolePatch,
    },
    DeleteRole {
        key: String,
    },
    /// Held: `password_hash`.
    CreateAccount(NewAccount),
    /// Held: `password_hashes`, in the same order.
    ImportAccounts {
        accounts: Vec<NewAccount>,
    },
    UpdateAccount {
        id: Uuid,
        change: UserPatch,
    },
    /// Held: `password_hash` when `password` says a new one is set.
    ResetAccount {
        id: Uuid,
        password: bool,
        disabled: Option<bool>,
    },
    /// Held: `token_hash`.
    CreateToken(NewToken),
    /// Held: `client_secret_enc` when a new one is set.
    ConfigureOidc(Box<OidcPlan>),
    /// Held: `metadata_xml`.
    ConfigureSaml(Box<SamlPlan>),
}

/// How a change runs; the audit entries of what it does say so.
pub enum Run {
    /// No second admin is needed.
    Now,
    /// Tried to see whether it can be done; the caller rolls back.
    Try,
    /// With the emergency account, although two admins are the rule.
    Alone,
    /// Asked for by one admin and approved by the caller.
    Approved { request: Uuid, requested_by: String },
}

impl Run {
    /// The audit detail, with who else took part.
    pub fn detail(&self, mut detail: Value) -> Value {
        match self {
            Run::Now | Run::Try => {}
            Run::Alone => detail["without_second_admin"] = json!(true),
            Run::Approved {
                request,
                requested_by,
            } => {
                detail["request_id"] = json!(request);
                detail["requested_by"] = json!(requested_by);
            }
        }
        detail
    }
}

/// What a change made or left behind.
pub enum Answer {
    Role(Box<RoleView>),
    RoleDeleted,
    Account(Box<users::User>),
    Accounts,
    Token(Box<api_tokens::ApiToken>),
    Oidc(Box<mdm_db::oidc::Provider>),
    Saml(Box<mdm_db::saml::SamlProvider>),
}

/// What became of the call: done, or waiting for a second admin.
pub enum Outcome {
    Done(Answer),
    Waiting(Box<RoleRequest>),
}

/// The caller asked for one kind of change and got another's answer: a bug, never the caller's.
pub fn mixed_up<T>() -> ApiResult<T> {
    Err(ApiError::Internal(anyhow::anyhow!(
        "a change of roles or accounts answered with something else"
    )))
}

impl Outcome {
    pub fn role(self, code: StatusCode) -> ApiResult<RoleHeld<RoleView>> {
        match self {
            Outcome::Done(Answer::Role(r)) => Ok(RoleHeld::Done(code, r)),
            Outcome::Waiting(r) => Ok(RoleHeld::waiting(r)),
            Outcome::Done(_) => mixed_up(),
        }
    }

    pub fn account(self, code: StatusCode) -> ApiResult<RoleHeld<users::User>> {
        match self {
            Outcome::Done(Answer::Account(u)) => Ok(RoleHeld::Done(code, u)),
            Outcome::Waiting(r) => Ok(RoleHeld::waiting(r)),
            Outcome::Done(_) => mixed_up(),
        }
    }
}

/// The answer of a change: the usual one, or `202 {"request": …}` while it waits for a second
/// admin. `RoleHeld<()>` answers without a body once done.
pub enum RoleHeld<T> {
    Done(StatusCode, Box<T>),
    Waiting(Box<RoleWaiting>),
}

/// The `202` answer.
#[derive(Serialize)]
pub struct RoleWaiting {
    pub request: RoleRequest,
    /// A new API token's secret, shown only here; it works once the request is approved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// An import's rows with the first passwords, shown only here; the accounts exist once the
    /// request is approved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rows: Option<Vec<ImportRow>>,
}

impl<T> RoleHeld<T> {
    pub fn waiting(request: Box<RoleRequest>) -> Self {
        RoleHeld::Waiting(Box::new(RoleWaiting {
            request: *request,
            token: None,
            rows: None,
        }))
    }
}

impl<T: Serialize> IntoResponse for RoleHeld<T> {
    fn into_response(self) -> Response {
        match self {
            RoleHeld::Done(StatusCode::NO_CONTENT, _) => StatusCode::NO_CONTENT.into_response(),
            RoleHeld::Done(code, v) => (code, Json(v)).into_response(),
            RoleHeld::Waiting(w) => (StatusCode::ACCEPTED, Json(w)).into_response(),
        }
    }
}

// ---- the changes ----

/// A hash or sealed secret of the request.
fn secret<'a>(held: Option<&'a Value>, name: &str) -> ApiResult<&'a str> {
    held.and_then(|h| h[name].as_str())
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("`{name}` is missing in the request")))
}

/// Do `op` in the caller's transaction, with every check it has without the setting.
async fn perform(
    st: &AppState,
    conn: &mut PgConnection,
    op: &Op,
    held: Option<&Value>,
    run: &Run,
) -> ApiResult<Answer> {
    Ok(match op {
        Op::CreateRole(b) => Answer::Role(Box::new(roles::do_create(st, conn, b, run).await?)),
        Op::UpdateRole { key, change } => Answer::Role(Box::new(
            roles::do_update(st, conn, key, change, run).await?,
        )),
        Op::DeleteRole { key } => {
            roles::do_delete(st, conn, key, run).await?;
            Answer::RoleDeleted
        }
        Op::CreateAccount(a) => {
            let hash = secret(held, "password_hash")?;
            Answer::Account(Box::new(accounts::do_create(st, conn, a, hash, run).await?))
        }
        Op::ImportAccounts { accounts: list } => {
            let hashes: Vec<&str> = held
                .and_then(|h| h["password_hashes"].as_array())
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            if hashes.len() != list.len() {
                return mixed_up();
            }
            accounts::do_import(st, conn, list, &hashes, run).await?;
            Answer::Accounts
        }
        Op::UpdateAccount { id, change } => Answer::Account(Box::new(
            accounts::do_update(st, conn, *id, change, run).await?,
        )),
        Op::ResetAccount {
            id,
            password,
            disabled,
        } => {
            let hash = password
                .then(|| secret(held, "password_hash"))
                .transpose()?;
            Answer::Account(Box::new(
                accounts::do_reset(st, conn, *id, hash, *disabled, run).await?,
            ))
        }
        Op::CreateToken(b) => {
            let hash = secret(held, "token_hash")?;
            Answer::Token(Box::new(tokens::do_create(st, conn, b, hash, run).await?))
        }
        Op::ConfigureOidc(p) => {
            let sealed = p
                .new_client_secret
                .then(|| secret(held, "client_secret_enc"))
                .transpose()?;
            Answer::Oidc(Box::new(
                oidc::do_put_provider(st, conn, p, sealed, run).await?,
            ))
        }
        Op::ConfigureSaml(p) => {
            let xml = secret(held, "metadata_xml")?;
            Answer::Saml(Box::new(
                saml::do_put_provider(st, conn, p, xml, run).await?,
            ))
        }
    })
}

/// What follows once the change is committed.
async fn after(st: &AppState, answer: &Answer) -> ApiResult<()> {
    if let Answer::Saml(p) = answer {
        saml::first_key(st, &p.sp_entity_id).await?;
    }
    Ok(())
}

// ---- what needs a second admin ----

/// What a role allows; nothing for one that doesn't exist (any more).
async fn rights(conn: &mut PgConnection, tenant_id: Uuid, role: &str) -> ApiResult<Vec<String>> {
    if let Some(r) = Role::parse(role) {
        return Ok(r.permissions().iter().map(|p| p.to_string()).collect());
    }
    let r = custom_roles::get(&mut *conn, tenant_id, role).await?;
    Ok(r.map(|r| {
        let role = CallerRole::Custom {
            key: r.key,
            name: r.name,
            permissions: r.permissions,
        };
        role.permissions().into_iter().map(String::from).collect()
    })
    .unwrap_or_default())
}

/// Whether `new` allows something `old` doesn't. `*` is everything.
fn more_rights(old: &[String], new: &[String]) -> bool {
    !old.iter().any(|p| p == "*") && new.iter().any(|p| !old.contains(p))
}

/// Whether `new` reaches a device group `old` doesn't. `None` is every group.
fn wider(old: Option<&[Uuid]>, new: Option<&[Uuid]>) -> bool {
    match (old, new) {
        (None, _) => false,
        (Some(_), None) => true,
        (Some(o), Some(n)) => n.iter().any(|g| !o.contains(g)),
    }
}

/// Whether the caller's own account is `id`.
fn is_me(id: Uuid) -> bool {
    subject().as_deref() == Some(format!("local:{id}").as_str())
}

/// Whether `op` needs a second admin: any change of a custom role, and whatever gives somebody more
/// rights than before or lets one Owner act as another. Taking rights away doesn't. The account is
/// locked until the caller's transaction ends, so the answer still holds when it is changed.
async fn gives_more(conn: &mut PgConnection, tenant_id: Uuid, op: &Op) -> ApiResult<bool> {
    Ok(match op {
        Op::CreateRole(_)
        | Op::DeleteRole { .. }
        | Op::CreateAccount(_)
        | Op::ImportAccounts { .. }
        | Op::CreateToken(_)
        | Op::ConfigureOidc(_)
        | Op::ConfigureSaml(_) => true,
        // Saving a role as it is changes nothing.
        Op::UpdateRole { key, change } => custom_roles::get_for_update(conn, tenant_id, key)
            .await?
            .is_none_or(|r| change.changes(&r)),
        Op::UpdateAccount { id, change } => {
            let Some(u) = users::lock(conn, tenant_id, *id).await? else {
                return Ok(false);
            };
            let scope = match &change.device_group_ids {
                Some(s) => s.as_deref(),
                None => u.device_group_ids.as_deref(),
            };
            let more = match &change.role {
                Some(r) if *r != u.role => {
                    let old = rights(conn, tenant_id, &u.role).await?;
                    more_rights(&old, &rights(conn, tenant_id, r).await?)
                }
                _ => false,
            };
            more || wider(u.device_group_ids.as_deref(), scope)
        }
        Op::ResetAccount {
            id,
            password,
            disabled,
        } => {
            let Some(u) = users::lock(conn, tenant_id, *id).await? else {
                return Ok(false);
            };
            // With another Owner's new password one person could approve their own requests.
            let owner = u.role == Role::Owner.as_str();
            (*password && owner && !is_me(*id))
                || (*disabled == Some(false) && u.disabled_at.is_some())
        }
    })
}

/// What the emergency account may do at once: bring back a way to sign in. Custom roles, API tokens
/// and lists of accounts can wait for a normal account.
fn repairs_sign_in(op: &Op) -> bool {
    matches!(
        op,
        Op::CreateAccount(_)
            | Op::UpdateAccount { .. }
            | Op::ResetAccount { .. }
            | Op::ConfigureOidc(_)
            | Op::ConfigureSaml(_)
    )
}

// ---- in words ----

struct Seen {
    target: String,
    /// The roles, account or provider the change depends on, as they are now.
    state: Value,
    summary: Value,
}

#[derive(Default)]
struct Words(Vec<Value>);

impl Words {
    fn add(&mut self, name: &str, value: impl Into<Value>) {
        self.0.push(json!({"name": name, "value": value.into()}));
    }
    /// Leaves an empty list out.
    fn list(&mut self, name: &str, value: Vec<String>) {
        if !value.is_empty() {
            self.add(name, value);
        }
    }
    /// Device groups by name; `null` = all of them.
    fn scope(&mut self, name: &str, ids: Option<&[Uuid]>, groups: &[DeviceGroup]) {
        let names = ids.map(|ids| {
            ids.iter()
                .map(|id| {
                    groups
                        .iter()
                        .find(|g| g.id == *id)
                        .map_or_else(|| id.to_string(), |g| g.name.clone())
                })
                .collect::<Vec<_>>()
        });
        self.add(name, json!(names));
    }
}

/// Roles a change gives to somebody: held until the transaction ends, so neither they nor their
/// permissions change between the check and the change.
#[derive(Default)]
struct Given {
    versions: Map<String, Value>,
}

impl Given {
    /// The role as people read it, its version noted. A custom role's permissions go into `words`.
    async fn role(
        &mut self,
        conn: &mut PgConnection,
        tenant_id: Uuid,
        role: &str,
        words: Option<&mut Words>,
    ) -> ApiResult<String> {
        if Role::parse(role).is_some() {
            return Ok(role.to_string());
        }
        custom_roles::hold(conn, tenant_id, role).await?;
        let Some(r) = custom_roles::get(&mut *conn, tenant_id, role).await? else {
            return Err(ApiError::BadRequest(format!("unknown role `{role}`")));
        };
        self.versions.insert(r.key.clone(), json!(r.version));
        if let Some(w) = words {
            w.list("role_permissions", r.permissions.clone());
        }
        Ok(format!("{} ({})", r.name, r.key))
    }

    /// `group: role` for every mapping of an identity provider.
    async fn mappings(
        &mut self,
        conn: &mut PgConnection,
        tenant_id: Uuid,
        list: &[Value],
    ) -> ApiResult<Vec<String>> {
        let mut out = vec![];
        for m in list {
            let role = m["role"].as_str().unwrap_or_default();
            let role = self.role(conn, tenant_id, role, None).await?;
            let group = m["group"].as_str().unwrap_or_default();
            let scoped = m["device_group_ids"].as_array().map_or(0, Vec::len);
            out.push(if scoped > 0 {
                format!("{group}: {role} [{scoped}]")
            } else {
                format!("{group}: {role}")
            });
        }
        Ok(out)
    }
}

/// What `op` does, to what, and the state it depends on, which stays locked.
async fn describe(
    st: &AppState,
    conn: &mut PgConnection,
    op: &Op,
    groups: &[DeviceGroup],
) -> ApiResult<Seen> {
    let tenant = st.tenant_id;
    let mut w = Words::default();
    let mut given = Given::default();
    let (target, on) = match op {
        Op::CreateRole(b) => {
            w.add("name", b.name.clone());
            w.list("permissions", b.permissions.clone());
            (
                format!("role:{}", b.key.as_deref().unwrap_or_default()),
                Value::Null,
            )
        }
        Op::UpdateRole { key, change } => {
            let r = custom_roles::get_for_update(conn, tenant, key)
                .await?
                .ok_or(ApiError::NotFound)?;
            w.add("name", r.name.clone());
            if let Some(n) = change.name.as_ref().filter(|n| **n != r.name) {
                w.add("new_name", n.clone());
            }
            if let Some(d) = change.description.as_ref().filter(|d| **d != r.description) {
                w.add("description", d.clone());
            }
            if let Some(p) = &change.permissions {
                let minus = |a: &[String], b: &[String]| -> Vec<String> {
                    a.iter().filter(|x| !b.contains(x)).cloned().collect()
                };
                w.list("added", minus(p, &r.permissions));
                w.list("removed", minus(&r.permissions, p));
            }
            let used = custom_roles::used_by(conn, tenant, key).await?;
            w.list(
                "held_by",
                [used.accounts, used.api_tokens, used.idp_groups].concat(),
            );
            (format!("role:{key}"), json!(r.version))
        }
        Op::DeleteRole { key } => {
            let r = custom_roles::get_for_update(conn, tenant, key)
                .await?
                .ok_or(ApiError::NotFound)?;
            w.add("name", r.name.clone());
            w.list("permissions", r.permissions.clone());
            (format!("role:{key}"), json!(r.version))
        }
        Op::CreateAccount(a) => {
            w.add("username", a.username.clone());
            let role = given.role(conn, tenant, &a.role, Some(&mut w)).await?;
            w.add("role", role);
            w.scope("device_groups", a.device_group_ids.as_deref(), groups);
            (format!("user:{}", a.username), Value::Null)
        }
        Op::ImportAccounts { accounts } => {
            let mut lines = vec![];
            for a in accounts {
                let role = given.role(conn, tenant, &a.role, None).await?;
                lines.push(format!("{}: {role}", a.username));
            }
            w.list("accounts", lines);
            ("users".to_string(), Value::Null)
        }
        Op::UpdateAccount { id, change } => {
            let u = users::lock(conn, tenant, *id)
                .await?
                .ok_or(ApiError::NotFound)?;
            w.add("username", u.username.clone());
            w.add("role_before", u.role.clone());
            let role = change.role.as_deref().unwrap_or(&u.role);
            let role = given.role(conn, tenant, role, Some(&mut w)).await?;
            w.add("role", role);
            if let Some(new) = &change.device_group_ids {
                w.scope(
                    "device_groups_before",
                    u.device_group_ids.as_deref(),
                    groups,
                );
                w.scope("device_groups", new.as_deref(), groups);
            }
            if let Some(d) = change.display.as_ref().filter(|d| **d != u.display) {
                w.add("display", d.clone());
            }
            if let Some(k) = change
                .require_phishing_resistant
                .filter(|k| *k != u.require_phishing_resistant)
            {
                w.add("require_phishing_resistant", k);
            }
            (format!("user:{id}"), account_state(&u))
        }
        Op::ResetAccount {
            id,
            password,
            disabled,
        } => {
            let u = users::lock(conn, tenant, *id)
                .await?
                .ok_or(ApiError::NotFound)?;
            w.add("username", u.username.clone());
            let role = given.role(conn, tenant, &u.role, Some(&mut w)).await?;
            w.add("role", role);
            if *password {
                w.add("new_password", true);
            }
            if let Some(d) = disabled {
                w.add("enabled", !d);
            }
            (format!("user:{id}"), account_state(&u))
        }
        Op::CreateToken(b) => {
            w.add("name", b.name.clone());
            let role = given.role(conn, tenant, &b.role, Some(&mut w)).await?;
            w.add("role", role);
            w.scope("device_groups", b.device_group_ids.as_deref(), groups);
            w.add("lifetime_days", json!(b.ttl_days));
            (format!("api_token:{}", b.name), Value::Null)
        }
        Op::ConfigureOidc(p) => {
            w.add("issuer", p.issuer.clone());
            w.add("client_id", p.client_id.clone());
            w.add("callback", p.redirect_uri.clone());
            w.add("groups_claim", p.groups_claim.clone());
            w.add("roles_claim", p.roles_claim.clone());
            w.add("subject_mode", p.subject_mode.clone());
            w.add("groups_from", p.graph_base_url.clone());
            w.add("client_auth", p.client_auth.clone());
            if let Some(k) = &p.client_key {
                w.add("client_key", k.clone());
            }
            if p.new_client_secret {
                w.add("new_client_secret", true);
            }
            let maps = given.mappings(conn, tenant, &p.role_mappings).await?;
            w.list("mappings", maps);
            ("oidc".to_string(), provider_state(conn, tenant).await?)
        }
        Op::ConfigureSaml(p) => {
            w.add("issuer", p.idp_entity_id.clone());
            w.add("sign_in_address", p.sso_url.clone());
            if let Some(u) = &p.metadata_url {
                w.add("metadata_address", u.clone());
            }
            w.add("callback", p.acs_url.clone());
            w.add("groups_claim", p.groups_attribute.clone());
            w.add("roles_claim", p.roles_attribute.clone());
            w.add("subject_mode", p.subject_mode.clone());
            w.add("assertion_encryption", p.assertion_encryption.clone());
            let certs = p.idp_certs.as_array().into_iter().flatten();
            w.list(
                "certificates",
                certs
                    .filter_map(|c| c["sha256"].as_str().map(String::from))
                    .collect(),
            );
            let maps = given.mappings(conn, tenant, &p.role_mappings).await?;
            w.list("mappings", maps);
            ("saml".to_string(), provider_state(conn, tenant).await?)
        }
    };
    Ok(Seen {
        target,
        state: json!({"on": on, "roles": given.versions}),
        summary: Value::Array(w.0),
    })
}

/// What an account may do now.
fn account_state(u: &users::User) -> Value {
    json!({"username": u.username, "role": u.role, "device_group_ids": u.device_group_ids,
        "disabled": u.disabled_at.is_some()})
}

/// The single sign-on configuration now; the daily metadata refresh doesn't count as a change.
async fn provider_state(conn: &mut PgConnection, tenant_id: Uuid) -> ApiResult<Value> {
    Ok(json!(mdm_db::oidc::stamp(conn, tenant_id).await?))
}

// ---- the gate ----

fn subject() -> Option<String> {
    PRINCIPAL.try_with(|p| p.subject.clone()).ok().flatten()
}

/// `{operation, body}` as stored.
fn stored(op: &Op) -> ApiResult<Value> {
    serde_json::to_value(op).map_err(|e| ApiError::Internal(e.into()))
}

fn sha256(v: &Value) -> ApiResult<String> {
    let bytes = mdm_core::canonical::to_canonical(v)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("{e}")))?;
    Ok(mdm_core::secrets::sha256_hex(&bytes))
}

/// What an approval names: the change and, by hash, what the request holds beside it.
fn digest(what: &Value, held: Option<&Value>) -> ApiResult<String> {
    sha256(
        &json!({"operation": what["operation"], "body": what["body"],
        "held_sha256": held.map(sha256).transpose()?}),
    )
}

/// The person asking, for a request's row.
struct Asker {
    actor: String,
    subject: Option<String>,
}

impl Asker {
    fn me() -> Self {
        Asker {
            actor: actor(),
            subject: subject(),
        }
    }
}

/// A change on its way into a row; `what` is `{operation, body}`.
struct Asked<'a> {
    what: &'a Value,
    held: Option<&'a Value>,
    digest: &'a str,
    seen: &'a Seen,
    me: &'a Asker,
}

impl Asked<'_> {
    async fn store(
        &self,
        conn: &mut PgConnection,
        tenant_id: Uuid,
        hours: i64,
        emergency: bool,
    ) -> ApiResult<Option<RoleRequest>> {
        let Some(operation) = self.what["operation"].as_str() else {
            return mixed_up();
        };
        let r = NewRoleRequest {
            operation,
            target: &self.seen.target,
            body: &self.what["body"],
            held: self.held,
            digest: self.digest,
            state: &self.seen.state,
            summary: &self.seen.summary,
            requested_by: &self.me.actor,
            requested_subject: self.me.subject.as_deref(),
            expires_at: Utc::now() + Duration::hours(hours),
            emergency,
        };
        Ok(db::create(conn, tenant_id, &r).await?)
    }
}

/// Make a change, or with `roles.two_admin` on store it for a second admin. `held` is what the
/// request keeps beside it: hashes and sealed secrets, never one in the clear.
pub async fn gate(st: &AppState, op: Op, held: Option<Value>) -> ApiResult<Outcome> {
    // Read from the database, not the cache: a setting turned on a moment ago counts.
    let v = reg::load(&st.pool, st.tenant_id).await?;
    let on = v.bool(TWO_ADMIN);
    let mut tx = st.pool.begin().await?;
    if !on || !gives_more(&mut tx, st.tenant_id, &op).await? {
        let answer = Box::pin(perform(st, &mut tx, &op, held.as_ref(), &Run::Now)).await?;
        tx.commit().await?;
        after(st, &answer).await?;
        return Ok(Outcome::Done(answer));
    }
    // What follows reads through the pool, never while a transaction holds one of its connections.
    tx.rollback().await?;
    let groups = groups::list(&st.pool, st.tenant_id).await?;
    let what = stored(&op)?;
    let digest = digest(&what, held.as_ref())?;
    let me = Asker::me();
    if break_glass::is_caller(st).await? {
        return emergency(st, &op, &what, held.as_ref(), &digest, &me, &groups).await;
    }

    // A request names a person, so that its approver can be known to be another one.
    break_glass::normal_account(st).await?;
    if db::approvers(&st.pool, st.tenant_id, me.subject.as_deref()).await? == 0 {
        return Err(ApiError::Conflict(
            "no other Owner can approve this: turn off \"Two-admin approval of roles and \
             accounts\" under Settings, which you can do alone while you are the only Owner, and \
             add a second Owner account"
                .into(),
        ));
    }
    expire(st).await?;
    let mut tx = st.pool.begin().await?;
    let seen = describe(st, &mut tx, &op, &groups).await?;
    let same = held.is_some().then_some((
        what["operation"].as_str().unwrap_or_default(),
        seen.target.as_str(),
    ));
    if let Some(r) = db::waiting(&mut tx, st.tenant_id, &digest, same).await? {
        if r.digest == digest {
            return Ok(Outcome::Waiting(Box::new(r)));
        }
        return Err(ApiError::Conflict(format!(
            "a request for this waits already ({}): withdraw it before you ask again",
            r.id
        )));
    }
    // What can't be done now is refused now, not after somebody approved it.
    Box::pin(perform(st, &mut tx, &op, held.as_ref(), &Run::Try)).await?;
    tx.rollback().await?;

    let asked = Asked {
        what: &what,
        held: held.as_ref(),
        digest: &digest,
        seen: &seen,
        me: &me,
    };
    let mut tx = st.pool.begin().await?;
    let hours = v.int("roles.request_hours");
    let Some(r) = asked.store(&mut tx, st.tenant_id, hours, false).await? else {
        // Asked for by someone else in the same moment.
        let r = db::waiting(&mut tx, st.tenant_id, &digest, None).await?;
        return r
            .map(|r| Outcome::Waiting(Box::new(r)))
            .ok_or_else(|| ApiError::Conflict("this change was just decided: look again".into()));
    };
    audit::append(
        &mut tx,
        st.tenant_id,
        &me.actor,
        "role_request.create",
        &format!("role_request:{}", r.id),
        json!({"operation": r.operation, "target": r.target, "digest": r.digest}),
    )
    .await?;
    tx.commit().await?;
    Ok(Outcome::Waiting(Box::new(r)))
}

/// Done at once with the emergency account, with a row that says so.
async fn emergency(
    st: &AppState,
    op: &Op,
    what: &Value,
    held: Option<&Value>,
    digest: &str,
    me: &Asker,
    groups: &[DeviceGroup],
) -> ApiResult<Outcome> {
    if !repairs_sign_in(op) {
        return Err(ApiError::Forbidden {
            code: "break_glass",
            message:
                "the emergency account repairs accounts and single sign-on only: use a normal \
                      account and a second admin for this",
        });
    }
    let mut tx = st.pool.begin().await?;
    let seen = describe(st, &mut tx, op, groups).await?;
    let answer = Box::pin(perform(st, &mut tx, op, held, &Run::Alone)).await?;
    let asked = Asked {
        what,
        held: None,
        digest,
        seen: &seen,
        me,
    };
    let Some(r) = asked.store(&mut tx, st.tenant_id, 0, true).await? else {
        return mixed_up();
    };
    audit::append(
        &mut tx,
        st.tenant_id,
        &me.actor,
        "role_request.emergency",
        &format!("role_request:{}", r.id),
        json!({"operation": r.operation, "target": r.target, "digest": r.digest,
            "without_second_admin": true}),
    )
    .await?;
    tx.commit().await?;
    after(st, &answer).await?;
    Ok(Outcome::Done(answer))
}

/// While two admins are the rule, one of them can't make the emergency account or learn its new
/// password: with it they could make the second Owner themselves.
pub async fn refuse_emergency_password(st: &AppState) -> ApiResult<()> {
    if reg::load(&st.pool, st.tenant_id).await?.bool(TWO_ADMIN) {
        return Err(ApiError::Conflict(
            "turn off \"Two-admin approval of roles and accounts\" under Settings first, which \
             another Owner approves: with the emergency account one person could do without them"
                .into(),
        ));
    }
    Ok(())
}

// ---- requests ----

#[derive(Deserialize)]
pub struct RequestsQuery {
    #[serde(default)]
    open: bool,
    limit: Option<i64>,
}

/// Changes of roles and accounts that wait for a second admin (`open=true`), or all of them, newest
/// first, with those the emergency account made at once.
pub async fn requests(
    State(st): State<AppState>,
    Query(q): Query<RequestsQuery>,
) -> ApiResult<Json<Items<RoleRequest>>> {
    let items = db::list(&st.pool, st.tenant_id, q.open, page_limit(q.limit)).await?;
    Ok(Json(Items { items }))
}

/// The request, locked, if it still waits.
async fn open_request(conn: &mut PgConnection, st: &AppState, id: Uuid) -> ApiResult<RoleRequest> {
    let r = db::for_update(conn, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if r.status != "pending" {
        return Err(ApiError::Conflict(format!("the request is {}", r.status)));
    }
    Ok(r)
}

/// Whether the caller asked for it: the same account, or the same name in the audit log (one
/// person's local account and single sign-on are often called alike).
fn is_mine(r: &RoleRequest) -> bool {
    let me = subject();
    r.requested_by == actor() || (me.is_some() && me == r.requested_subject)
}

/// Whether the person who asked is still an Owner, as far as a local account says.
async fn asker_is_owner(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    r: &RoleRequest,
) -> ApiResult<bool> {
    let id = r
        .requested_subject
        .as_deref()
        .and_then(|s| s.strip_prefix("local:")?.parse::<Uuid>().ok());
    Ok(match id {
        Some(id) => users::lock(conn, tenant_id, id)
            .await?
            .is_some_and(|u| u.role == Role::Owner.as_str() && u.disabled_at.is_none()),
        None => true,
    })
}

#[derive(Deserialize)]
pub struct RoleApproval {
    /// The request's `digest` as the approver saw it.
    digest: String,
}

/// Approve a change another admin asked for: it is made now, exactly as stored, or, when it can't
/// be made any more, the request is closed and nothing changes.
pub async fn approve(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<RoleApproval>,
) -> ApiResult<Json<RoleRequest>> {
    // A person with their own, normal account: a token could be the requester's.
    break_glass::normal_account(&st).await?;
    let groups = groups::list(&st.pool, st.tenant_id).await?;
    let mut tx = st.pool.begin().await?;
    let r = open_request(&mut tx, &st, id).await?;
    if is_mine(&r) {
        return Err(ApiError::Forbidden {
            code: "second_admin_required",
            message: "a different Owner must approve what you asked for",
        });
    }
    if b.digest != r.digest {
        return Err(ApiError::Conflict(
            "this is not the request you looked at: reload and look again".into(),
        ));
    }
    let what = json!({"operation": r.operation, "body": r.body});
    if digest(&what, r.held.as_ref())? != r.digest {
        return Err(ApiError::Internal(anyhow::anyhow!(
            "role request {id}: what is stored doesn't match its digest"
        )));
    }
    let op: Op = serde_json::from_value(what).map_err(|e| ApiError::Internal(e.into()))?;
    let run = Run::Approved {
        request: id,
        requested_by: r.requested_by.clone(),
    };
    if !asker_is_owner(&mut tx, st.tenant_id, &r).await? {
        drop(tx);
        return stale(&st, &r, "whoever asked for it is no longer an Owner").await;
    }
    let done = match describe(&st, &mut tx, &op, &groups).await {
        Ok(now) if now.state != r.state => {
            drop(tx);
            let why = "the role, account or sign-on it is about changed since it was asked for";
            return stale(&st, &r, why).await;
        }
        Ok(_) => Box::pin(perform(&st, &mut tx, &op, r.held.as_ref(), &run)).await,
        Err(e) => Err(e),
    };
    let answer = match done {
        Ok(a) => a,
        // Refused by the same checks as without the setting: it can't be approved later either.
        Err(
            e @ (ApiError::BadRequest(_)
            | ApiError::Conflict(_)
            | ApiError::NotFound
            | ApiError::Forbidden { .. }),
        ) => {
            drop(tx);
            close(&st, &r, "failed", &e.to_string()).await?;
            return Err(ApiError::Conflict(format!(
                "it can't be done: {e}; the request is closed"
            )));
        }
        // The server's own trouble: the request stays open.
        Err(e) => return Err(e),
    };
    let me = actor();
    db::decide(&mut tx, st.tenant_id, id, "done", &me, None).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "role_request.approve",
        &format!("role_request:{id}"),
        json!({"operation": r.operation, "target": r.target, "digest": r.digest,
            "requested_by": r.requested_by}),
    )
    .await?;
    let r = db::for_update(&mut tx, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    tx.commit().await?;
    after(&st, &answer).await?;
    Ok(Json(r))
}

async fn stale<T>(st: &AppState, r: &RoleRequest, why: &str) -> ApiResult<T> {
    close(st, r, "stale", why).await?;
    Err(ApiError::Conflict(format!(
        "{why}; the request is closed, ask again"
    )))
}

/// Close a request that can't be done, in its own transaction.
async fn close(st: &AppState, r: &RoleRequest, status: &str, why: &str) -> ApiResult<()> {
    let me = actor();
    let mut tx = st.pool.begin().await?;
    if db::decide(&mut tx, st.tenant_id, r.id, status, &me, Some(why)).await? {
        audit::append(
            &mut tx,
            st.tenant_id,
            &me,
            &format!("role_request.{status}"),
            &format!("role_request:{}", r.id),
            json!({"operation": r.operation, "target": r.target, "reason": why,
                "requested_by": r.requested_by}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Deny a change another admin asked for, or withdraw one's own.
pub async fn deny(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<StatusCode> {
    let me = actor();
    let mut tx = st.pool.begin().await?;
    let r = open_request(&mut tx, &st, id).await?;
    let status = if is_mine(&r) { "withdrawn" } else { "denied" };
    db::decide(&mut tx, st.tenant_id, id, status, &me, None).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        &format!("role_request.{status}"),
        &format!("role_request:{id}"),
        json!({"operation": r.operation, "target": r.target, "requested_by": r.requested_by}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Close what nobody decided in time, each audited, and forget the hashes it held.
pub async fn expire(st: &AppState) -> ApiResult<()> {
    let mut tx = st.pool.begin().await?;
    for r in db::expire(&mut tx, st.tenant_id).await? {
        audit::append(
            &mut tx,
            st.tenant_id,
            "system",
            "role_request.expired",
            &format!("role_request:{}", r.id),
            json!({"operation": r.operation, "target": r.target, "requested_by": r.requested_by}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Once a minute.
pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        let mut every = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            every.tick().await;
            if let Err(e) = expire(&st).await {
                tracing::warn!(error = ?e, "closing expired role requests failed");
            }
        }
    });
}

// ---- turning the setting on and off ----

/// What a settings change does to `roles.two_admin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Switch {
    Unchanged,
    On,
    /// Off by the only Owner there is: nobody could approve it.
    OffAlone,
    /// Off: another Owner must approve that, whatever `settings.two_admin` says.
    Off,
}

/// Who could approve, and whether the caller may ask or approve: read before a settings change opens
/// its transaction, which then needs no second connection.
pub struct Owners {
    all: i64,
    others: i64,
    normal: ApiResult<()>,
}

impl Owners {
    pub async fn load(st: &AppState) -> ApiResult<Owners> {
        Ok(Owners {
            all: db::approvers(&st.pool, st.tenant_id, None).await?,
            others: db::approvers(&st.pool, st.tenant_id, subject().as_deref()).await?,
            normal: break_glass::normal_account(st).await,
        })
    }

    /// Why the setting can't be turned on now: nobody could approve anything.
    pub fn cannot_turn_on(&self) -> Option<&'static str> {
        (self.all < 2)
            .then_some("add a second Owner account first: one Owner asks and another one approves")
    }

    /// Checked for every settings change, when it is asked for and when it is approved.
    pub fn switching(self, current: &Values, plan: &[(&'static Def, Change)]) -> ApiResult<Switch> {
        let was = current.bool(TWO_ADMIN);
        let will = match plan.iter().find(|(d, _)| d.key == TWO_ADMIN) {
            Some((_, Change::Value(v))) => v.as_bool().unwrap_or(false),
            Some(_) => false,
            None => was,
        };
        if will == was {
            return Ok(Switch::Unchanged);
        }
        if will {
            return match self.cannot_turn_on() {
                Some(why) => Err(ApiError::Conflict(why.into())),
                None => Ok(Switch::On),
            };
        }
        if self.others == 0 {
            return Ok(Switch::OffAlone);
        }
        // Neither the asker nor the approver may be a token or the emergency account, which one of
        // the two could hold beside their own.
        self.normal?;
        Ok(Switch::Off)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(r: Role) -> Vec<String> {
        r.permissions().iter().map(|p| p.to_string()).collect()
    }

    #[test]
    fn more_is_told_from_less() {
        assert!(more_rights(&of(Role::ReadOnly), &of(Role::Owner)));
        assert!(more_rights(&of(Role::Admin), &of(Role::Owner)));
        assert!(!more_rights(&of(Role::Owner), &of(Role::Admin)));
        assert!(!more_rights(&of(Role::Helpdesk), &of(Role::Helpdesk)));
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        assert!(wider(Some(&[a]), None));
        assert!(wider(Some(&[a]), Some(&[a, b])));
        assert!(!wider(Some(&[a, b]), Some(&[b])));
        assert!(!wider(None, Some(&[a])));
        assert!(!wider(None, None));
    }

    /// A request is read back as it was written, also "every group" beside "unchanged".
    #[test]
    fn stored_changes_come_back() {
        for scope in [json!({}), json!({"device_group_ids": null})] {
            let op = json!({"operation": "update_account",
                "body": {"id": Uuid::nil(), "change": scope}});
            let read: Op = serde_json::from_value(op).unwrap();
            let Op::UpdateAccount { change, .. } = &read else {
                panic!("another operation");
            };
            let every = scope.get("device_group_ids").is_some();
            assert_eq!(change.device_group_ids, every.then_some(None));
            let again: Op = serde_json::from_value(stored(&read).unwrap()).unwrap();
            assert_eq!(stored(&again).unwrap(), stored(&read).unwrap());
            assert_eq!(
                stored(&read).unwrap()["body"]["change"]
                    .get("device_group_ids")
                    .is_some(),
                every
            );
        }
    }

    #[test]
    fn turning_it_off_needs_another_owner_if_there_is_one() {
        let def = reg::find(TWO_ADMIN).unwrap();
        let to = |v: bool| vec![(def, Change::Value(json!(v)))];
        let owners = |all, others, normal| Owners {
            all,
            others,
            normal,
        };
        // Off by default, so only turning it on is a change here.
        let off = Values::default();
        let refused = owners(1, 0, Ok(())).switching(&off, &to(true));
        assert!(matches!(refused, Err(ApiError::Conflict(_))));
        let on = owners(2, 1, Ok(())).switching(&off, &to(true)).unwrap();
        assert_eq!(on, Switch::On);
        let same = owners(2, 1, Err(ApiError::Unauthorized)).switching(&off, &to(false));
        assert_eq!(same.unwrap(), Switch::Unchanged);
    }

    #[test]
    fn the_digest_covers_what_is_held() {
        let what = json!({"operation": "create_token", "body": {"name": "a"}});
        let one = digest(&what, Some(&json!({"token_hash": "x"}))).unwrap();
        let two = digest(&what, Some(&json!({"token_hash": "y"}))).unwrap();
        assert_ne!(one, two);
        assert_ne!(one, digest(&what, None).unwrap());
    }
}
