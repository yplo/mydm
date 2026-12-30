// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The company administrator and the MyDM sign-in in the default policies
//! (docs/design/company-admin-and-default-sign-in.md, "New and existing installations").
//!
//! - **New installation:** the first-run wizard stores what was chosen ([`record`]) and the setup
//!   step `default_policies` puts it into the first version of each default policy.
//! - **Existing installation:** nothing changes until an admin looks at the [`review`] and
//!   [`publish`]es it (ordinary new signed versions, for the groups that have the newest version
//!   now), or says [`not_now`]. Either way the decision is recorded and the upgrade check
//!   ([`undecided`]) stays quiet; the review stays reachable.
//!
//! Security path (administrator accounts on devices): review needed.

use crate::app_updates::{may_move_groups, payload_of};
use crate::policy::PublishVersion;
use crate::AppState;
use axum::{
    extract::{Query, State},
    http::StatusCode,
    Json,
};
use mdm_core::api::{has_capability, CAP_ACCOUNT_EXISTING};
use mdm_core::company_admin::{self as core, Choices, ROTATION_TYPE, SIGNIN_TYPE};
use mdm_core::password_reset::{LocalAccount, Section};
use mdm_core::policy::Setting;
use mdm_core::user_signin::valid_account_name;
use mdm_db::{audit, boot, company_admin as db, default_policies, end_users, policies, setup};
use mdm_http::{ApiError, ApiResult};
use mdm_netboot::render::ProfileSettings;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::PgConnection;
use uuid::Uuid;

/// Devices named per list; the counts are always complete.
const NAMED: usize = 50;

fn internal(e: impl Into<anyhow::Error>) -> ApiError {
    ApiError::Internal(e.into())
}

/// What was decided, `None` when nobody was asked yet.
pub async fn recorded(conn: &mut PgConnection, tenant_id: Uuid) -> anyhow::Result<Option<Choices>> {
    Ok(
        match setup::outcome(conn, tenant_id, Choices::STEP).await? {
            Some(o) => Some(serde_json::from_str(&o)?),
            None => None,
        },
    )
}

/// Stores the decision, replacing an earlier one.
pub async fn record(conn: &mut PgConnection, tenant_id: Uuid, c: &Choices) -> sqlx::Result<()> {
    let text = serde_json::to_string(c).map_err(|e| sqlx::Error::Encode(e.into()))?;
    if !setup::claim(&mut *conn, tenant_id, Choices::STEP, &text).await? {
        setup::set_outcome(conn, tenant_id, Choices::STEP, &text).await?;
    }
    Ok(())
}

/// The account name made from the organization's name.
pub async fn suggested_name(st: &AppState) -> sqlx::Result<String> {
    let v = mdm_db::settings::load(&st.pool, st.tenant_id).await?;
    Ok(core::account_name(&v.str("branding.organization")))
}

/// Why a device user can't have this username: the local account made for them would be the
/// administrator's (the sign-in refuses an account it didn't make).
pub fn clash(username: &str, admins: &[String]) -> Option<String> {
    let name = mdm_core::user_signin::account_name("", username)?;
    admins.contains(&name).then(|| {
        format!(
            "`{username}` would get the account `{name}` on devices, which is the administrator's; \
             choose another username"
        )
    })
}

/// A default policy as published now.
struct Published {
    platform: String,
    policy_id: Uuid,
    name: String,
    version: i64,
    settings: Vec<Setting>,
}

impl Published {
    /// The local administrator the policy has already (not the built-in account's rotation).
    fn admin(&self) -> Option<String> {
        self.settings
            .iter()
            .filter(|s| s.setting_type == ROTATION_TYPE && db::is_for(s, &self.platform))
            .filter_map(|s| s.value["account"].as_str())
            .find(|a| *a != "builtin")
            .map(str::to_string)
    }

    fn signin(&self) -> bool {
        self.settings
            .iter()
            .any(|s| s.setting_type == SIGNIN_TYPE && db::is_for(s, &self.platform))
    }

    fn can_sign_in(&self) -> bool {
        matches!(self.platform.as_str(), "windows" | "linux")
    }
}

/// The default policies the administrator can go into (Android has no local accounts), in the
/// order of [`crate::default_policies::DEFAULTS`]. Ones without a version are left out: their first
/// version takes the recorded choices.
async fn published(st: &AppState) -> ApiResult<Vec<Published>> {
    let rows = default_policies::list(&st.pool, st.tenant_id).await?;
    let latest = policies::latest_envelopes(&st.pool, st.tenant_id).await?;
    let mut out = vec![];
    for (platform, _, _) in crate::default_policies::DEFAULTS {
        if *platform == "android" {
            continue;
        }
        let Some(row) = rows.iter().find(|r| r.platform == *platform) else {
            continue;
        };
        let Some((_, name, version, env)) = latest.iter().find(|l| l.0 == row.policy_id) else {
            continue;
        };
        out.push(Published {
            platform: row.platform.clone(),
            policy_id: row.policy_id,
            name: name.clone(),
            version: *version,
            settings: payload_of(env)?.settings,
        });
    }
    Ok(out)
}

/// Whether the upgrade wizard asks: nobody decided yet and a default policy lacks either part.
pub async fn undecided(st: &AppState) -> ApiResult<bool> {
    let mut conn = st.pool.acquire().await?;
    let decided = recorded(&mut conn, st.tenant_id)
        .await
        .map_err(ApiError::Internal)?
        .is_some();
    drop(conn);
    if decided {
        return Ok(false);
    }
    Ok(published(st)
        .await?
        .iter()
        .any(|p| p.admin().is_none() || (p.can_sign_in() && !p.signin())))
}

/// Some devices by name, and how many there are.
#[derive(Debug, Default, Serialize)]
pub struct DeviceNames {
    pub count: usize,
    /// The first 50.
    pub items: Vec<DeviceName>,
}

#[derive(Debug, Serialize)]
pub struct DeviceName {
    pub id: Uuid,
    pub hostname: Option<String>,
}

impl DeviceNames {
    fn add(&mut self, d: &db::Device) {
        self.count += 1;
        if self.items.len() < NAMED {
            self.items.push(DeviceName {
                id: d.id,
                hostname: d.hostname.clone(),
            });
        }
    }
}

/// One default policy in the review.
#[derive(Serialize)]
pub struct PolicyReview {
    pub platform: String,
    pub policy_id: Uuid,
    pub name: String,
    pub version: i64,
    /// The administrator it has already; it is left as it is.
    pub admin: Option<String>,
    /// Whether it has the MyDM sign-in already; `None`: not available on this platform.
    pub signin: Option<bool>,
    /// The settings publishing everything would add.
    pub adds: Vec<Value>,
    /// The devices that get the policy's newest version.
    pub devices: usize,
    /// Devices with an account of this name that MyDM doesn't manage: their agents leave it alone
    /// and report the setting as failed.
    pub existing: DeviceNames,
    /// Devices whose agent is too old to leave such an account alone and that have one, or don't
    /// say: the administrator is published for this platform only with `accept_old_agents`.
    pub at_risk: DeviceNames,
    /// How many agents are too old to disable the built-in Administrator.
    pub old_agents: usize,
    /// Windows devices with the built-in Administrator enabled.
    pub builtin_enabled: DeviceNames,
}

/// A boot profile with an administrator typed in by hand.
#[derive(Serialize)]
pub struct ProfileReview {
    pub id: Uuid,
    pub name: String,
    pub platform: &'static str,
    /// The administrator accounts typed into it.
    pub admins: Vec<String>,
}

/// Answer of `GET /api/v1/upgrade/company-admin`.
#[derive(Serialize)]
pub struct Review {
    /// What was decided before, if anything.
    pub decided: Option<Choices>,
    pub name: String,
    /// Why the name can't be used.
    pub name_problem: Option<String>,
    /// The name made from the organization's name.
    pub suggested: String,
    pub policies: Vec<PolicyReview>,
    /// Device users whose account on devices would have this name: they couldn't sign in.
    pub users: Vec<String>,
    pub profiles: Vec<ProfileReview>,
}

#[derive(Deserialize)]
pub struct ReviewQuery {
    /// The account name to look at; left out: the one decided before or made from the
    /// organization's name.
    #[serde(default)]
    name: Option<String>,
}

/// How a name stands on one device.
#[derive(Debug, PartialEq, Eq)]
enum Standing {
    Free,
    /// MyDM manages it already.
    Managed,
    /// Somebody else's account.
    Taken,
    /// The device doesn't report its accounts.
    Unknown,
}

fn accounts(d: &db::Device) -> Option<Vec<LocalAccount>> {
    serde_json::from_value::<Section>(d.local_accounts.clone()?)
        .ok()
        .map(|s| s.accounts)
}

fn standing(platform: &str, accounts: Option<&[LocalAccount]>, name: &str) -> Standing {
    let Some(accounts) = accounts else {
        return Standing::Unknown;
    };
    let same = |a: &str| {
        if platform == "windows" {
            a.to_lowercase() == name.to_lowercase()
        } else {
            a == name
        }
    };
    match accounts.iter().find(|a| same(&a.name)) {
        None => Standing::Free,
        Some(a) if a.vault => Standing::Managed,
        Some(_) => Standing::Taken,
    }
}

async fn policy_review(st: &AppState, p: &Published, name: &str) -> ApiResult<PolicyReview> {
    let devices =
        db::devices_on(&st.pool, st.tenant_id, &p.platform, p.policy_id, p.version).await?;
    let mut r = PolicyReview {
        platform: p.platform.clone(),
        policy_id: p.policy_id,
        name: p.name.clone(),
        version: p.version,
        admin: p.admin(),
        signin: p.can_sign_in().then(|| p.signin()),
        adds: additions(p, &Choices::default(), name),
        devices: devices.len(),
        existing: DeviceNames::default(),
        at_risk: DeviceNames::default(),
        old_agents: 0,
        builtin_enabled: DeviceNames::default(),
    };
    for d in &devices {
        let acc = accounts(d);
        let old = !d
            .mdm
            .as_ref()
            .is_some_and(|m| has_capability(m, CAP_ACCOUNT_EXISTING));
        if old {
            r.old_agents += 1;
        }
        match standing(&p.platform, acc.as_deref(), name) {
            Standing::Taken | Standing::Unknown if old => r.at_risk.add(d),
            Standing::Taken => r.existing.add(d),
            _ => {}
        }
        let builtin = p.platform == "windows"
            && acc.iter().flatten().any(|a| {
                // Older agents don't mark it: then its usual name has to do.
                a.enabled && (a.builtin || a.name.eq_ignore_ascii_case("administrator"))
            });
        if builtin {
            r.builtin_enabled.add(d);
        }
    }
    Ok(r)
}

/// The settings to add to a policy for some choices, without what it has already.
fn additions(p: &Published, c: &Choices, name: &str) -> Vec<Value> {
    let c = Choices {
        admin: c.admin && p.admin().is_none(),
        signin: c.signin && !p.signin(),
        ..c.clone()
    };
    let mut v = c.settings(&p.platform, name);
    for s in &mut v {
        // An admin's own setting may have the id already.
        let id = s["id"].as_str().unwrap_or_default().to_string();
        let mut free = id.clone();
        let mut n = 1;
        while p.settings.iter().any(|x| x.id == free) {
            n += 1;
            free = format!("{id}-{n}");
        }
        s["id"] = json!(free);
    }
    v
}

/// Gives an added setting another id where an exception of the stack names its id: the
/// exception was written for the setting a layer below had there, and would remove or change the
/// account the review adds (docs/design/policy-stacking.md).
fn clear_of_exceptions(add: &mut [Setting], body: &PublishVersion, resolved: &[Setting]) {
    let Some(stack) = &body.stack else {
        return;
    };
    let name = |t: &str| mdm_core::policy::split_type(t).0.to_owned();
    let used = |t: &str, id: &str| {
        stack
            .exceptions
            .iter()
            .any(|e| name(&e.setting_type) == name(t) && e.id == id)
            || resolved.iter().chain(&body.settings).any(|x| x.id == id)
    };
    for s in add.iter_mut() {
        if !stack
            .exceptions
            .iter()
            .any(|e| name(&e.setting_type) == name(&s.setting_type) && e.id == s.id)
        {
            continue;
        }
        let base = s.id.clone();
        let mut n = 2;
        while used(&s.setting_type, &format!("{base}-{n}")) {
            n += 1;
        }
        s.id = format!("{base}-{n}");
    }
}

/// Boot profiles with administrators typed in that don't use the managed one yet.
async fn profiles(st: &AppState) -> ApiResult<Vec<(boot::Profile, ProfileReview)>> {
    let images = boot::images(&st.pool, st.tenant_id).await?;
    let mut out = vec![];
    for p in boot::profiles(&st.pool, st.tenant_id).await? {
        if p.retired_at.is_some() {
            continue;
        }
        let s: ProfileSettings = serde_json::from_value(p.settings.clone()).unwrap_or_default();
        let admins: Vec<String> = s
            .accounts
            .iter()
            .filter(|a| a.admin)
            .map(|a| a.name.clone())
            .collect();
        if s.managed_admin || admins.is_empty() {
            continue;
        }
        let windows = images
            .iter()
            .any(|i| i.id == p.image_id && i.os_family == "windows");
        let r = ProfileReview {
            id: p.id,
            name: p.name.clone(),
            platform: if windows { "windows" } else { "linux" },
            admins,
        };
        out.push((p, r));
    }
    Ok(out)
}

/// The default policies, their devices and the boot profiles belong to the whole organization.
fn unscoped() -> ApiResult<()> {
    if crate::rbac::scope().is_some() {
        return Err(ApiError::Forbidden {
            code: "scope",
            message: "the default policies are for every device; a caller limited to device groups can't review them",
        });
    }
    Ok(())
}

fn name_problem(name: &str) -> Option<String> {
    if name.is_empty() {
        return Some("a name is needed".into());
    }
    Choices {
        name: name.into(),
        ..Default::default()
    }
    .validate()
    .err()
}

/// `GET /api/v1/upgrade/company-admin?name=`: what publishing would add to each default policy and
/// which devices, device users and boot profiles it concerns. Changes nothing.
pub async fn review(
    State(st): State<AppState>,
    Query(q): Query<ReviewQuery>,
) -> ApiResult<Json<Review>> {
    unscoped()?;
    let mut conn = st.pool.acquire().await?;
    let decided = recorded(&mut conn, st.tenant_id)
        .await
        .map_err(ApiError::Internal)?;
    drop(conn);
    let suggested = suggested_name(&st).await?;
    let name: String = match q.name.as_deref().map(str::trim) {
        Some(n) => n.chars().take(64).collect(),
        None => decided
            .as_ref()
            .map(|d| d.name.clone())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| suggested.clone()),
    };
    let mut out = vec![];
    for p in published(&st).await? {
        out.push(policy_review(&st, &p, &name).await?);
    }
    let mut users = vec![];
    if valid_account_name(&name) && crate::rbac::grants("user.view") {
        // The first part of the name narrows the search; the rule decides.
        let admins = [name.clone()];
        let filter = end_users::Filter {
            q: name.split(['-', '_']).next(),
            hide_disabled: true,
            after: None,
            limit: 1000,
            offset: 0,
        };
        users = end_users::list(&st.pool, st.tenant_id, &filter)
            .await?
            .into_iter()
            .filter(|u| clash(&u.username, &admins).is_some())
            .map(|u| u.username)
            .collect();
    }
    let profiles = if crate::rbac::grants("boot.manage") {
        profiles(&st).await?.into_iter().map(|(_, r)| r).collect()
    } else {
        vec![]
    };
    Ok(Json(Review {
        decided,
        name_problem: name_problem(&name),
        name,
        suggested,
        policies: out,
        users,
        profiles,
    }))
}

/// What to add to one platform's default policy.
#[derive(Deserialize)]
pub struct PlatformChoice {
    platform: String,
    /// The local administrator.
    #[serde(default)]
    admin: bool,
    /// The sign-in with a MyDM username.
    #[serde(default)]
    signin: bool,
    /// Publish although some agents are too old to leave an account of this name alone.
    #[serde(default)]
    accept_old_agents: bool,
}

#[derive(Deserialize)]
pub struct PublishBody {
    name: String,
    platforms: Vec<PlatformChoice>,
    /// Also disable the built-in Windows Administrator.
    #[serde(default)]
    disable_builtin: bool,
    /// Boot profiles whose administrators are replaced by the managed one.
    #[serde(default)]
    profiles: Vec<Uuid>,
}

#[derive(Serialize)]
pub struct PublishedPolicy {
    pub platform: String,
    pub policy_id: Uuid,
    pub version: i64,
    /// How many groups were moved to the new version.
    pub groups: usize,
}

/// Answer of `POST /api/v1/upgrade/company-admin`.
#[derive(Serialize)]
pub struct PublishResult {
    pub policies: Vec<PublishedPolicy>,
    /// Boot profiles changed to the managed administrator.
    pub profiles: usize,
}

/// `POST /api/v1/upgrade/company-admin`: adds what was chosen to the default policies and
/// publishes them, moves the groups on their newest version to the new one, switches the chosen
/// boot profiles to the managed administrator and records the decision, all in one transaction.
pub async fn publish(
    State(st): State<AppState>,
    Json(b): Json<PublishBody>,
) -> ApiResult<(StatusCode, Json<PublishResult>)> {
    unscoped()?;
    let name = b.name.trim();
    let choices = Choices {
        admin: b.platforms.iter().any(|p| p.admin),
        name: name.into(),
        disable_builtin: b.disable_builtin,
        signin: b.platforms.iter().any(|p| p.signin),
    };
    if choices.admin {
        if let Some(e) = name_problem(name) {
            return Err(ApiError::BadRequest(e));
        }
    }
    if b.disable_builtin
        && !b
            .platforms
            .iter()
            .any(|p| p.platform == "windows" && p.admin)
    {
        return Err(ApiError::BadRequest(
            "the built-in administrator can only be disabled when Windows devices get another one"
                .into(),
        ));
    }
    choices.validate().map_err(ApiError::BadRequest)?;
    if !b.profiles.is_empty() && !crate::rbac::grants("boot.manage") {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message: "changing boot profiles needs boot.manage",
        });
    }
    let now = published(&st).await?;
    let mut todo: Vec<(&Published, Vec<Value>)> = vec![];
    for c in &b.platforms {
        let p = now
            .iter()
            .find(|p| p.platform == c.platform)
            .ok_or_else(|| {
                ApiError::BadRequest(format!(
                    "`{}` has no published default policy that can take this",
                    c.platform
                ))
            })?;
        if todo.iter().any(|(q, _)| q.platform == p.platform) {
            return Err(ApiError::BadRequest(format!("`{}` twice", c.platform)));
        }
        let chosen = Choices {
            admin: c.admin,
            signin: c.signin,
            ..choices.clone()
        };
        let add = additions(p, &chosen, name);
        if add.is_empty() {
            continue;
        }
        if c.admin && p.admin().is_none() && !c.accept_old_agents {
            let risk = policy_review(&st, p, name).await?.at_risk.count;
            if risk > 0 {
                return Err(ApiError::Conflict(format!(
                    "{risk} {} device(s) have an agent that would take over an account called \
                     `{name}`: update them first, or confirm with `accept_old_agents`",
                    c.platform
                )));
            }
        }
        todo.push((p, add));
    }

    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('setup_steps', 0))")
        .execute(&mut *tx)
        .await?;
    let mut out = PublishResult {
        policies: vec![],
        profiles: 0,
    };
    for (p, add) in todo {
        let add: Vec<Setting> = serde_json::from_value(Value::Array(add)).map_err(internal)?;
        let groups =
            policies::groups_on_version(&mut tx, st.tenant_id, p.policy_id, p.version).await?;
        may_move_groups(&groups)?;
        // A stacked policy keeps its layers: the account joins its own settings, and the server
        // resolves the stack again (docs/design/policy-stacking.md).
        let body = match crate::stacks::latest_body(&st, &mut tx, p.policy_id).await? {
            Some(mut b) => {
                let mut add = add;
                clear_of_exceptions(&mut add, &b, &p.settings);
                b.settings.extend(add);
                b.confirm_warnings = true;
                b
            }
            None => {
                let mut settings = p.settings.clone();
                settings.extend(add);
                PublishVersion {
                    settings,
                    // Warnings are about settings the policy has already, accepted when they were added.
                    confirm_warnings: true,
                    sign_again: false,
                    stack: None,
                }
            }
        };
        let v = crate::policy::publish_in(&st, &mut tx, p.policy_id, body, &actor).await?;
        if v.version != p.version + 1 {
            return Err(ApiError::Conflict(format!(
                "`{}` was published meanwhile: review again",
                p.name
            )));
        }
        for g in &groups {
            let items: Vec<(Uuid, i64, i32)> = policies::assignments(&mut tx, st.tenant_id, *g)
                .await?
                .into_iter()
                .map(|a| {
                    let version = if a.policy_id == p.policy_id {
                        v.version
                    } else {
                        a.version
                    };
                    (a.policy_id, version, a.priority)
                })
                .collect();
            crate::policy::sign_group_assignments(&st, &mut tx, *g, &items, &actor).await?;
        }
        out.policies.push(PublishedPolicy {
            platform: p.platform.clone(),
            policy_id: p.policy_id,
            version: v.version,
            groups: groups.len(),
        });
    }
    if !b.profiles.is_empty() {
        let offered = profiles(&st).await?;
        for id in &b.profiles {
            let (p, _) = offered.iter().find(|(p, _)| p.id == *id).ok_or_else(|| {
                ApiError::BadRequest(format!("boot profile {id} has no administrator to replace"))
            })?;
            // Only these two fields change, so what a newer version stored stays.
            let mut s = p.settings.clone();
            if let Some(a) = s["accounts"].as_array_mut() {
                a.retain(|a| a["admin"] != json!(true));
            }
            s["managed_admin"] = json!(true);
            boot::update_profile(
                &mut tx,
                st.tenant_id,
                p.id,
                &p.name,
                p.image_id,
                p.device_group_id,
                &s,
            )
            .await?
            .ok_or(ApiError::NotFound)?;
            audit::append(
                &mut tx,
                st.tenant_id,
                &actor,
                "boot.profile.update",
                &format!("boot_profile:{id}"),
                json!({"name": p.name, "settings": s, "company_admin": true}),
            )
            .await?;
            out.profiles += 1;
        }
    }
    record(&mut tx, st.tenant_id, &choices).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "upgrade.company_admin",
        "setup:company_admin",
        json!({"choices": choices, "policies": out.policies, "profiles": b.profiles}),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(out)))
}

/// `POST /api/v1/upgrade/company-admin/not-now`: the upgrade check stops asking. The review can
/// still be opened and published later.
pub async fn not_now(State(st): State<AppState>) -> ApiResult<StatusCode> {
    unscoped()?;
    let actor = crate::rbac::actor();
    let text = serde_json::to_string(&Choices::none()).map_err(internal)?;
    let mut tx = st.pool.begin().await?;
    // An earlier decision stays.
    if setup::claim(&mut tx, st.tenant_id, Choices::STEP, &text).await? {
        audit::append(
            &mut tx,
            st.tenant_id,
            &actor,
            "upgrade.company_admin",
            "setup:company_admin",
            json!({"not_now": true}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(platform: &str, settings: Value) -> Published {
        Published {
            platform: platform.into(),
            policy_id: Uuid::nil(),
            name: "p".into(),
            version: 1,
            settings: serde_json::from_value(settings).unwrap(),
        }
    }

    #[test]
    fn adds_only_what_is_missing() {
        let all = Choices::default();
        let p = policy("windows", json!([]));
        assert_eq!(additions(&p, &all, "acme-admin").len(), 2);
        // The admin's own administrator stays; only the sign-in is added.
        let p = policy(
            "windows",
            json!([{"type": ROTATION_TYPE, "id": "mydm-sign-in", "value": {"account": "it"}}]),
        );
        let a = additions(&p, &all, "acme-admin");
        assert_eq!(a.len(), 1);
        assert_eq!(a[0]["type"], SIGNIN_TYPE);
        assert_eq!(a[0]["id"], "mydm-sign-in-2");
        // Rotating the built-in account isn't another administrator; a setting for other
        // platforms doesn't count.
        for s in [
            json!({"type": ROTATION_TYPE, "id": "a", "value": {"account": "builtin"}}),
            json!({"type": ROTATION_TYPE, "id": "a", "platforms": ["linux"], "value": {"account": "it"}}),
        ] {
            let p = policy("windows", json!([s]));
            assert!(p.admin().is_none());
            assert_eq!(additions(&p, &all, "acme-admin").len(), 2);
        }
        let p = policy("freebsd", json!([]));
        assert_eq!(additions(&p, &all, "acme-admin").len(), 1);
    }

    #[test]
    fn standing_of_a_name() {
        let acc = |name: &str, vault| LocalAccount {
            name: name.into(),
            vault,
            ..Default::default()
        };
        let list = [acc("Acme-Admin", false), acc("ann", true)];
        let of = |platform, name| standing(platform, Some(&list), name);
        assert_eq!(of("windows", "acme-admin"), Standing::Taken);
        assert_eq!(of("linux", "acme-admin"), Standing::Free);
        assert_eq!(of("linux", "ann"), Standing::Managed);
        assert_eq!(standing("linux", None, "ann"), Standing::Unknown);
    }

    #[test]
    fn a_username_that_would_be_the_administrator() {
        let admins = ["acme-admin".to_string()];
        assert!(clash("Acme.Admin@corp.example", &admins).is_some());
        assert!(clash("ann", &admins).is_none());
        assert!(clash("@", &admins).is_none());
    }
}
