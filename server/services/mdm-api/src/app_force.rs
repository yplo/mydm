// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Force an Android app's install now (docs/contracts/v1.md §45.2, "force now"). The app's item in
//! the groups' policies gets `mdm.critical`, so phones install it while roaming, on a metered
//! network and during the person's pause, unless the group's download rules say critical items wait
//! too. It counts for the version the item holds (`mdm.forced_version`): publishing another
//! version, by hand or by a rollout, drops both again ([`settle`]). A `critical` an admin set by hand has no
//! `forced_version` and is never touched here. Each group keeps its own policy version, as with a
//! rollout: only the groups asked for move.

use crate::app_updates::{may_move_groups, payload_of};
use crate::policy::{sign_group_assignments, sign_policy_version};
use crate::rbac::actor;
use crate::AppState;
use axum::extract::{Path, State};
use axum::Json;
use mdm_core::policy::{merge, PolicyRef, PolicyVersion, Setting};
use mdm_core::Platform;
use mdm_db::app_updates::{self as db, Source};
use mdm_db::{audit, groups};
use mdm_http::{check_len, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use uuid::Uuid;

const ANDROID: &str = "android.applications@1";
const RULES: &str = "mdm.download_rules";

/// Whether the policy item installs the app by itself. Apps only offered in the store, blocked or
/// left alone have nothing to force.
fn installs(value: &Value) -> bool {
    matches!(
        value["installType"].as_str(),
        Some("FORCE_INSTALLED" | "REQUIRED_FOR_SETUP" | "KIOSK" | "PREINSTALLED")
    )
}

fn is_critical(value: &Value) -> bool {
    value["mdm"]["critical"] == json!(true)
}

/// Mark the item; false when it has no package to install or is critical already.
fn force(value: &mut Value) -> bool {
    let Some(code) = value.pointer("/mdm/versionCode").and_then(Value::as_i64) else {
        return false;
    };
    if is_critical(value) {
        return false;
    }
    value["mdm"]["critical"] = json!(true);
    value["mdm"]["forced_version"] = json!(code);
    true
}

/// Take a force back; false when the item wasn't forced (also when an admin made it critical).
fn unforce(value: &mut Value) -> bool {
    let Some(m) = value.get_mut("mdm").and_then(Value::as_object_mut) else {
        return false;
    };
    if m.remove("forced_version").is_none() {
        return false;
    }
    m.remove("critical");
    true
}

/// End a force that no longer holds. It counts for one version, so another version drops both
/// fields; where an admin took `critical` away, `forced_version` goes too.
fn expire(value: &mut Value) {
    let Some(forced) = value.pointer("/mdm/forced_version") else {
        return;
    };
    if Some(forced) != value.pointer("/mdm/versionCode") {
        unforce(value);
    } else if !is_critical(value) {
        if let Some(m) = value.get_mut("mdm").and_then(Value::as_object_mut) {
            m.remove("forced_version");
        }
    }
}

/// Every publish passes here (`policy::check_settings`), by hand or by a rollout, once the version
/// code is known.
pub(crate) fn settle(settings: &mut [Setting]) {
    for s in settings.iter_mut().filter(|s| s.setting_type == ANDROID) {
        expire(&mut s.value);
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct ForceRequest {
    /// Groups to force it on; default every group whose policies install the app.
    #[serde(default)]
    pub group_ids: Option<Vec<Uuid>>,
    /// Only the item in this policy.
    #[serde(default)]
    pub policy_id: Option<Uuid>,
    /// Why (kept in the audit log).
    #[serde(default)]
    pub reason: Option<String>,
}

/// What to do with the app's items.
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Only look: nothing is written.
    Show,
    Force,
    End,
}

/// One policy item of one group, and what happened to it.
#[derive(Debug, Serialize)]
pub struct ForcedItem {
    pub group_id: Uuid,
    pub group_name: String,
    pub policy_id: Uuid,
    /// The policy version the group has now.
    pub policy_version: i64,
    pub version_code: Option<i64>,
    /// `GET`: `forced` (until the next version), `critical` (set by hand, stays), `ready` (can be
    /// forced). `POST`: `forced` or `ended` (changed now), `unchanged` (it was critical already, or
    /// not forced). All: `not_installed` (the policy only offers or blocks the app, or no version is approved yet,
    /// so there is nothing to force).
    pub outcome: &'static str,
    /// The group's download rules make critical items wait too, so the force changes nothing
    /// while a phone roams, is on a metered network or is paused.
    pub rules_hold_critical: bool,
}

/// Answer of the force-install routes.
#[derive(Debug, Serialize)]
pub struct ForceOut {
    pub items: Vec<ForcedItem>,
}

/// `GET /api/v1/apps/{id}/force-install`: the groups whose policies have an Android app, and on
/// which of them its install is forced now. Empty when no group has it.
pub async fn show(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<Json<ForceOut>> {
    change(&st, id, ForceRequest::default(), Mode::Show).await
}

/// `POST /api/v1/apps/{id}/force-install`: force an Android app's install now on the groups whose
/// policies require it, past roaming, metered networks and the person's pause.
pub async fn force_install(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    body: Option<Json<ForceRequest>>,
) -> ApiResult<Json<ForceOut>> {
    change(&st, id, body.map(|b| b.0).unwrap_or_default(), Mode::Force).await
}

/// `POST /api/v1/apps/{id}/force-install/end`: end a force before the next version does, so the
/// download rules count again. Items an admin marked critical by hand stay critical.
pub async fn end_force(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    body: Option<Json<ForceRequest>>,
) -> ApiResult<Json<ForceOut>> {
    change(&st, id, body.map(|b| b.0).unwrap_or_default(), Mode::End).await
}

/// Whether the group's merged policy holds critical items back as well.
fn holds_critical(refs: &[PolicyRef], policies: &[PolicyVersion]) -> bool {
    merge(refs, policies, Platform::Android)
        .settings
        .iter()
        .any(|m| {
            m.setting.type_name() == RULES
                && m.setting.value["critical_overrides_pause"] == json!(false)
        })
}

async fn change(
    st: &AppState,
    id: Uuid,
    req: ForceRequest,
    mode: Mode,
) -> ApiResult<Json<ForceOut>> {
    check_len("reason", req.reason.as_deref(), 500)?;
    let reason = req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty());
    if let Some(g) = &req.group_ids {
        if g.is_empty() || g.len() > 500 {
            return Err(ApiError::BadRequest("group_ids: 1 to 500 groups".into()));
        }
        may_move_groups(g)?;
    }
    let (app, sources) = crate::app_block::app_and_sources(st, id).await?;
    if app.platform != "android" {
        return Err(ApiError::BadRequest(
            "only Android apps can be forced: the download rules they go past are for Android"
                .into(),
        ));
    }
    let sources: Vec<&Source> = sources.iter().collect();
    let package = crate::app_block::package_name(&app, &sources);
    let is_app = |s: &Setting| {
        s.setting_type == ANDROID
            && match s.value.pointer("/mdm/app_id").and_then(Value::as_str) {
                Some(a) => a.eq_ignore_ascii_case(&id.to_string()),
                None => s.value["packageName"].as_str() == Some(package.as_str()),
            }
    };
    let names: HashMap<Uuid, String> = groups::list(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .map(|g| (g.id, g.name))
        .collect();
    let me = actor();

    let mut tx = st.pool.begin().await?;
    // The lock rollouts take: both write policy versions from what the groups have now.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('mdm.app_updates.rollout'))")
        .execute(&mut *tx)
        .await?;
    let mut by_group: BTreeMap<Uuid, Vec<(PolicyVersion, i32)>> = BTreeMap::new();
    for a in db::assigned_policies(&mut tx, st.tenant_id).await? {
        by_group
            .entry(a.group_id)
            .or_default()
            .push((payload_of(&a.envelope)?, a.priority));
    }
    let wanted = |g: &Uuid| req.group_ids.as_ref().is_none_or(|l| l.contains(g));
    let in_policy = |p: &PolicyVersion| req.policy_id.is_none_or(|x| x == p.policy_id);
    by_group.retain(|g, ps| {
        wanted(g)
            && ps
                .iter()
                .any(|(p, _)| in_policy(p) && p.settings.iter().any(&is_app))
    });
    if mode == Mode::Show {
        if let Some(scope) = crate::rbac::scope() {
            by_group.retain(|g, _| scope.contains(g));
        }
    } else if by_group.is_empty() {
        return Err(ApiError::NotFound);
    }
    if let Some(list) = &req.group_ids {
        if let Some(g) = list.iter().find(|g| !by_group.contains_key(g)) {
            return Err(ApiError::BadRequest(format!(
                "no policy of the group {} has this app",
                names.get(g).cloned().unwrap_or_else(|| g.to_string())
            )));
        }
    }
    if mode != Mode::Show {
        may_move_groups(&by_group.keys().copied().collect::<Vec<_>>())?;
    }

    let mut items = vec![];
    // Groups on the same policy version share one new version.
    let mut published: HashMap<(Uuid, i64), i64> = HashMap::new();
    for (group_id, policies) in &by_group {
        let payloads: Vec<PolicyVersion> = policies.iter().map(|(p, _)| p.clone()).collect();
        let refs: Vec<PolicyRef> = policies
            .iter()
            .map(|(p, priority)| PolicyRef {
                policy_id: p.policy_id,
                version: p.version,
                priority: *priority,
                sha256: String::new(),
            })
            .collect();
        let holds = holds_critical(&refs, &payloads);
        let mut assigned: Vec<(Uuid, i64, i32)> = policies
            .iter()
            .map(|(p, priority)| (p.policy_id, p.version, *priority))
            .collect();
        let mut moved = BTreeSet::new();
        for (i, (p, _)) in policies.iter().enumerate() {
            if !in_policy(p) {
                continue;
            }
            let mut settings = p.settings.clone();
            let first = items.len();
            let mut changed = false;
            for s in settings.iter_mut().filter(|s| is_app(s)) {
                let code = s.value.pointer("/mdm/versionCode").and_then(Value::as_i64);
                let installed = installs(&s.value) && code.is_some();
                let outcome = match mode {
                    Mode::Show if s.value.pointer("/mdm/forced_version").is_some() => "forced",
                    Mode::Show if installed && is_critical(&s.value) => "critical",
                    Mode::Show if installed => "ready",
                    Mode::Force if installed && force(&mut s.value) => "forced",
                    Mode::End if unforce(&mut s.value) => "ended",
                    Mode::Show | Mode::Force if !installed => "not_installed",
                    _ => "unchanged",
                };
                changed |= mode != Mode::Show && matches!(outcome, "forced" | "ended");
                items.push(ForcedItem {
                    group_id: *group_id,
                    group_name: names.get(group_id).cloned().unwrap_or_default(),
                    policy_id: p.policy_id,
                    policy_version: p.version,
                    version_code: code,
                    outcome,
                    rules_hold_critical: holds,
                });
            }
            if !changed {
                continue;
            }
            let version = match published.get(&(p.policy_id, p.version)) {
                Some(v) => *v,
                None => {
                    let v = sign_policy_version(st, &mut tx, p.policy_id, settings, &me)
                        .await?
                        .version;
                    published.insert((p.policy_id, p.version), v);
                    v
                }
            };
            assigned[i].1 = version;
            moved.insert(p.policy_id);
            for it in &mut items[first..] {
                it.policy_version = version;
            }
        }
        if moved.is_empty() {
            continue;
        }
        sign_group_assignments(st, &mut tx, *group_id, &assigned, &me).await?;
        audit::append(
            &mut tx,
            st.tenant_id,
            &me,
            if mode == Mode::Force {
                "app.force_install"
            } else {
                "app.force_install_ended"
            },
            &format!("app:{id}"),
            json!({"group_id": group_id, "policies": moved, "reason": reason}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Json(ForceOut { items }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item() -> Value {
        json!({"packageName": "org.x", "installType": "FORCE_INSTALLED", "mdm": {"versionCode": 7, "sha256": "a"}})
    }

    #[test]
    fn a_force_lasts_for_one_version() {
        let mut v = item();
        assert!(force(&mut v));
        assert_eq!(v["mdm"]["critical"], true);
        assert_eq!(v["mdm"]["forced_version"], 7);
        assert!(!force(&mut v), "forcing twice changes nothing");
        expire(&mut v);
        assert_eq!(v["mdm"]["critical"], true, "same version: still forced");
        v["mdm"]["versionCode"] = json!(8);
        expire(&mut v);
        assert_eq!(
            v["mdm"],
            json!({"versionCode": 8, "sha256": "a"}),
            "the next version waits like the rest"
        );
    }

    #[test]
    fn taking_critical_away_ends_the_force() {
        for critical in [Some(json!(false)), None] {
            let mut v = item();
            assert!(force(&mut v));
            let m = v["mdm"].as_object_mut().unwrap();
            m.remove("critical");
            if let Some(c) = &critical {
                m.insert("critical".into(), c.clone());
            }
            expire(&mut v);
            assert!(v["mdm"].get("forced_version").is_none());
            assert_eq!(v["mdm"].get("critical"), critical.as_ref());
        }
    }

    #[test]
    fn critical_set_by_an_admin_stays() {
        let mut v = item();
        v["mdm"]["critical"] = json!(true);
        assert!(!force(&mut v));
        assert!(!unforce(&mut v));
        v["mdm"]["versionCode"] = json!(8);
        expire(&mut v);
        assert_eq!(v["mdm"]["critical"], true);
    }

    #[test]
    fn only_apps_the_policy_installs_count() {
        for (t, yes) in [
            ("FORCE_INSTALLED", true),
            ("KIOSK", true),
            ("REQUIRED_FOR_SETUP", true),
            ("PREINSTALLED", true),
            ("AVAILABLE", false),
            ("BLOCKED", false),
        ] {
            assert_eq!(installs(&json!({"installType": t})), yes, "{t}");
        }
        assert!(!installs(&json!({})));
        assert!(!force(&mut json!({"packageName": "org.x"})), "no package");
    }
}
