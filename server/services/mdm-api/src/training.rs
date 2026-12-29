// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The training group of an allow list (docs/design/app-provenance-tracing.md, "Training group";
//! security path: the server publishes and assigns a policy by itself).
//!
//! [`round`] keeps one policy per list that installs every tracked app which is approved on the
//! list and has an approved version. The app-update engine moves its apps to newer versions like
//! those of any policy. `trace_learning` learns the files of these installs.

use crate::app_approve::removed_apps;
use crate::app_block::{block_lists, blocks};
use crate::app_updates::{payload_of, ROLLOUT_TYPES};
use crate::policy::{check_settings, sign_group_assignments, sign_policy_version};
use crate::AppState;
use mdm_core::app_control::{AutoRule, RuleKind};
use mdm_core::policy::Setting;
use mdm_db::{app_control as lists, app_updates, audit, groups, policies, trace_learning as db};
use mdm_http::{ApiError, ApiResult};
use serde_json::json;
use std::collections::{BTreeSet, HashMap};
use uuid::Uuid;

const ACTOR: &str = "system:app-training";

/// The catalog app a setting installs, upgrades or offers.
fn app_of(s: &Setting) -> Option<Uuid> {
    if !ROLLOUT_TYPES.contains(&s.setting_type.as_str()) {
        return None;
    }
    s.value.pointer("/mdm/app_id")?.as_str()?.parse().ok()
}

fn apps_of(settings: &[Setting]) -> BTreeSet<Uuid> {
    settings.iter().filter_map(app_of).collect()
}

/// The setting that installs this version of the app.
fn install(src: &app_updates::Source, version: &app_updates::Upstream) -> Option<Setting> {
    let mut value = version.setting.clone()?;
    mdm_core::msi::for_all_users(&mut value);
    let setting_type = crate::app_discovery::version_setting_type(&src.feed_kind, &value)
        .unwrap_or("desktop.applications@1");
    // Android's own value says to install it (`installType`).
    if setting_type != crate::app_arch::ANDROID_TYPE {
        value
            .as_object_mut()?
            .insert("action".into(), json!("install"));
    }
    Some(Setting {
        setting_type: setting_type.into(),
        id: format!("train-{}", src.app_id),
        platforms: crate::app_discovery::platforms_of(&value),
        scope: Default::default(),
        value,
    })
}

/// What the policy held, without apps that aren't wanted any more and with the missing ones. An
/// app it holds keeps its version: moving that is the app-update engine's work.
fn merged(old: Vec<Setting>, wanted: &BTreeSet<Uuid>, missing: Vec<Setting>) -> Vec<Setting> {
    let mut out: Vec<Setting> = old
        .into_iter()
        .filter(|s| app_of(s).is_some_and(|a| wanted.contains(&a)))
        .collect();
    out.extend(missing);
    out
}

/// Brings every list's training policy in line with its rule.
pub async fn round(st: &AppState) -> ApiResult<()> {
    if st.signer.is_none() {
        return Ok(());
    }
    let alive: BTreeSet<Uuid> = groups::list(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .map(|g| g.id)
        .collect();
    let mut kept: HashMap<Uuid, db::Training> = {
        let mut conn = st.pool.acquire().await?;
        let rows = db::training(&mut conn, st.tenant_id).await?;
        rows.into_iter().map(|t| (t.list_id, t)).collect()
    };
    for list in lists::lists(&st.pool, st.tenant_id, None).await? {
        let rules = {
            let mut conn = st.pool.acquire().await?;
            lists::auto_rules(&mut conn, list.id).await?
        };
        let group = rules
            .into_iter()
            .find_map(|r| match r.rule.0 {
                AutoRule::Trace { train_group, .. } => train_group,
                _ => None,
            })
            .filter(|g| list.kind == "allow" && alive.contains(g));
        let now = kept.remove(&list.id);
        if let Some(group) = group {
            if let Err(e) = sync(st, &list, group, now).await {
                tracing::warn!(list = %list.id, error = ?e, "training policy not updated");
            }
        } else if let Some(t) = now {
            stop(st, &t).await?;
        }
    }
    // Of deleted lists.
    for t in kept.values() {
        stop(st, t).await?;
    }
    Ok(())
}

/// Takes the policy off its group. Devices then treat its apps as when any policy is taken away.
async fn stop(st: &AppState, t: &db::Training) -> ApiResult<()> {
    let Some(group) = t.group_id else {
        return Ok(());
    };
    let mut tx = st.pool.begin().await?;
    lock(&mut tx).await?;
    unassign(st, &mut tx, group, t.policy_id).await?;
    db::set_training(&mut tx, st.tenant_id, t.list_id, None, t.policy_id).await?;
    tx.commit().await?;
    Ok(())
}

async fn unassign(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    group: Uuid,
    policy: Uuid,
) -> ApiResult<()> {
    let current = policies::assignments(&mut *tx, st.tenant_id, group).await?;
    let items: Vec<(Uuid, i64, i32)> = current
        .iter()
        .filter(|a| a.policy_id != policy)
        .map(|a| (a.policy_id, a.version, a.priority))
        .collect();
    if items.len() < current.len() && groups::exists(&mut *tx, st.tenant_id, group).await? {
        sign_group_assignments(st, tx, group, &items, ACTOR).await?;
    }
    Ok(())
}

/// The app-update engine changes the same policies and assignments.
async fn lock(conn: &mut sqlx::PgConnection) -> sqlx::Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('mdm.app_updates.rollout'))")
        .execute(conn)
        .await?;
    Ok(())
}

async fn create(st: &AppState, list: &lists::AppList, group: Uuid) -> ApiResult<Uuid> {
    let mut name = format!("Training: {}", list.name);
    let all = policies::list(&st.pool, st.tenant_id).await?;
    if all.iter().any(|p| p.name == name) {
        name = format!("{name} ({})", list.id);
    }
    let description = "Kept by app control: installs the apps of an app list on its training group. Change the list's rule instead.";
    let mut tx = st.pool.begin().await?;
    let p = policies::create(&mut tx, st.tenant_id, &name, Some(description), ACTOR).await?;
    db::set_training(&mut tx, st.tenant_id, list.id, None, p.id).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        ACTOR,
        "policy.create",
        &format!("policy:{}", p.id),
        json!({"name": name, "managed_by": "app_control", "app_list_id": list.id,
               "device_group_id": group}),
    )
    .await?;
    tx.commit().await?;
    Ok(p.id)
}

/// The list's tracked apps with an approved version, except those something blocks or another
/// policy of the group installs; and the setting that installs each one that isn't halted.
async fn apps(
    st: &AppState,
    list: &lists::AppList,
    group: Uuid,
    policy: Option<Uuid>,
) -> ApiResult<(BTreeSet<Uuid>, Vec<(Uuid, Setting)>)> {
    let mut conn = st.pool.acquire().await?;
    let removed = removed_apps(&lists::decisions(&mut conn, list.id).await?);
    let approved: BTreeSet<Uuid> = lists::entries(&mut conn, list.id)
        .await?
        .iter()
        .filter(|e| e.action == "allow" && e.rule.0.kind != RuleKind::Hash)
        .filter_map(|e| e.rule.0.app_id)
        .filter(|a| !removed.contains(a))
        .collect();
    let mut elsewhere: BTreeSet<Uuid> = BTreeSet::new();
    for a in app_updates::assigned_policies(&mut conn, st.tenant_id).await? {
        if a.group_id != group || Some(a.policy_id) == policy {
            continue;
        }
        let mut settings = payload_of(&a.envelope)?.settings;
        settings.retain(|s| {
            let t = s.setting_type.as_str();
            matches!(
                t,
                "desktop.applications@1"
                    | "desktop.runtime@1"
                    | "linux.apk_package@1"
                    | "freebsd.pkg_package@1"
                    | "windows.archive_app@1"
                    | "windows.msix_app@1"
            )
        });
        elsewhere.extend(apps_of(&settings));
    }
    drop(conn);
    let blocked = block_lists(st, Some(&list.platform)).await?;
    let sources = app_updates::sources(&st.pool, st.tenant_id).await?;
    let versions = app_updates::open_and_approved(&st.pool, st.tenant_id).await?;
    let (mut wanted, mut offers) = (BTreeSet::new(), vec![]);
    for app in mdm_db::apps::list_apps(&st.pool, st.tenant_id).await? {
        if app.platform != list.platform
            || !approved.contains(&app.id)
            || elsewhere.contains(&app.id)
        {
            continue;
        }
        let mine: Vec<&app_updates::Source> =
            sources.iter().filter(|s| s.app_id == app.id).collect();
        let is_blocked = blocked
            .iter()
            .any(|(_, es)| es.iter().any(|e| blocks(e, &app, &mine)));
        let Some(src) = mine.first().filter(|_| !is_blocked) else {
            continue;
        };
        let newest = versions
            .iter()
            .filter(|v| v.source_id == src.id && v.status == "approved" && v.setting.is_some())
            .max_by(|a, b| mdm_feeds::version::compare(&a.version, &b.version));
        let Some(setting) = newest.and_then(|v| install(src, v)) else {
            continue;
        };
        wanted.insert(app.id);
        // A halted app isn't installed anew; where it is already, it stays.
        if src.halted_reason.is_none() {
            offers.push((app.id, setting));
        }
    }
    Ok((wanted, offers))
}

async fn sync(
    st: &AppState,
    list: &lists::AppList,
    group: Uuid,
    now: Option<db::Training>,
) -> ApiResult<()> {
    let known = now.as_ref().map(|t| t.policy_id);
    let (wanted, offers) = apps(st, list, group, known).await?;
    let policy = match known {
        Some(p) => p,
        None if wanted.is_empty() => return Ok(()),
        None => create(st, list, group).await?,
    };
    let latest = policies::versions(&st.pool, st.tenant_id, policy)
        .await?
        .into_iter()
        .next();
    let has = match &latest {
        Some(v) => apps_of(&payload_of(&v.envelope)?.settings),
        None => BTreeSet::new(),
    };
    // One app that can't be published doesn't keep the others back.
    let mut good = vec![];
    for (app, s) in offers {
        if !has.contains(&app) {
            let (_, problems) = check_settings(st, policy, vec![s.clone()]).await?;
            if let Some(p) = problems.first() {
                tracing::warn!(%app, problem = %p, "app left out of the training policy");
                continue;
            }
        }
        good.push((app, s));
    }

    let mut tx = st.pool.begin().await?;
    lock(&mut tx).await?;
    if let Some(old) = now.and_then(|t| t.group_id).filter(|g| *g != group) {
        unassign(st, &mut tx, old, policy).await?;
    }
    let assigned = policies::assignments(&mut tx, st.tenant_id, group).await?;
    let current = assigned
        .iter()
        .find(|a| a.policy_id == policy)
        .map(|a| a.version);
    // The group's version, which the engine may just have moved; a new group starts from the latest.
    let base = current.or(latest.map(|v| v.version));
    let mut old = vec![];
    if let Some(v) = base {
        if let Some(row) = policies::version(&mut tx, st.tenant_id, policy, v).await? {
            old = payload_of(&row.envelope)?.settings;
        }
    }
    let has = apps_of(&old);
    let missing = good
        .into_iter()
        .filter(|(app, _)| !has.contains(app))
        .map(|(_, s)| s)
        .collect();
    let settings = merged(old, &wanted, missing);
    let apps = apps_of(&settings);
    let version = match base {
        Some(v) if apps == has => v,
        None if apps.is_empty() => return Ok(()),
        _ => {
            let v = sign_policy_version(st, &mut tx, policy, settings, ACTOR)
                .await?
                .version;
            audit::append(
                &mut tx,
                st.tenant_id,
                ACTOR,
                "app_list.training",
                &format!("app_list:{}", list.id),
                json!({"policy_id": policy, "policy_version": v, "device_group_id": group,
                       "apps": apps}),
            )
            .await?;
            v
        }
    };
    if current != Some(version) {
        let mut items: Vec<(Uuid, i64, i32)> = assigned
            .iter()
            .filter(|a| a.policy_id != policy)
            .map(|a| (a.policy_id, a.version, a.priority))
            .collect();
        items.push((policy, version, 0));
        sign_group_assignments(st, &mut tx, group, &items, ACTOR).await?;
    }
    db::set_training(&mut tx, st.tenant_id, list.id, Some(group), policy).await?;
    tx.commit().await?;
    Ok(())
}

/// The group of a rule has to exist.
pub(crate) async fn check_group(st: &AppState, rule: &AutoRule) -> ApiResult<()> {
    let AutoRule::Trace {
        train_group: Some(g),
        ..
    } = rule
    else {
        return Ok(());
    };
    let mut conn = st.pool.acquire().await?;
    if groups::exists(&mut conn, st.tenant_id, *g).await? {
        return Ok(());
    }
    Err(ApiError::BadRequest(
        "trace: train_group is no device group".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setting(app: u128, version: &str) -> Setting {
        serde_json::from_value(
            json!({"type": "desktop.applications@1", "id": format!("a{app}"),
            "value": {"version": version, "mdm": {"app_id": Uuid::from_u128(app)}}}),
        )
        .unwrap()
    }

    #[test]
    fn apps_come_and_go_and_keep_the_version_the_engine_gave_them() {
        let wanted = BTreeSet::from([Uuid::from_u128(1), Uuid::from_u128(3)]);
        let out = merged(
            vec![setting(1, "1.1"), setting(2, "5")],
            &wanted,
            vec![setting(3, "7")],
        );
        let v: Vec<_> = out.iter().map(|s| s.value["version"].clone()).collect();
        assert_eq!(v, [json!("1.1"), json!("7")]);
    }
}
