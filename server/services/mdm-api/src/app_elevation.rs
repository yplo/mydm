// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `windows.app_elevation@1` at publish (docs/design/app-elevation.md, contract §87; owner approved
//! 30 Dec 2026, risk accepted). **Security-relevant** (owner's review): it gives standard users an
//! app with administrator rights.
//!
//! - [`stamp`] (in `policy::check_settings`, so every signing path passes it): checks each value
//!   (`mdm_core::app_elevation::problem`), fills the app's name from the catalog, refuses an app
//!   the policy doesn't install for everyone, and refuses adding or changing one without the
//!   permission `policy.app_elevation`. A held one whose app left the policy is dropped with it:
//!   that only takes rights away.
//! - [`changes`] and [`audit`]: what a published version added, changed or removed, with the
//!   reason, as `policy.app_elevation_changed`.

use std::collections::{BTreeMap, BTreeSet};

use mdm_core::app_elevation as ae;
use mdm_core::platform::Platform;
use mdm_core::policy::Setting;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::AppState;
use mdm_http::ApiResult;

/// App settings that install a catalog app for everyone with files MyDM records afterwards.
const INSTALLS: &[&str] = &["desktop.applications", mdm_core::archive_app::TYPE_NAME];

/// The policy's newest published settings, if it has a version.
pub async fn held(st: &AppState, policy_id: Uuid) -> ApiResult<Vec<Setting>> {
    Ok(
        match mdm_db::policies::latest_envelope(&st.pool, st.tenant_id, policy_id).await? {
            Some(env) => crate::app_updates::payload_of(&env)?.settings,
            None => vec![],
        },
    )
}

fn elevations(settings: &[Setting]) -> BTreeMap<String, Value> {
    settings
        .iter()
        .filter(|s| s.type_name() == ae::TYPE_NAME)
        .map(|s| (s.id.clone(), comparable(&s.value)))
        .collect()
}

/// A value without what the server fills in.
fn comparable(v: &Value) -> Value {
    let mut v = v.clone();
    if let Some(o) = v.as_object_mut() {
        o.remove("app");
    }
    v
}

fn installed_apps(settings: &[Setting]) -> BTreeSet<Uuid> {
    settings
        .iter()
        .filter(|s| INSTALLS.contains(&s.type_name()))
        .filter(|s| s.value["action"].as_str() != Some("remove"))
        .filter(|s| s.platforms.is_empty() || s.platforms.contains(&Platform::Windows))
        .filter_map(|s| s.value.pointer("/mdm/app_id")?.as_str()?.parse().ok())
        .collect()
}

/// Check and fill the policy's elevation settings; returns the problems.
pub async fn stamp(
    st: &AppState,
    policy_id: Uuid,
    settings: &mut Vec<Setting>,
) -> ApiResult<Vec<String>> {
    if !settings.iter().any(|s| s.type_name() == ae::TYPE_NAME) {
        return Ok(vec![]);
    }
    let held = elevations(&held(st, policy_id).await?);
    let installs = installed_apps(settings);
    let mut problems = vec![];
    let mut drop = vec![];
    for (i, s) in settings.iter_mut().enumerate() {
        if s.type_name() != ae::TYPE_NAME {
            continue;
        }
        let name = format!("{} `{}`", s.setting_type, s.id);
        if s.setting_type != ae::SETTING_TYPE {
            problems.push(format!("{name}: unknown major"));
            continue;
        }
        if let Some(p) = ae::problem(&s.value) {
            problems.push(format!("{name}: {p}"));
            continue;
        }
        let e = ae::parse(&s.value).map_err(mdm_http::ApiError::BadRequest)?;
        let unchanged = held.get(&s.id) == Some(&comparable(&s.value));
        if !installs.contains(&e.mdm.app_id) {
            if unchanged {
                // The app left the policy: its rights go with it.
                drop.push(i);
            } else {
                problems.push(format!(
                    "{name}: the policy must install the app for everyone (desktop.applications@1 or \
                     windows.archive_app@1 with the same mdm.app_id)"
                ));
            }
            continue;
        }
        if !unchanged && !crate::rbac::grants(ae::PERMISSION) {
            problems.push(format!(
                "{name}: starting an app as administrator without asking needs the permission \
                 {} (Owner, Admin)",
                ae::PERMISSION
            ));
            continue;
        }
        match mdm_db::apps::get_app(&st.pool, st.tenant_id, e.mdm.app_id).await? {
            Some(app) if app.platform == "windows" => {
                s.value["app"] = json!(app.name);
            }
            Some(_) => problems.push(format!("{name}: the catalog app is not a Windows app")),
            None => problems.push(format!("{name}: the catalog app doesn't exist")),
        }
        s.platforms = vec![Platform::Windows];
    }
    for i in drop.into_iter().rev() {
        settings.remove(i);
    }
    Ok(problems)
}

/// A program of the app that may be chosen, as devices reported it.
#[derive(Debug, serde::Serialize)]
pub struct Candidate {
    pub file: String,
    pub path: String,
    pub publisher: String,
    pub product: String,
    pub devices: u32,
    /// Why it can never start as administrator; absent: it can, after the warning.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused: Option<&'static str>,
}

/// `GET /api/v1/apps/{id}/elevation-programs`: the signed programs MyDM's installs of the app hold,
/// to choose which start as administrator without asking. `404` for an app the catalog doesn't have.
pub async fn programs(
    axum::extract::State(st): axum::extract::State<AppState>,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
) -> ApiResult<axum::Json<crate::answers::Items<Candidate>>> {
    crate::provenance::app_known(&st, id).await?;
    let mut out: Vec<Candidate> = vec![];
    for (path, publisher, product, devices) in
        crate::allowed_files::signed_programs(&st, id).await?
    {
        let file = path
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or_default()
            .to_string();
        if !ae::valid_file(&file) {
            continue;
        }
        match out.iter_mut().find(|c| {
            c.path.eq_ignore_ascii_case(&path) && c.publisher == publisher && c.product == product
        }) {
            Some(c) => c.devices += devices,
            None => out.push(Candidate {
                refused: ae::refused_file(&file),
                file,
                path,
                publisher,
                product,
                devices,
            }),
        }
    }
    Ok(axum::Json(crate::answers::Items { items: out }))
}

/// What `new` adds, changes or removes compared with `old`, for the audit log.
pub fn changes(old: &[Setting], new: &[Setting]) -> Vec<Value> {
    let (o, n) = (elevations(old), elevations(new));
    let named = |list: &[Setting], id: &str| {
        list.iter()
            .find(|s| s.type_name() == ae::TYPE_NAME && s.id == id)
            .map(|s| s.value.clone())
            .unwrap_or(Value::Null)
    };
    let mut out = vec![];
    for (id, v) in &n {
        let what = match o.get(id) {
            None => "added",
            Some(was) if was != v => "changed",
            _ => continue,
        };
        let full = named(new, id);
        out.push(json!({"setting": id, "change": what, "app": full["app"], "app_id": full["mdm"]["app_id"],
            "programs": full["programs"], "reason": full["reason"]}));
    }
    for id in o.keys().filter(|id| !n.contains_key(*id)) {
        let full = named(old, id);
        out.push(json!({"setting": id, "change": "removed", "app": full["app"], "app_id": full["mdm"]["app_id"]}));
    }
    out
}

/// One audit entry for what a published version changed, if anything.
pub async fn audit(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    policy_id: Uuid,
    version: i64,
    old: &[Setting],
    new: &[Setting],
    actor: &str,
) -> ApiResult<()> {
    let list = changes(old, new);
    if list.is_empty() {
        return Ok(());
    }
    mdm_db::audit::append(
        tx,
        st.tenant_id,
        actor,
        "policy.app_elevation_changed",
        &format!("policy:{policy_id}"),
        json!({"version": version, "apps": list}),
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(t: &str, id: &str, v: Value) -> Setting {
        serde_json::from_value(json!({"type": t, "id": id, "value": v})).unwrap()
    }

    fn elev(reason: &str) -> Setting {
        s(
            ae::SETTING_TYPE,
            "cpuz",
            json!({"app": "CPU-Z", "mdm": {"app_id": "01a2a8e2-391a-7525-8701-8e2bca6f371f"},
            "programs": [{"file": "cpuz.exe", "publisher": "CPUID", "product": "CPU-Z"}], "reason": reason}),
        )
    }

    #[test]
    fn changes_name_what_moved() {
        let a = elev("first");
        let b = elev("second");
        let one = std::slice::from_ref(&a);
        assert!(changes(one, one).is_empty());
        assert_eq!(changes(&[], one)[0]["change"], "added");
        assert_eq!(changes(one, &[b])[0]["change"], "changed");
        let gone = changes(one, &[]);
        assert_eq!(gone[0]["change"], "removed");
        assert_eq!(gone[0]["app"], "CPU-Z");
    }

    #[test]
    fn the_server_filled_name_is_no_change() {
        let mut a = elev("x");
        let b = a.clone();
        a.value["app"] = json!("CPU-Z (renamed in the catalog)");
        assert!(changes(&[b], &[a]).is_empty());
    }

    #[test]
    fn only_installs_for_everyone_count() {
        let id = "01a2a8e2-391a-7525-8701-8e2bca6f371f";
        let inst = s(
            "desktop.applications@1",
            "a",
            json!({"action": "install", "mdm": {"app_id": id}}),
        );
        let rem = s(
            "desktop.applications@1",
            "b",
            json!({"action": "remove", "mdm": {"app_id": id}}),
        );
        let store = s("desktop.store_app@1", "c", json!({"mdm": {"app_id": id}}));
        assert_eq!(installed_apps(&[inst]).len(), 1);
        assert!(installed_apps(&[rem, store]).is_empty());
    }
}
