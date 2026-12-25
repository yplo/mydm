// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Remove an installed app through a policy (docs/design/remove-installed-apps.md): from an app
//! devices report to a setting that uninstalls it and keeps it uninstalled, in the policy's next
//! version. Only setting types agents of every supported release know are used:
//! `windows.remove_apps@1` (by installed name), `desktop.applications@1` with `remove` (`.deb`,
//! `.rpm`), `freebsd.pkg_package@1` with `remove`, and `android.applications@1` `BLOCKED`.
//!
//! Every app gets a setting of its own, so two policies on one device never replace each other's
//! list and each removal reports its own state. A policy that also installs the app, or shares a
//! group with one that does, would install and remove it in turns: both are refused.

use crate::rbac::actor;
use crate::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use mdm_core::policy::Setting;
use mdm_core::Platform;
use mdm_db::inventory::InstalledApp;
use mdm_db::{audit, policies};
use mdm_http::{check_len, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

/// The Android agent's own package.
const ANDROID_AGENT: &str = "net.yplo.mydm.agent";

fn bad(m: impl Into<String>) -> ApiError {
    ApiError::BadRequest(m.into())
}

/// Whether a name matches a pattern of `windows.remove_apps@1`: `*` is any text, case ignored
/// (PowerShell's `-like` on the device; the schema allows none of its other wildcards).
pub(crate) fn like(name: &str, pattern: &str) -> bool {
    let (name, pattern) = (name.to_lowercase(), pattern.to_lowercase());
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = name.strip_prefix(first) else {
        return false;
    };
    let parts: Vec<&str> = parts.collect();
    let Some((last, middle)) = parts.split_last() else {
        return rest.is_empty();
    };
    for p in middle {
        match rest.find(p) {
            Some(i) => rest = &rest[i + p.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

/// Whether a word of an installed name is (the start of) one of the app's versions:
/// `24.09` for 24.09.00.0, `v5.8.0`, `(1.2)`.
fn is_version(word: &str, versions: &[String]) -> bool {
    let w = word.trim_matches(|c| "(),".contains(c));
    let w = w.strip_prefix(['v', 'V']).unwrap_or(w);
    w.contains('.')
        && w.starts_with(|c: char| c.is_ascii_digit())
        && versions
            .iter()
            .any(|v| v == w || v.starts_with(&format!("{w}.")) || w.starts_with(&format!("{v}.")))
}

/// The pattern that finds an installed Windows program by its name. Characters the setting
/// doesn't take become `*`; with `other_versions` so does a version in the name.
fn program_pattern(
    name: &str,
    versions: &[String],
    other_versions: bool,
) -> Result<String, String> {
    let words: Vec<&str> = name.trim().split(' ').collect();
    let joined = words
        .iter()
        .map(|w| {
            if other_versions && is_version(w, versions) {
                "*"
            } else {
                w
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    let mut out = String::new();
    for c in joined.chars() {
        let c = if c.is_ascii_alphanumeric() || " ().,_+&-".contains(c) {
            c
        } else {
            '*'
        };
        if c != '*' || !out.ends_with('*') {
            out.push(c);
        }
    }
    let starts = |s: &str| {
        s.chars().count() >= 3
            && s.chars()
                .take(3)
                .all(|c| c.is_ascii_alphanumeric() || "()_+,&-".contains(c))
    };
    if !starts(&out) || out.len() > 198 {
        return Err(format!(
            "{name} can't be removed by its name: it must start with three letters or digits and have at most 198 characters"
        ));
    }
    Ok(out)
}

/// The app to remove, as devices know it.
#[derive(Debug)]
struct Target {
    platform: Platform,
    /// Windows: the installed name. Elsewhere the package name.
    name: String,
    /// Windows: the name of its uninstall entry (an MSI's product code).
    entry: Option<String>,
    /// Catalog apps this installed app is linked to.
    apps: Vec<String>,
}

fn strings(v: &Value) -> impl Iterator<Item = &str> {
    v.as_array().into_iter().flatten().filter_map(Value::as_str)
}

fn applies(s: &Setting, p: Platform) -> bool {
    s.platforms.is_empty() || s.platforms.contains(&p)
}

/// Whether a desktop app setting's installed name (`display_name`, or `detect.display_names`)
/// is this one.
fn finds_name(v: &Value, name: &str) -> bool {
    let eq = |n: &str, prefix: bool| {
        let (n, name) = (n.to_lowercase(), name.to_lowercase());
        name == n
            || (prefix
                && name
                    .strip_prefix(&n)
                    .is_some_and(|r| r.starts_with([' ', '(', '[', '-'])))
    };
    v["display_name"]
        .as_str()
        .is_some_and(|n| eq(n, v["display_name_match"] == "prefix"))
        || strings(&v["detect"]["display_names"]).any(|n| eq(n, v["detect"]["match"] != "exact"))
}

fn takes_away(s: &Setting) -> bool {
    s.value["action"] == "remove" || s.value["installType"] == "BLOCKED"
}

/// Whether the setting installs, updates or offers the app.
fn brings(s: &Setting, t: &Target) -> bool {
    if !applies(s, t.platform) || takes_away(s) {
        return false;
    }
    let v = &s.value;
    let by_app = v
        .pointer("/mdm/app_id")
        .and_then(Value::as_str)
        .is_some_and(|id| t.apps.iter().any(|a| a.eq_ignore_ascii_case(id)));
    let ty = s.type_name();
    match t.platform {
        Platform::Android => {
            matches!(ty, "android.applications" | "android.play_app") && v["packageName"] == t.name
        }
        Platform::Freebsd => ty == "freebsd.pkg_package" && (by_app || v["package_name"] == t.name),
        Platform::Linux => {
            matches!(
                ty,
                "desktop.applications" | "desktop.store_app" | "desktop.app_upgrade"
            ) && (by_app || v["package_name"] == t.name || v["detect"]["package_name"] == t.name)
        }
        _ => {
            matches!(
                ty,
                "desktop.applications"
                    | "desktop.store_app"
                    | "desktop.app_upgrade"
                    | "desktop.runtime"
                    | "windows.vm_guest_app"
                    | "windows.archive_app"
            ) && (by_app
                || finds_name(v, &t.name)
                // An app without an installer is listed under its setting's name.
                || (ty == "windows.archive_app"
                    && v["name"].as_str().is_some_and(|n| n.eq_ignore_ascii_case(&t.name)))
                || v["product_code"]
                    .as_str()
                    .zip(t.entry.as_deref())
                    .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b)))
        }
    }
}

/// Whether the setting removes the app already.
fn removes(s: &Setting, t: &Target) -> bool {
    if !applies(s, t.platform) {
        return false;
    }
    let v = &s.value;
    match s.type_name() {
        "windows.remove_apps" => {
            t.platform == Platform::Windows && strings(&v["programs"]).any(|p| like(&t.name, p))
        }
        "android.applications" => {
            t.platform == Platform::Android && takes_away(s) && v["packageName"] == t.name
        }
        "desktop.applications" | "freebsd.pkg_package" | "linux.apk_package" => {
            takes_away(s)
                && if t.platform == Platform::Windows {
                    finds_name(v, &t.name)
                } else {
                    v["package_name"] == t.name
                }
        }
        _ => false,
    }
}

/// The setting of a policy that removes the app another setting would bring (`409` when an app
/// is added to a policy that removes it): its id.
pub(crate) fn removed_by<'a>(
    settings: &'a [Setting],
    platforms: &[Platform],
    value: &Value,
) -> Option<&'a str> {
    let names: Vec<&str> = [
        &value["display_name"],
        &value["package_name"],
        &value["packageName"],
        &value["name"],
    ]
    .into_iter()
    .filter_map(Value::as_str)
    .chain(strings(&value["detect"]["display_names"]))
    .collect();
    settings
        .iter()
        .find(|s| {
            platforms.iter().any(|p| {
                names.iter().any(|n| {
                    removes(
                        s,
                        &Target {
                            platform: *p,
                            name: n.to_string(),
                            entry: None,
                            apps: vec![],
                        },
                    )
                })
            })
        })
        .map(|s| s.id.as_str())
}

/// The setting that removes the app.
fn removal(
    app: &InstalledApp,
    platform: Platform,
    pattern: Option<&str>,
) -> ApiResult<(&'static str, Value)> {
    let name: String = app.name.trim().chars().take(100).collect();
    let package = package_of(app);
    Ok(match (platform, app.app_key.split(':').next()) {
        (Platform::Windows, _) => (
            "windows.remove_apps@1",
            json!({"programs": [pattern.unwrap_or_default()]}),
        ),
        (Platform::Android, _) => (
            "android.applications@1",
            json!({"packageName": package, "installType": "BLOCKED"}),
        ),
        (Platform::Linux, Some(format @ ("deb" | "rpm"))) => (
            "desktop.applications@1",
            json!({"name": name, "action": "remove", "format": format, "package_name": package}),
        ),
        (Platform::Freebsd, Some("pkg")) => (
            "freebsd.pkg_package@1",
            json!({"name": name, "action": "remove", "package_name": package}),
        ),
        _ => return Err(bad("MyDM can't remove this kind of package")),
    })
}

/// The package behind an app key: `deb:htop` is htop; Android keys are the package itself.
fn package_of(app: &InstalledApp) -> &str {
    match app.platform.as_str() {
        "linux" | "freebsd" => app
            .app_key
            .split_once(':')
            .map_or(app.app_key.as_str(), |(_, p)| p),
        _ => &app.app_key,
    }
}

/// `remove-<name>`, made of what a setting id takes, not used by another setting of the policy.
fn setting_id(name: &str, settings: &[Setting]) -> String {
    let mut slug = String::new();
    for c in name.to_ascii_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c);
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let base: String = format!("remove-{}", slug.trim_end_matches('-'))
        .chars()
        .take(90)
        .collect();
    let mut id = base.clone();
    let mut n = 2;
    while settings.iter().any(|s| s.id == id) {
        id = format!("{base}-{n}");
        n += 1;
    }
    id
}

#[derive(Deserialize)]
pub struct RemoveInstalled {
    platform: Platform,
    /// The app as `GET /api/v1/installed-apps` names it.
    app_key: String,
    policy_id: Uuid,
    /// Windows: also other versions, where the installed name holds the version.
    #[serde(default)]
    other_versions: bool,
    /// Take the policy's own settings that install or offer the app out of it.
    #[serde(default)]
    replace: bool,
    /// Give the groups that have the policy's newest version the new one.
    #[serde(default)]
    move_groups: bool,
    /// Only say what would happen; nothing is published.
    #[serde(default)]
    dry_run: bool,
}

/// An installed app the removal reaches.
#[derive(Debug, Serialize)]
pub struct Reached {
    app_key: String,
    name: String,
    publisher: Option<String>,
    /// Devices that have it, all groups.
    devices: i64,
    /// Devices that have it in groups with this policy.
    policy_devices: i64,
}

/// A group with the policy.
#[derive(Debug, Serialize)]
pub struct PolicyGroup {
    id: Uuid,
    name: String,
    /// The version it has now.
    version: i64,
    /// It gets the new version when groups are moved: it has the newest one now.
    moves: bool,
}

/// A policy of the same groups that installs or offers the app.
#[derive(Debug, Serialize)]
pub struct Conflict {
    policy_id: Uuid,
    policy_name: String,
    group_name: String,
}

/// What `POST /api/v1/installed-apps/remove` did, or with `dry_run` would do.
#[derive(Debug, Serialize)]
pub struct Removal {
    policy_id: Uuid,
    policy_name: String,
    /// The published version; absent for a dry run.
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<i64>,
    setting_type: String,
    setting_id: String,
    /// Windows: the installed names it removes, `*` for any text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pattern: Option<String>,
    reaches: Vec<Reached>,
    /// The policy's settings that install or offer the app, taken out with `replace`.
    replaces: Vec<String>,
    /// Policies that would put the app back; publishing is refused while there are any.
    conflicts: Vec<Conflict>,
    /// The setting that removes the app already, if any; publishing is refused then.
    #[serde(skip_serializing_if = "Option::is_none")]
    already: Option<String>,
    groups: Vec<PolicyGroup>,
    /// Groups that got the new version.
    moved: usize,
}

async fn fleet(
    st: &AppState,
    platform: &str,
    groups: Option<&[Uuid]>,
    q: Option<&str>,
    include_os: bool,
) -> ApiResult<Vec<InstalledApp>> {
    Ok(mdm_db::inventory::installed_apps(
        &st.pool,
        st.tenant_id,
        groups,
        Some(platform),
        q,
        include_os,
        false,
        crate::app_family::known_linux_packages(),
        false,
        10_000,
    )
    .await?)
}

/// MyDM's own packages: removing one would end the device's management.
fn own(app: &InstalledApp) -> bool {
    let is = |s: &str| {
        let s = s.to_lowercase();
        s.starts_with("mydm ") || s.starts_with("mydm-agent")
    };
    app.app_key == ANDROID_AGENT || is(&app.name) || is(package_of(app))
}

/// `POST /api/v1/installed-apps/remove`: publish the policy's next version with a setting that
/// uninstalls an app devices report and keeps it uninstalled. `409` when the policy removes it
/// already, installs it (without `replace`), or shares a group with a policy that installs it.
pub async fn remove_installed(
    State(st): State<AppState>,
    Json(b): Json<RemoveInstalled>,
) -> ApiResult<(StatusCode, Json<Removal>)> {
    check_len("app_key", Some(&b.app_key), 500)?;
    let platform = b.platform.as_str();
    let mine = crate::rbac::scope();
    let app = fleet(&st, platform, mine.as_deref(), Some(&b.app_key), true)
        .await?
        .into_iter()
        .find(|a| a.app_key == b.app_key)
        .ok_or(ApiError::NotFound)?;
    if own(&app) {
        return Err(ApiError::Conflict(
            "this is MyDM's own agent: unenroll a device to remove it".into(),
        ));
    }
    let listed = fleet(&st, platform, mine.as_deref(), Some(&b.app_key), false).await?;
    if !listed.iter().any(|a| a.app_key == b.app_key) {
        return Err(ApiError::Conflict(format!(
            "{} looks like a part of the system, which other programs may need: if it is an app, link it to its package or add it to the catalog first",
            app.name
        )));
    }
    let versions: Vec<String> = app
        .versions
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v["version"].as_str())
        .filter(|v| !v.is_empty())
        .map(String::from)
        .collect();
    let pattern = match b.platform {
        Platform::Windows => {
            Some(program_pattern(&app.name, &versions, b.other_versions).map_err(bad)?)
        }
        _ => None,
    };
    let (setting_type, value) = removal(&app, b.platform, pattern.as_deref())?;
    let reached = |a: &InstalledApp| match &pattern {
        Some(p) => like(a.name.trim(), p),
        None => a.app_key == b.app_key,
    };

    // Which policies bring the app: by its name or package, and by the tracked app it is linked to.
    let links = mdm_db::app_discovery::links(&st.pool, st.tenant_id).await?;
    let sources = mdm_db::app_updates::all_sources(&st.pool, st.tenant_id).await?;
    let everywhere: Vec<InstalledApp> = fleet(
        &st,
        platform,
        mine.as_deref(),
        pattern.is_none().then_some(b.app_key.as_str()),
        true,
    )
    .await?
    .into_iter()
    .filter(|a| reached(a))
    .collect();
    if everywhere.iter().any(own) {
        return Err(ApiError::Conflict(
            "this would also remove MyDM's own agent".into(),
        ));
    }
    let targets: Vec<Target> = everywhere
        .iter()
        .map(|a| Target {
            platform: b.platform,
            name: device_name(a, b.platform),
            entry: a.app_key.strip_prefix("win:").map(String::from),
            apps: links
                .iter()
                .filter(|l| l.platform == platform && l.app_key == a.app_key)
                .filter_map(|l| sources.iter().find(|s| s.id == l.source_id))
                .map(|s| s.app_id.to_string())
                .collect(),
        })
        .collect();
    let brings_it = |s: &Setting| targets.iter().any(|t| brings(s, t));

    let me = actor();
    let mut tx = st.pool.begin().await?;
    let policy = policies::get(&st.pool, st.tenant_id, b.policy_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    crate::policy::refuse_managed(&mut tx, &st, b.policy_id).await?;
    let latest = policies::versions(&st.pool, st.tenant_id, b.policy_id)
        .await?
        .into_iter()
        .next();
    // A stacked policy's settings come from its layers: this one would be lost at the next refresh.
    if let Some(v) = &latest {
        if mdm_db::policy_stacks::stack_of(&mut tx, st.tenant_id, b.policy_id, v.version)
            .await?
            .is_some()
        {
            return Err(ApiError::Conflict(
                "this policy is built on others: remove the app through a policy with settings of its own"
                    .into(),
            ));
        }
    }
    let newest = latest.as_ref().map(|v| v.version);
    let mut settings = match latest {
        Some(v) => crate::app_updates::payload_of(&v.envelope)?.settings,
        None => vec![],
    };
    let already = settings
        .iter()
        .find(|s| {
            targets
                .iter()
                .any(|t| t.name == device_name(&app, b.platform) && removes(s, t))
        })
        .map(|s| s.id.clone());
    let replaces: Vec<String> = settings
        .iter()
        .filter(|s| brings_it(s))
        .map(|s| s.id.clone())
        .collect();

    // The groups with this policy, and what their other policies bring.
    let names = policies::list(&st.pool, st.tenant_id).await?;
    let mut groups = vec![];
    let mut conflicts: Vec<Conflict> = vec![];
    for (id, name, version) in policies::groups_with(&st.pool, st.tenant_id, b.policy_id).await? {
        for env in policies::assigned_envelopes(&st.pool, st.tenant_id, id).await? {
            let p = crate::app_updates::payload_of(&env)?;
            if p.policy_id == b.policy_id
                || conflicts.iter().any(|c| c.policy_id == p.policy_id)
                || !p.settings.iter().any(&brings_it)
            {
                continue;
            }
            conflicts.push(Conflict {
                policy_id: p.policy_id,
                policy_name: names
                    .iter()
                    .find(|n| n.id == p.policy_id)
                    .map_or_else(|| p.policy_id.to_string(), |n| n.name.clone()),
                group_name: name.clone(),
            });
        }
        groups.push(PolicyGroup {
            id,
            name,
            version,
            moves: Some(version) == newest,
        });
    }
    let group_ids: Vec<Uuid> = groups.iter().map(|g| g.id).collect();
    let in_policy = fleet(
        &st,
        platform,
        Some(&group_ids),
        pattern.is_none().then_some(b.app_key.as_str()),
        true,
    )
    .await?;
    let reaches: Vec<Reached> = everywhere
        .iter()
        .map(|a| Reached {
            app_key: a.app_key.clone(),
            name: a.name.clone(),
            publisher: a.publisher.clone(),
            devices: a.devices,
            policy_devices: in_policy
                .iter()
                .find(|p| p.app_key == a.app_key)
                .map_or(0, |p| p.devices),
        })
        .collect();
    let mut out = Removal {
        policy_id: b.policy_id,
        policy_name: policy.name,
        version: None,
        setting_type: setting_type.into(),
        setting_id: String::new(),
        pattern,
        reaches,
        replaces,
        conflicts,
        already,
        groups,
        moved: 0,
    };
    if b.dry_run {
        out.setting_id = setting_id(&app.name, &settings);
        return Ok((StatusCode::OK, Json(out)));
    }
    if let Some(id) = &out.already {
        return Err(ApiError::Conflict(format!(
            "this policy removes {} already (setting {id})",
            app.name
        )));
    }
    if let Some(c) = out.conflicts.first() {
        return Err(ApiError::Conflict(format!(
            "the policy {} installs {} on the group {}, so devices would install and remove it in turns: take it out of that policy first",
            c.policy_name, app.name, c.group_name
        )));
    }
    if !out.replaces.is_empty() {
        if !b.replace {
            return Err(ApiError::Conflict(format!(
                "this policy installs {} (setting {}): send replace to take that out",
                app.name, out.replaces[0]
            )));
        }
        settings.retain(|s| !brings_it(s));
    }
    out.setting_id = setting_id(&app.name, &settings);
    settings.push(Setting {
        setting_type: setting_type.into(),
        id: out.setting_id.clone(),
        platforms: vec![b.platform],
        scope: Default::default(),
        value,
    });
    let published =
        crate::policy::sign_policy_version(&st, &mut tx, b.policy_id, settings, &me).await?;
    if b.move_groups {
        let move_to: Vec<Uuid> = out
            .groups
            .iter()
            .filter(|g| g.moves)
            .map(|g| g.id)
            .collect();
        crate::app_updates::may_move_groups(&move_to)?;
        for g in &move_to {
            let items: Vec<(Uuid, i64, i32)> = policies::assignments(&mut tx, st.tenant_id, *g)
                .await?
                .into_iter()
                .map(|a| {
                    let v = if a.policy_id == b.policy_id {
                        published.version
                    } else {
                        a.version
                    };
                    (a.policy_id, v, a.priority)
                })
                .collect();
            crate::policy::sign_group_assignments(&st, &mut tx, *g, &items, &me).await?;
        }
        out.moved = move_to.len();
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "installed_app.remove",
        &format!("policy:{}", b.policy_id),
        json!({"platform": platform, "app_key": b.app_key, "name": app.name,
               "version": published.version, "type": setting_type, "setting_id": out.setting_id,
               "pattern": out.pattern, "replaced": out.replaces, "groups_moved": out.moved}),
    )
    .await?;
    tx.commit().await?;
    out.version = Some(published.version);
    Ok((StatusCode::CREATED, Json(out)))
}

/// What a device finds the app by: the installed name on Windows, else the package.
fn device_name(app: &InstalledApp, platform: Platform) -> String {
    match platform {
        Platform::Windows => app.name.trim().to_string(),
        _ => package_of(app).to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_match_like_the_device() {
        assert!(like("Notepad++ (64-bit x64)", "notepad++ (64-bit x64)"));
        assert!(!like("Notepad++ (64-bit x64)", "Notepad++"));
        assert!(like("WinMerge 2.16.60.2 x64", "WinMerge * x64"));
        assert!(!like("WinMerge 2.16.60.2 x86", "WinMerge * x64"));
        assert!(like("Tool", "Tool*"));
        assert!(like("a b c b d", "a*b*d"));
        // The end must come after what the middle used.
        assert!(!like("abc", "abc*bc"));
    }

    #[test]
    fn names_become_patterns() {
        let v = |s: &str| vec![s.to_string()];
        let p = |n: &str, ver: &str, other| program_pattern(n, &v(ver), other);
        assert_eq!(
            p("7-Zip 24.09 (x64)", "24.09", false).unwrap(),
            "7-Zip 24.09 (x64)"
        );
        assert_eq!(
            p("7-Zip 24.09 (x64)", "24.09", true).unwrap(),
            "7-Zip * (x64)"
        );
        assert_eq!(p("Tool v5.8.0", "5.8.0.1", true).unwrap(), "Tool *");
        // A number that isn't the version stays: Python 3.12 isn't every Python.
        assert_eq!(
            p("Python 3.12 Docs", "9.1", true).unwrap(),
            "Python 3.12 Docs"
        );
        assert_eq!(
            p("Sid Meier's Game", "1", false).unwrap(),
            "Sid Meier*s Game"
        );
        assert_eq!(
            p("Intel® Driver ®™", "1", false).unwrap(),
            "Intel* Driver *"
        );
        assert!(p("R.U.S.E", "1", false).is_err());
        assert!(p("®", "1", false).is_err());
        assert!(like("Sid Meier's Game", "Sid Meier*s Game"));
    }

    fn s(ty: &str, platform: Platform, value: Value) -> Setting {
        Setting {
            setting_type: ty.into(),
            id: "x".into(),
            platforms: vec![platform],
            scope: Default::default(),
            value,
        }
    }

    #[test]
    fn finds_what_brings_and_what_removes_an_app() {
        let t = Target {
            platform: Platform::Windows,
            name: "Notepad++ (64-bit x64)".into(),
            entry: Some("{ABC}".into()),
            apps: vec!["11111111-1111-1111-1111-111111111111".into()],
        };
        let w = |v| s("desktop.applications@1", Platform::Windows, v);
        assert!(brings(
            &w(json!({"display_name": "Notepad++", "display_name_match": "prefix"})),
            &t
        ));
        assert!(!brings(&w(json!({"display_name": "Notepad++"})), &t));
        assert!(!brings(
            &w(json!({"display_name": "Note", "display_name_match": "prefix"})),
            &t
        ));
        assert!(brings(&w(json!({"product_code": "{abc}"})), &t));
        let linked = json!({"mdm": {"app_id": "11111111-1111-1111-1111-111111111111"}});
        assert!(brings(&w(linked.clone()), &t));
        let mut gone = linked;
        gone["action"] = json!("remove");
        assert!(!brings(&w(gone), &t));
        let up = json!({"detect": {"display_names": ["Notepad++"], "match": "prefix"}});
        assert!(brings(
            &s("desktop.app_upgrade@1", Platform::Windows, up),
            &t
        ));
        // An app without an installer, by the name it is listed under.
        let zip = |n: &str| {
            s(
                "windows.archive_app@1",
                Platform::Windows,
                json!({"name": n}),
            )
        };
        assert!(brings(&zip("notepad++ (64-bit x64)"), &t));
        assert!(!brings(&zip("Notepad++"), &t));
        let rm = s(
            "windows.remove_apps@1",
            Platform::Windows,
            json!({"programs": ["Notepad++*"]}),
        );
        assert!(removes(&rm, &t));
        assert_eq!(
            removed_by(
                std::slice::from_ref(&rm),
                &[Platform::Windows],
                &json!({"display_name": "Notepad++ (64-bit x64)"})
            ),
            Some("x")
        );
        assert_eq!(
            removed_by(
                &[rm],
                &[Platform::Linux],
                &json!({"package_name": "Notepad++"})
            ),
            None
        );
    }

    #[test]
    fn ids_are_the_apps_own() {
        assert_eq!(
            setting_id("Notepad++ (64-bit x64)", &[]),
            "remove-notepad-64-bit-x64"
        );
        let mut one = s("windows.remove_apps@1", Platform::Windows, json!({}));
        one.id = "remove-tool".into();
        assert_eq!(setting_id("Tool", &[one]), "remove-tool-2");
    }
}
