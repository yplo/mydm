// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `/api/v1/os-updates/catalog-policies`: which policies still scan Windows PCs with an older
//! update catalog, and moving them to the newest one, by an admin or, with the setting
//! `os_catalog.update_policies`, by the server after an import
//! (docs/design/windows-updates-from-the-wsus-catalog.md, "Policies follow the catalog"; security
//! path: with that setting the server signs policy versions by itself).
//!
//! What it does is narrow: the new version is the published one with another catalog hash and size
//! in `windows.updates@1` and nothing else, signed as it was. A policy with a draft, groups on an
//! older version, and a stacked policy whose catalog comes from another layer stay where they are.
//! The catalog must be newer than the policy's, still in the content store and signed by Microsoft.

use crate::policy::{refuse_managed, sign_group_assignments, sign_settings};
use crate::{stacks, AppState};
use axum::{extract::State, Json};
use chrono::{DateTime, Utc};
use mdm_core::policy::Setting;
use mdm_core::policy_stack::{ExceptionOp, Stack};
use mdm_db::os_catalog::{self as db, InUse};
use mdm_db::{audit, policies, policy_stacks};
use mdm_http::{ApiError, ApiResult};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use uuid::Uuid;

/// The one major that names a catalog this way; a later one gets its own handling.
const SETTING: &str = "windows.updates@1";

/// How new a catalog is: when Microsoft made it, then when it was imported.
type Age = (Option<DateTime<Utc>>, DateTime<Utc>);

struct Newest {
    sha256: String,
    size: i64,
    path: PathBuf,
}

/// The imported catalogs and how new each is.
struct Catalogs {
    ages: HashMap<String, Age>,
    /// Those a policy may move to, newest first: the file is there, and it is one of the newest
    /// `os_catalog.keep_files`, which no cleanup deletes.
    usable: Vec<Newest>,
}

impl Catalogs {
    async fn load(st: &AppState) -> ApiResult<Catalogs> {
        let rows = mdm_db::os_updates::catalogs(&st.pool, st.tenant_id).await?;
        let ages: HashMap<String, Age> = rows
            .iter()
            .map(|c| {
                let made = c.created.as_deref().and_then(crate::os_updates::parse_time);
                (c.sha256.to_lowercase(), (made, c.imported_at))
            })
            .collect();
        let mut usable = vec![];
        for sha in db::kept_catalogs(&st.pool, st.tenant_id).await? {
            let blob = mdm_db::apps::blob(&st.pool, st.tenant_id, &sha).await?;
            let path = st
                .content
                .as_ref()
                .and_then(|c| c.path(&sha))
                .filter(|p| p.exists());
            if let (Some(b), Some(path)) = (blob, path) {
                usable.push(Newest {
                    sha256: sha,
                    size: b.size,
                    path,
                });
            }
        }
        usable.sort_by_key(|n| std::cmp::Reverse(ages.get(&n.sha256).copied()));
        Ok(Catalogs { ages, usable })
    }

    /// Whether `sha256` is older than `than`; `None` for a catalog that was never imported here.
    fn older(&self, sha256: &str, than: &str) -> Option<bool> {
        let age = self.ages.get(&sha256.to_lowercase())?;
        Some(self.ages.get(than).is_some_and(|t| age < t))
    }
}

fn catalog_of(s: &Setting) -> Option<&str> {
    (s.setting_type == SETTING)
        .then(|| s.value.pointer("/mdm/sha256")?.as_str())
        .flatten()
}

/// Point the settings with an older catalog at `to`; nothing else is touched. Returns how many.
fn put_catalog(settings: &mut [Setting], catalogs: &Catalogs, to: &str, size: i64) -> usize {
    let mut moved = 0;
    for s in settings {
        if catalog_of(s).and_then(|c| catalogs.older(c, to)) == Some(true) {
            s.value["mdm"]["sha256"] = json!(to);
            s.value["mdm"]["size"] = json!(size);
            moved += 1;
        }
    }
    moved
}

/// A stacked policy's stack with the catalog moved in its own settings; `None` when an older
/// catalog in `resolved` (the settings devices get) comes from another layer or an exception.
fn put_in_stack(
    stack: &Value,
    resolved: &[Setting],
    catalogs: &Catalogs,
    to: &str,
    size: i64,
) -> Option<Stack> {
    let mut stack: Stack = serde_json::from_value(stack.clone()).ok()?;
    for s in resolved {
        let Some(sha) = catalog_of(s) else { continue };
        if catalogs.older(sha, to) != Some(true) {
            continue;
        }
        let own = stack
            .own
            .iter()
            .any(|o| o.id == s.id && o.scope == s.scope && catalog_of(o) == Some(sha));
        let patched = stack.exceptions.iter().any(|e| {
            e.id == s.id
                && e.scope == s.scope
                && mdm_core::policy::split_type(&e.setting_type).0 == s.type_name()
                && matches!(&e.op, ExceptionOp::Fields { patch } if patch.get("mdm").is_some())
        });
        if !own || patched {
            return None;
        }
    }
    put_catalog(&mut stack.own, catalogs, to, size);
    Some(stack)
}

/// Why a policy version in use has another catalog than `to`: `ready` (it can be moved),
/// `older_version` (groups were left on it, or a newer version isn't assigned yet), `draft`,
/// `stacked` or `unknown_catalog`. `None`: it has `to`, a newer one, or none.
fn state(
    row: &InUse,
    settings: &[Setting],
    catalogs: &Catalogs,
    to: &Newest,
) -> Option<&'static str> {
    let ages: Vec<Option<bool>> = settings
        .iter()
        .filter_map(catalog_of)
        .map(|sha| catalogs.older(sha, &to.sha256))
        .collect();
    if !ages.contains(&Some(true)) {
        return ages.contains(&None).then_some("unknown_catalog");
    }
    Some(if !row.newest {
        "older_version"
    } else if row.has_draft {
        "draft"
    } else if row
        .stack
        .as_ref()
        .is_some_and(|s| put_in_stack(s, settings, catalogs, &to.sha256, to.size).is_none())
    {
        "stacked"
    } else {
        "ready"
    })
}

#[derive(Serialize)]
pub struct CatalogPolicy {
    policy_id: Uuid,
    name: String,
    /// The version groups have.
    version: i64,
    /// `ready` (**Move now** moves it), `draft` (someone has unpublished changes),
    /// `older_version` (its groups aren't on the policy's newest version), `stacked` (the catalog
    /// comes from a policy or template it is built on) or `unknown_catalog` (it names a catalog
    /// that was never imported here).
    state: &'static str,
    /// The groups with this version, as far as the caller may see them.
    groups: Vec<String>,
}

#[derive(Serialize)]
pub struct CatalogPolicies {
    /// The newest imported catalog whose file is still there; null when there is none.
    newest_sha256: Option<String>,
    /// When Microsoft made it.
    newest_created: Option<DateTime<Utc>>,
    /// The server moves policies by itself (setting `os_catalog.update_policies`).
    automatic: bool,
    /// Assigned policies that don't use the newest catalog.
    items: Vec<CatalogPolicy>,
}

/// `GET /api/v1/os-updates/catalog-policies`: the assigned policies whose Windows updates setting
/// names an older update catalog than the newest imported one, and why each still does.
pub async fn list(State(st): State<AppState>) -> ApiResult<Json<CatalogPolicies>> {
    let catalogs = Catalogs::load(&st).await?;
    let values = st.settings.get(&st.pool, st.tenant_id).await?;
    let scope = crate::rbac::scope();
    let mut items = vec![];
    if let Some(to) = catalogs.usable.first() {
        let mut conn = st.pool.acquire().await?;
        for row in db::versions_in_use(&mut conn, st.tenant_id).await? {
            let settings = crate::app_updates::payload_of(&row.envelope)?.settings;
            let Some(state) = state(&row, &settings, &catalogs, to) else {
                continue;
            };
            let groups = row
                .group_ids
                .iter()
                .zip(row.group_names)
                .filter(|(id, _)| scope.as_ref().is_none_or(|s| s.contains(*id)))
                .map(|(_, name)| name)
                .collect();
            items.push(CatalogPolicy {
                policy_id: row.policy_id,
                name: row.name,
                version: row.version,
                state,
                groups,
            });
        }
    }
    let newest = catalogs.usable.first();
    Ok(Json(CatalogPolicies {
        newest_sha256: newest.map(|n| n.sha256.clone()),
        newest_created: newest.and_then(|n| catalogs.ages.get(&n.sha256)?.0),
        automatic: values.bool("os_catalog.update_policies"),
        items,
    }))
}

#[derive(Serialize)]
pub struct MovedPolicy {
    policy_id: Uuid,
    name: String,
    /// The new version, assigned to the groups that had the one before.
    version: i64,
}

#[derive(Serialize)]
pub struct MovedPolicies {
    /// The catalog they use now; null when there was nothing to move.
    catalog_sha256: Option<String>,
    items: Vec<MovedPolicy>,
}

/// `POST /api/v1/os-updates/catalog-policies`: publish a new version of every policy listed as
/// `ready`, with the newest catalog and otherwise unchanged, and assign it to the same groups.
pub async fn move_now(State(st): State<AppState>) -> ApiResult<Json<MovedPolicies>> {
    if crate::rbac::scope().is_some() || !crate::rbac::grants("group.assign") {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message: "moving policies to the newest catalog changes every group that has them, so it needs group.assign for all groups",
        });
    }
    Ok(Json(move_policies(&st, &crate::rbac::actor()).await?))
}

/// The server's own round: moves what can be moved while `os_catalog.update_policies` is on.
/// Returns how many policies got a new version.
pub async fn follow(st: &AppState) -> ApiResult<usize> {
    let values = st.settings.get(&st.pool, st.tenant_id).await?;
    if !values.bool("os_catalog.update_policies") {
        return Ok(0);
    }
    Ok(move_policies(st, crate::os_catalog::ACTOR)
        .await?
        .items
        .len())
}

/// The newest catalog Microsoft signed (an unsigned one never blocks the others). An uploaded file is imported without that check, so it is
/// made here, on the file as it is now.
async fn signed<'a>(st: &AppState, catalogs: &'a Catalogs) -> ApiResult<&'a Newest> {
    for n in &catalogs.usable {
        let (file, roots) = (n.path.clone(), st.driver_roots.clone());
        let checked = tokio::task::spawn_blocking(move || {
            mdm_feeds::authenticode::verify_cab_file(&file, &roots, Utc::now())
        })
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;
        match checked {
            Ok(_) => return Ok(n),
            Err(e) => {
                tracing::warn!(catalog = %n.sha256, error = %e, "no policy moves to this update catalog")
            }
        }
    }
    Err(unsigned())
}

fn unsigned() -> ApiError {
    ApiError::Conflict(
        "the newest update catalog doesn't carry Microsoft's signature, so no policy was moved to it"
            .into(),
    )
}

async fn move_policies(st: &AppState, actor: &str) -> ApiResult<MovedPolicies> {
    let nothing = MovedPolicies {
        catalog_sha256: None,
        items: vec![],
    };
    let catalogs = Catalogs::load(st).await?;
    // Reading 700 MB for the signature only when a policy waits for it.
    let Some(first) = catalogs.usable.first() else {
        return Ok(nothing);
    };
    let mut any = false;
    {
        let mut conn = st.pool.acquire().await?;
        for row in db::versions_in_use(&mut conn, st.tenant_id).await? {
            let settings = crate::app_updates::payload_of(&row.envelope)?.settings;
            any |= state(&row, &settings, &catalogs, first) == Some("ready");
        }
    }
    if !any {
        return Ok(nothing);
    }
    let to = signed(st, &catalogs).await?;

    let mut tx = st.pool.begin().await?;
    // Shared with app-update rollouts, which move the same assignments.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('mdm.app_updates.rollout'))")
        .execute(&mut *tx)
        .await?;
    let bases = policy_stacks::current_bases(&st.pool, st.tenant_id).await?;
    let mut items = vec![];
    // Policy -> (the version its groups have, the new one).
    let mut moved: BTreeMap<Uuid, (i64, i64)> = BTreeMap::new();
    let mut groups: BTreeSet<Uuid> = BTreeSet::new();
    for row in db::versions_in_use(&mut tx, st.tenant_id).await? {
        let mut settings = crate::app_updates::payload_of(&row.envelope)?.settings;
        if state(&row, &settings, &catalogs, to) != Some("ready") {
            continue;
        }
        match refuse_managed(&mut tx, st, row.policy_id).await {
            Ok(()) => {}
            // Kept by another part of MyDM, which publishes it.
            Err(ApiError::Conflict(_)) => continue,
            Err(e) => return Err(e),
        }
        let stack = row
            .stack
            .as_ref()
            .and_then(|s| put_in_stack(s, &settings, &catalogs, &to.sha256, to.size));
        put_catalog(&mut settings, &catalogs, &to.sha256, to.size);
        let p = sign_settings(st, &mut tx, row.policy_id, settings, actor).await?;
        if p.version != row.version + 1 {
            return Err(ApiError::Conflict(
                "a policy was published meanwhile; try again".into(),
            ));
        }
        if let Some(stack) = stack {
            // Still built from the same versions of the same layers: nothing is resolved again.
            let loaded = stacks::Loaded {
                layers: vec![],
                bases: bases
                    .iter()
                    .filter(|b| b.policy_id == row.policy_id)
                    .cloned()
                    .collect(),
                stack,
            };
            stacks::record(st, &mut tx, row.policy_id, p.version, &loaded, actor).await?;
        }
        moved.insert(row.policy_id, (row.version, p.version));
        groups.extend(row.group_ids);
        items.push(MovedPolicy {
            policy_id: row.policy_id,
            name: row.name,
            version: p.version,
        });
    }
    for group_id in groups {
        policies::lock_group(&mut tx, st.tenant_id, group_id).await?;
        let mut any = false;
        let assigned: Vec<(Uuid, i64, i32)> =
            policies::assignments(&mut tx, st.tenant_id, group_id)
                .await?
                .into_iter()
                .map(|a| {
                    let to = moved
                        .get(&a.policy_id)
                        .filter(|(from, _)| *from == a.version);
                    any |= to.is_some();
                    (a.policy_id, to.map_or(a.version, |(_, to)| *to), a.priority)
                })
                .collect();
        if any {
            sign_group_assignments(st, &mut tx, group_id, &assigned, actor).await?;
        }
    }
    if moved.is_empty() && to.sha256 != first.sha256 {
        return Err(unsigned());
    }
    if !moved.is_empty() {
        audit::append(
            &mut tx,
            st.tenant_id,
            actor,
            "os_updates.policies_moved",
            &format!("catalog:{}", to.sha256),
            json!({"policies": items.iter().map(|i| json!({"policy_id": i.policy_id, "version": i.version})).collect::<Vec<_>>()}),
        )
        .await?;
    }
    tx.commit().await?;
    // Stacks that follow a moved policy get a draft, as after any publish. One at a time, after
    // the commit: it looks for drafts and versions that are committed.
    for (id, (_, version)) in &moved {
        let mut tx = st.pool.begin().await?;
        stacks::after_publish(st, &mut tx, *id, *version, actor).await?;
        tx.commit().await?;
    }
    Ok(MovedPolicies {
        catalog_sha256: (!items.is_empty()).then(|| to.sha256.clone()),
        items,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn catalogs() -> Catalogs {
        let day = |d: u32| {
            format!("2026-12-{d:02}T00:00:00Z")
                .parse::<DateTime<Utc>>()
                .ok()
        };
        // `old` was imported again after `new`; `undated` says nothing about its age.
        let ages = [
            ("old", (day(1), day(20).unwrap())),
            ("new", (day(8), day(9).unwrap())),
            ("undated", (None, day(21).unwrap())),
        ];
        Catalogs {
            ages: ages.map(|(s, a)| (s.to_string(), a)).into(),
            usable: vec![],
        }
    }

    fn updates(id: &str, sha: &str) -> Setting {
        serde_json::from_value(json!({
            "type": SETTING, "id": id,
            "value": {"defer_days": 5, "mdm": {"sha256": sha, "size": 1, "note": "kept"}}
        }))
        .unwrap()
    }

    #[test]
    fn only_an_older_catalog_is_replaced() {
        let c = catalogs();
        assert_eq!(c.older("old", "new"), Some(true));
        assert_eq!(c.older("new", "old"), Some(false));
        assert_eq!(c.older("new", "new"), Some(false));
        assert_eq!(c.older("undated", "old"), Some(true));
        assert_eq!(c.older("elsewhere", "new"), None);

        let mut other = updates("c", "old");
        other.setting_type = "windows.updates@2".into();
        let mut all = vec![updates("a", "old"), updates("b", "elsewhere"), other];
        let before = all.clone();
        assert_eq!(put_catalog(&mut all, &c, "new", 7), 1);
        assert_eq!(
            all[0].value,
            json!({"defer_days": 5, "mdm": {"sha256": "new", "size": 7, "note": "kept"}})
        );
        assert_eq!(all[1..], before[1..]);
        assert_eq!(put_catalog(&mut all, &c, "old", 7), 0, "never back");
    }

    #[test]
    fn a_stack_moves_only_its_own_catalog() {
        let c = catalogs();
        let resolved = [updates("a", "old")];
        let own = json!({"layers": [{"kind": "own"}], "own": [updates("a", "old")]});
        let moved = put_in_stack(&own, &resolved, &c, "new", 7).unwrap();
        assert_eq!(catalog_of(&moved.own[0]), Some("new"));
        // From a layer below, or put there by an exception.
        let below = json!({"layers": [{"kind": "own"}], "own": []});
        assert!(put_in_stack(&below, &resolved, &c, "new", 7).is_none());
        let mut patched = own.clone();
        patched["exceptions"] = json!([{"type": SETTING, "id": "a", "op": "fields",
            "patch": {"mdm": {"sha256": "old"}}, "reason": "test"}]);
        assert!(put_in_stack(&patched, &resolved, &c, "new", 7).is_none());
    }
}
