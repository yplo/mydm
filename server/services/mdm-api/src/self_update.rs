// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Apps that update themselves (docs/design/app-provenance-tracing.md): while an allow list has the
//! rule `self_update`, it holds entries that keep its apps allowed in every version. Nothing is
//! known about any app beforehand: signer and product come from the programs that MyDM's own
//! installs of the app brought to devices; on Linux it is the package. Publisher entries already on
//! the list get a copy that says the app updates itself.
//!
//! The entries wait in the draft until somebody publishes the list. Once an app has some, another
//! publisher is never added, and one an admin removed stays removed until the rule is added again.
//! Security path: this decides what may run on devices.

use crate::AppState;
use mdm_core::app_control::{
    is_remote_access, self_update_rule, AutoRule, ProgramIdentity, Rule, RuleKind,
};
use mdm_core::provenance::{Channel, Signer, Trace};
use mdm_db::{app_control as db, audit, trace_learning};
use mdm_http::ApiResult;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use uuid::Uuid;

pub(crate) const SOURCE: &str = "auto:self_update";
/// How the decision keys of removed entries start.
pub(crate) const KEY: &str = "self_update:";

/// The decision key under which a list remembers that such an entry was removed.
pub(crate) fn key(r: &Rule) -> String {
    let part = |v: &Option<String>| v.as_deref().unwrap_or_default().to_lowercase();
    format!(
        "{KEY}{}:{}:{}:{}",
        r.app_id.map(|a| a.to_string()).unwrap_or_default(),
        part(&r.publisher),
        part(&r.product),
        part(&r.package)
    )
}

/// The rules one install of the app gives. Only what came with the package counts, signed by the
/// app's own publisher: an app brings along programs of others.
fn from_install(windows: bool, app: Uuid, t: &Trace) -> Vec<Rule> {
    if !windows {
        return t
            .app_key
            .split_once(':')
            .filter(|(k, name)| matches!(*k, "deb" | "rpm" | "apk") && !name.is_empty())
            .map(|(_, name)| Rule {
                app_id: Some(app),
                ..Rule::package(name, None)
            })
            .into_iter()
            .collect();
    }
    let programs: Vec<(&str, &str, &str)> = t
        .programs
        .iter()
        .flatten()
        .filter(|p| !p.later && p.scan.as_ref().is_none_or(|s| s.found.is_none()))
        .filter_map(|p| {
            let s = p.signed.as_ref()?;
            Some((
                p.path.as_str(),
                s.publisher.as_deref()?,
                s.product.as_deref().unwrap_or_default(),
            ))
        })
        .collect();
    let own = match &t.app_signer {
        Some(Signer::By(s)) => Some(s.clone()),
        Some(Signer::Unsigned) => None,
        None => {
            let mut count: BTreeMap<&str, usize> = BTreeMap::new();
            for (_, publisher, _) in &programs {
                *count.entry(*publisher).or_default() += 1;
            }
            count
                .into_iter()
                .max_by_key(|(_, n)| *n)
                .map(|(s, _)| s.to_string())
        }
    };
    let Some(own) = own else {
        return vec![];
    };
    let mut out: Vec<Rule> = vec![];
    for (path, publisher, product) in programs {
        let p = ProgramIdentity {
            path: Some(path.into()),
            file_name: path.rsplit('\\').next().map(String::from),
            signed: true,
            publisher: Some(publisher.into()),
            product: Some(product.into()),
            ..Default::default()
        };
        if !publisher.eq_ignore_ascii_case(&own) || is_remote_access(&p) {
            continue;
        }
        if let Some(r) = self_update_rule(app, publisher, product) {
            if !out.iter().any(|o| key(o) == key(&r)) {
                out.push(r);
            }
        }
    }
    out
}

/// What is to be added for an app: not what is there or was removed, and only from one publisher,
/// the one it has entries of.
fn missing(found: &[Rule], there: &[&Rule], removed: &BTreeSet<String>) -> Vec<Rule> {
    let known: BTreeSet<String> = there.iter().map(|r| key(r)).collect();
    let by = |r: &Rule| r.publisher.as_ref().map(|p| p.to_lowercase());
    let publisher = there
        .first()
        .map(|r| by(r))
        .or_else(|| found.first().map(by));
    found
        .iter()
        .filter(|r| !known.contains(&key(r)) && !removed.contains(&key(r)))
        .filter(|r| Some(by(r)) == publisher)
        .cloned()
        .collect()
}

/// Brings the list's entries for self-updating apps in line with its rule and what devices report.
pub(crate) async fn sync(st: &AppState, list: &db::AppList, me: &str) -> ApiResult<()> {
    if list.kind != "allow" || list.platform == "android" {
        return Ok(());
    }
    let windows = list.platform == "windows";
    let mut conn = st.pool.acquire().await?;
    let only = chosen(&mut conn, list.id).await?;
    let entries = db::entries(&mut conn, list.id).await?;
    drop(conn);
    if only.is_none() && !entries.iter().any(|e| e.source == SOURCE) {
        return Ok(());
    }
    let ids: Vec<Uuid> = selected(&only, &entries).into_keys().collect();
    let mut found: HashMap<Uuid, Vec<Rule>> = HashMap::new();
    if !ids.is_empty() {
        let packages = trace_learning::delivered_packages(&st.pool, st.tenant_id, &ids).await?;
        trace_learning::each_trace(
            &st.pool,
            st.tenant_id,
            &list.platform,
            &ids,
            &[],
            None,
            |_, app, t| {
                // Installed by MyDM from a package approved for this very app.
                let ours = t.channel == Channel::Mdm
                    && t.installer
                        .as_ref()
                        .and_then(|i| i.sha256.as_ref())
                        .is_some_and(|s| packages.contains(&(app, s.to_lowercase())));
                if ours {
                    let all = found.entry(app).or_default();
                    for r in from_install(windows, app, &t) {
                        if !all.iter().any(|o| key(o) == key(&r)) {
                            all.push(r);
                        }
                    }
                }
            },
        )
        .await?;
    }

    let mut tx = st.pool.begin().await?;
    crate::app_approve::lock(&mut tx, list.id).await?;
    // Read again under the lock: the list may have changed meanwhile.
    let only = chosen(&mut tx, list.id).await?;
    let entries = db::entries(&mut tx, list.id).await?;
    let apps = selected(&only, &entries);
    let removed: BTreeSet<String> = db::decisions(&mut tx, list.id)
        .await?
        .into_iter()
        .filter(|d| d.state == "ignored")
        .map(|d| d.identity_key)
        .collect();
    let copies = if windows && only.as_ref().is_some_and(Vec::is_empty) {
        copies(&entries)
    } else {
        vec![]
    };
    let mut gone = vec![];
    for e in entries.iter().filter(|e| e.source == SOURCE) {
        let r = &e.rule.0;
        let wanted = r.app_id.is_some_and(|a| apps.contains_key(&a))
            || copies.iter().any(|(_, c)| key(c) == key(r));
        if !wanted {
            db::remove_entry(&mut tx, list.id, &e.id).await?;
            gone.push(r.describe());
        }
    }
    let there: Vec<&Rule> = entries
        .iter()
        .filter(|e| e.source == SOURCE)
        .map(|e| &e.rule.0)
        .collect();
    let mut add: Vec<(String, Rule)> = vec![];
    for (app, name) in &apps {
        let found = found.get(app).map(Vec::as_slice).unwrap_or_default();
        let own: Vec<&Rule> = there
            .iter()
            .copied()
            .filter(|r| r.app_id == Some(*app))
            .collect();
        add.extend(
            missing(found, &own, &removed)
                .into_iter()
                .map(|r| (name.clone(), r)),
        );
    }
    for (name, r) in copies {
        let k = key(&r);
        if !removed.contains(&k)
            && !there.iter().any(|o| key(o) == k)
            && !add.iter().any(|(_, o)| key(o) == k)
        {
            add.push((name, r));
        }
    }
    let mut added = vec![];
    for (name, rule) in &add {
        if rule.validate(true).is_err() {
            continue;
        }
        let entry = db::NewEntry {
            name,
            action: "allow",
            rule,
            app_key: None,
            notify_on_use: false,
            notify_on_block: true,
            source: SOURCE,
            app_source_id: None,
        };
        if db::add_entry(&mut tx, list.id, entry, me).await?.1 {
            added.push(format!("{name}: {}", rule.describe()));
        }
    }
    if added.is_empty() && gone.is_empty() {
        return Ok(());
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        me,
        "app_list.self_update",
        &format!("app_list:{}", list.id),
        json!({"added": added, "removed": gone}),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// The list's own publisher entries, saying that the app updates itself.
fn copies(entries: &[db::EntryRow]) -> Vec<(String, Rule)> {
    let mut out = vec![];
    for e in entries
        .iter()
        .filter(|e| e.source != SOURCE && e.action == "allow")
    {
        for r in std::iter::once(&e.rule.0).chain(&e.links.0) {
            if r.kind == RuleKind::Publisher && r.file_name.is_none() && r.min_version.is_none() {
                let copy = Rule {
                    self_update: true,
                    ..r.clone()
                };
                out.push((e.name.clone(), copy));
            }
        }
    }
    out
}

/// The apps the list's rule names (empty = everything on it); `None` without the rule.
async fn chosen(conn: &mut sqlx::PgConnection, list: Uuid) -> sqlx::Result<Option<Vec<Uuid>>> {
    Ok(db::auto_rules(conn, list)
        .await?
        .into_iter()
        .find_map(|r| match r.rule.0 {
            AutoRule::SelfUpdate { apps } => Some(apps),
            _ => None,
        }))
}

/// The catalog apps approved on the list that the rule is for, with their names.
fn selected(only: &Option<Vec<Uuid>>, entries: &[db::EntryRow]) -> BTreeMap<Uuid, String> {
    let Some(only) = only else {
        return BTreeMap::new();
    };
    entries
        .iter()
        .filter(|e| e.action == "allow" && e.rule.0.kind == RuleKind::Origin)
        .filter_map(|e| Some((e.rule.0.app_id?, e.name.clone())))
        .filter(|(app, _)| only.is_empty() || only.contains(app))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const APP: Uuid = Uuid::from_u128(7);

    fn trace(signer: Value) -> Trace {
        let p = |path: &str, publisher: &str, product: &str| {
            json!({"path": path, "sha256": "a".repeat(64),
                   "signed": {"publisher": publisher, "product": product}})
        };
        let mut late = p(r"C:\A\late.exe", "Tool Ltd", "Dropped");
        late["later"] = json!(true);
        let mut t = json!({"app_key": "win:Tool", "version": "1", "channel": "mdm", "programs": [
            p(r"C:\A\tool.exe", "Tool Ltd", "Tool"),
            p(r"C:\A\tool2.exe", "Tool Ltd", "Tool"),
            p(r"C:\A\update.exe", "Tool Ltd", "Tool Updater"),
            p(r"C:\A\redist.exe", "Microsoft Corporation", "Microsoft Visual C++"),
            {"path": r"C:\A\plain.exe", "signed": {"product": "Plain"}},
            {"path": r"C:\A\tool.dll"},
            late]});
        if !signer.is_null() {
            t["app_signer"] = signer;
        }
        serde_json::from_value(t).unwrap()
    }

    fn products(r: &[Rule]) -> Vec<&str> {
        r.iter().filter_map(|r| r.product.as_deref()).collect()
    }

    #[test]
    fn signer_and_products_come_from_the_install() {
        for signer in [json!({"by": "Tool Ltd"}), Value::Null] {
            let r = from_install(true, APP, &trace(signer));
            assert_eq!(products(&r), ["Tool", "Tool Updater"]);
            assert!(r.iter().all(|r| r.self_update && r.app_id == Some(APP)));
        }
        // Nothing vouches for the next version of an unsigned app.
        assert!(from_install(true, APP, &trace(json!("unsigned"))).is_empty());
        let mut linux = trace(Value::Null);
        linux.app_key = "deb:tool".into();
        let r = from_install(false, APP, &linux);
        assert_eq!(r[0].package.as_deref(), Some("tool"));
    }

    #[test]
    fn another_publisher_is_never_added_and_removed_stays_removed() {
        let rule = |by: &str, product: &str| self_update_rule(APP, by, product).unwrap();
        let there = rule("Tool Ltd", "Tool");
        let found = [
            there.clone(),
            rule("TOOL LTD", "Tool Updater"),
            rule("Evil Ltd", "Tool"),
        ];
        let none = BTreeSet::new();
        assert_eq!(
            products(&missing(&found, &[&there], &none)),
            ["Tool Updater"]
        );
        let removed = BTreeSet::from([key(&found[1])]);
        assert!(missing(&found, &[&there], &removed).is_empty());
        assert_eq!(missing(&found, &[], &none).len(), 2);
    }
}
