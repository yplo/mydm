// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Catalog apps approved in app control by where they come from
//! (docs/design/app-provenance-tracing.md, "Step 1: install-origin trust in app control").
//!
//! Every allow list with the Catalog rule gets one entry per catalog app of its platform that MyDM
//! can install: feed, install and the device's app list are one chain, and the entry follows it.
//! - Windows and Linux: an `origin` rule, matching what the agent itself installed for this app;
//! - Android: the package with the certificate of its approved versions (Android itself refuses an
//!   update from another signer), or for a Play app the package as long as Play installed it.
//!
//! [`after_add`] runs when an app was added and when a list gets the rule; app control's `tick`
//! runs [`reconcile`] every 15 minutes (an F-Droid app's certificate is only known once a version
//! is approved). The list and the policies using it are published at once only for a caller who
//! may do that by hand, and only when the list holds no other unpublished change; otherwise the
//! entry waits in the draft. Removing an entry is remembered per list (decision `ignored` under
//! `app:<id>`), so it never comes back by itself; `POST /api/v1/apps/{id}/approve` undoes that.
//! Security path: this decides what may run on devices.

use crate::app_block::{
    block_lists, blocks, names_app, package_name, publish_and_move, ListChange, ListChanges,
};
use crate::app_control::unscoped;
use crate::rbac::{actor, grants, scope};
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use mdm_core::app_control::{AutoRule, Entry, Rule, RuleKind};
use mdm_db::app_updates::Source;
use mdm_db::apps::App;
use mdm_db::{app_control as db, audit};
use mdm_http::{ApiError, ApiResult};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use uuid::Uuid;

/// The decision key under which a list remembers that an app's approval was removed.
pub(crate) fn decision_key(app: Uuid) -> String {
    format!("app:{app}")
}

/// Apps whose approval was removed from a list.
pub(crate) fn removed_apps<'a>(
    decisions: impl IntoIterator<Item = &'a db::Decision>,
) -> BTreeSet<Uuid> {
    decisions
        .into_iter()
        .filter(|d| d.state == "ignored")
        .filter_map(|d| d.identity_key.strip_prefix("app:")?.parse().ok())
        .collect()
}

/// Whether this caller could publish the list and move the policies and groups by hand.
pub(crate) fn may_publish() -> bool {
    scope().is_none()
        && ["app_control.manage", "policy.publish", "group.assign"]
            .iter()
            .all(|p| grants(p))
}

fn may_approve() -> ApiResult<()> {
    unscoped()?;
    if !grants("app_control.manage") {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message: "approving an app changes an app list, which needs app_control.manage",
        });
    }
    Ok(())
}

/// The rules that allow an app; empty while MyDM has nothing to install for it (an app only known
/// from devices) or no approved version names its certificate yet.
async fn rules_for(st: &AppState, app: &App, sources: &[&Source]) -> ApiResult<Vec<Rule>> {
    if app.platform != "android" {
        return Ok(if sources.is_empty() {
            vec![]
        } else {
            vec![Rule::origin(app.id)]
        });
    }
    let package = package_name(app, sources);
    if app.identifier.starts_with(crate::play::PREFIX) {
        return Ok(vec![Rule::store_app(app.id, &package)]);
    }
    let mut certs: BTreeSet<String> = BTreeSet::new();
    for v in mdm_db::apps::versions(&st.pool, st.tenant_id, app.id).await? {
        certs.extend(v.signing_cert_sha256);
    }
    for s in sources {
        for v in mdm_db::app_updates::upstream_versions(&st.pool, st.tenant_id, s.id).await? {
            if v.status == "approved" {
                certs.extend(
                    v.setting
                        .as_ref()
                        .and_then(|x| x["mdm"]["signingCertSha256"].as_str())
                        .map(str::to_string),
                );
            }
        }
    }
    Ok(certs
        .into_iter()
        .map(|c| Rule {
            kind: RuleKind::AndroidPackage,
            signing_cert_sha256: Some(c.to_ascii_lowercase()),
            app_id: Some(app.id),
            ..Rule::package(&package, None)
        })
        .collect())
}

/// Whether the draft differs from the newest published version by nothing but catalog approvals
/// (either way), so publishing it publishes no change somebody is still working on. False for a
/// list never published.
async fn only_approvals_pending(
    conn: &mut sqlx::PgConnection,
    tenant: Uuid,
    list: Uuid,
) -> sqlx::Result<bool> {
    let Some((_, v)) = db::version(&mut *conn, tenant, list, None).await? else {
        return Ok(false);
    };
    let draft: Vec<Entry> = db::entries(&mut *conn, list)
        .await?
        .iter()
        .flat_map(db::EntryRow::to_entries)
        .collect();
    let published = &v.entries.0;
    Ok(draft
        .iter()
        .filter(|e| !published.contains(e))
        .chain(published.iter().filter(|e| !draft.contains(e)))
        // Versions learnt from traces wait for an admin unless their rule says otherwise, and what
        // lets an app update itself always does.
        .all(|e| {
            e.rule.app_id.is_some()
                && matches!(e.rule.kind, RuleKind::Origin | RuleKind::AndroidPackage)
        }))
}

pub(crate) async fn lock(conn: &mut sqlx::PgConnection, list: Uuid) -> sqlx::Result<()> {
    sqlx::query("SELECT 1 FROM app_lists WHERE id = $1 FOR UPDATE")
        .bind(list)
        .execute(conn)
        .await?;
    Ok(())
}

/// Adds an app's entries to a list; how many were new.
async fn add(
    conn: &mut sqlx::PgConnection,
    list: Uuid,
    app: &App,
    rules: &[Rule],
    sources: &[&Source],
    via: &str,
    me: &str,
) -> ApiResult<usize> {
    let mut n = 0;
    for rule in rules {
        rule.validate(true).map_err(ApiError::BadRequest)?;
        let (_, created) = db::add_entry(
            &mut *conn,
            list,
            db::NewEntry {
                name: &app.name,
                action: "allow",
                rule,
                app_key: None,
                notify_on_use: false,
                notify_on_block: true,
                source: via,
                app_source_id: sources.first().map(|s| s.id),
            },
            me,
        )
        .await?;
        n += usize::from(created);
    }
    Ok(n)
}

/// Brings every allow list with the Catalog rule up to date with the catalog. Returns the number
/// of entries added.
pub async fn reconcile(st: &AppState, me: &str) -> ApiResult<usize> {
    let mut lists = vec![];
    {
        let mut conn = st.pool.acquire().await?;
        for l in db::lists(&st.pool, st.tenant_id, None).await? {
            if l.kind == "allow"
                && db::auto_rules(&mut conn, l.id)
                    .await?
                    .iter()
                    .any(|r| r.rule.0 == AutoRule::Catalog)
            {
                lists.push(l);
            }
        }
    }
    if lists.is_empty() {
        return Ok(0);
    }
    let apps = mdm_db::apps::list_apps(&st.pool, st.tenant_id).await?;
    let all_sources = mdm_db::app_updates::sources(&st.pool, st.tenant_id).await?;
    let blocked = block_lists(st, None).await?;
    let mut wanted: Vec<(&App, Vec<&Source>, Vec<Rule>)> = vec![];
    for app in &apps {
        // An app nobody tracks any more gets no new approval by itself; what it has stays, because
        // devices keep the app.
        if app.untracked_at.is_some() || !lists.iter().any(|l| l.platform == app.platform) {
            continue;
        }
        let sources: Vec<&Source> = all_sources.iter().filter(|s| s.app_id == app.id).collect();
        if blocked.iter().any(|(l, es)| {
            l.platform == app.platform && es.iter().any(|e| blocks(e, app, &sources))
        }) {
            continue;
        }
        let rules = rules_for(st, app, &sources).await?;
        if !rules.is_empty() {
            wanted.push((app, sources, rules));
        }
    }
    let mut total = 0;
    for l in lists {
        let mut tx = st.pool.begin().await?;
        lock(&mut tx, l.id).await?;
        let removed = removed_apps(&db::decisions(&mut tx, l.id).await?);
        let clean = only_approvals_pending(&mut tx, st.tenant_id, l.id).await?;
        let mut names = vec![];
        let mut n = 0;
        for (app, sources, rules) in wanted
            .iter()
            .filter(|(a, ..)| a.platform == l.platform && !removed.contains(&a.id))
        {
            let k = add(&mut tx, l.id, app, rules, sources, "auto:catalog", me).await?;
            if k > 0 {
                names.push(json!({"app_id": app.id, "name": app.name}));
                n += k;
            }
        }
        if n == 0 {
            continue;
        }
        total += n;
        audit::append(
            &mut tx,
            st.tenant_id,
            me,
            "app_list.catalog_approve",
            &format!("app_list:{}", l.id),
            json!({"entries": n, "apps": names.iter().take(50).collect::<Vec<_>>()}),
        )
        .await?;
        let note = match names.as_slice() {
            [one] => format!("Approved {}", one["name"].as_str().unwrap_or("an app")),
            many => format!("Approved {} apps of the catalog", many.len()),
        };
        let move_policies = clean && may_publish();
        if clean && !move_policies && l.publish_mode == "auto" {
            crate::app_control::publish_in(st, &mut tx, l.id, Some(&note), me).await?;
        }
        tx.commit().await?;
        if move_policies {
            publish_and_move(st, l.id, &note).await?;
        }
    }
    Ok(total)
}

/// [`reconcile`] after an app or list was added. What was added stays added when the approval
/// fails (no signing keys yet, say): it is logged, and the entry waits in the list's draft or
/// comes with the next round.
pub async fn after_add(st: &AppState) {
    if let Err(e) = reconcile(st, &actor()).await {
        tracing::warn!(error = ?e, "approving catalog apps in app control failed");
    }
}

/// For `GET /api/v1/apps`, per app: the allow lists that approve it, and the lists its approval
/// was removed from.
pub async fn approvals_by_app(
    st: &AppState,
) -> ApiResult<(HashMap<Uuid, Vec<Value>>, HashMap<Uuid, Vec<Value>>)> {
    let mut approved: HashMap<Uuid, Vec<Value>> = HashMap::new();
    let mut removed: HashMap<Uuid, Vec<Value>> = HashMap::new();
    let mut conn = st.pool.acquire().await?;
    for l in db::lists(&mut *conn, st.tenant_id, None).await? {
        if l.kind != "allow" {
            continue;
        }
        let published: Vec<Entry> = db::version(&mut conn, st.tenant_id, l.id, None)
            .await?
            .map(|(_, v)| v.entries.0)
            .unwrap_or_default();
        for e in db::entries(&mut conn, l.id).await? {
            let Some(app) = e.rule.0.app_id.filter(|_| e.action == "allow") else {
                continue;
            };
            approved.entry(app).or_default().push(json!({
                "list_id": l.id, "list_name": l.name, "entry_id": e.id, "match": e.rule,
                "describe": e.rule.0.describe(), "automatic": e.source.starts_with("auto:"),
                "published": published.iter().any(|p| p.id == e.id && p.rule == e.rule.0),
            }));
        }
        for app in removed_apps(&db::decisions(&mut conn, l.id).await?) {
            removed
                .entry(app)
                .or_default()
                .push(json!({"list_id": l.id, "list_name": l.name}));
        }
    }
    Ok((approved, removed))
}

#[derive(Deserialize, Default)]
pub struct ApproveBody {
    /// Only this allow list; default every allow list of the app's platform.
    #[serde(default)]
    list_id: Option<Uuid>,
}

async fn allow_lists(
    st: &AppState,
    platform: &str,
    only: Option<Uuid>,
) -> ApiResult<Vec<db::AppList>> {
    let lists: Vec<_> = db::lists(&st.pool, st.tenant_id, Some(platform))
        .await?
        .into_iter()
        .filter(|l| l.kind == "allow" && only.is_none_or(|o| o == l.id))
        .collect();
    if lists.is_empty() {
        return Err(match only {
            Some(_) => {
                ApiError::BadRequest("no allow list of this app's platform with that id".into())
            }
            None => ApiError::Conflict(
                "there is no allow list for this platform, so nothing needs approval".into(),
            ),
        });
    }
    Ok(lists)
}

async fn load(st: &AppState, id: Uuid) -> ApiResult<(App, Vec<Source>)> {
    crate::app_block::app_and_sources(st, id).await
}

/// `POST /api/v1/apps/{id}/approve`: allow the app on the allow lists of its platform (again, when
/// its approval was removed) and bring the policies that use them up to date.
pub async fn approve_app(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    body: Option<Json<ApproveBody>>,
) -> ApiResult<(StatusCode, Json<ListChanges>)> {
    may_approve()?;
    let b = body.map(|Json(b)| b).unwrap_or_default();
    let (app, sources) = load(&st, id).await?;
    let sources: Vec<&Source> = sources.iter().collect();
    if let Some((l, _)) = block_lists(&st, Some(&app.platform))
        .await?
        .iter()
        .find(|(_, es)| es.iter().any(|e| blocks(e, &app, &sources)))
    {
        return Err(ApiError::Conflict(format!(
            "{} is blocked on the list {}: unblock it first",
            app.name, l.name
        )));
    }
    let rules = rules_for(&st, &app, &sources).await?;
    if rules.is_empty() {
        return Err(ApiError::Conflict(
            if sources.is_empty() {
                "MyDM has nothing to install for this app: add it from a feed or upload it, or approve it from training data"
            } else {
                "no version of this app is approved yet, so its signer isn't known"
            }
            .into(),
        ));
    }
    let me = actor();
    let mut out = vec![];
    for l in allow_lists(&st, &app.platform, b.list_id).await? {
        let mut tx = st.pool.begin().await?;
        lock(&mut tx, l.id).await?;
        let clean = only_approvals_pending(&mut tx, st.tenant_id, l.id).await?;
        if removed_apps(&db::decisions(&mut tx, l.id).await?).contains(&id) {
            let key = decision_key(id);
            db::decide(
                &mut tx,
                st.tenant_id,
                l.id,
                &key,
                "pending",
                None,
                "manual",
                &me,
            )
            .await?;
        }
        let n = add(&mut tx, l.id, &app, &rules, &sources, "catalog", &me).await?;
        audit::append(
            &mut tx,
            st.tenant_id,
            &me,
            "app.approve",
            &format!("app:{id}"),
            json!({"list_id": l.id, "entries": n, "match": rules}),
        )
        .await?;
        tx.commit().await?;
        out.push(finish(&st, &l, clean, &format!("Approved {}", app.name)).await?);
    }
    Ok((StatusCode::CREATED, Json(ListChanges { lists: out })))
}

/// `DELETE /api/v1/apps/{id}/approve`: take the app off the allow lists it is approved on (`?list_id=` for one) and keep
/// it off: neither the catalog round nor the Catalog rule (by name) adds it again.
pub async fn unapprove_app(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Query(b): Query<ApproveBody>,
) -> ApiResult<Json<ListChanges>> {
    may_approve()?;
    let (app, sources) = load(&st, id).await?;
    let sources: Vec<&Source> = sources.iter().collect();
    let me = actor();
    let mut out = vec![];
    for l in allow_lists(&st, &app.platform, b.list_id).await? {
        let mut tx = st.pool.begin().await?;
        lock(&mut tx, l.id).await?;
        let hits: Vec<String> = db::entries(&mut tx, l.id)
            .await?
            .into_iter()
            // Also what the Catalog rule approved by the app's name (older agents).
            .filter(|e| {
                e.rule.0.app_id == Some(id)
                    || (e.source == "auto:catalog"
                        && e.rule.0.app_id.is_none()
                        && names_app(&e.rule.0, &app, &sources))
            })
            .map(|e| e.id)
            .collect();
        if hits.is_empty() {
            continue;
        }
        let clean = only_approvals_pending(&mut tx, st.tenant_id, l.id).await?;
        for e in &hits {
            db::remove_entry(&mut tx, l.id, e).await?;
        }
        let key = decision_key(id);
        db::decide(
            &mut tx,
            st.tenant_id,
            l.id,
            &key,
            "ignored",
            None,
            "manual",
            &me,
        )
        .await?;
        audit::append(
            &mut tx,
            st.tenant_id,
            &me,
            "app.unapprove",
            &format!("app:{id}"),
            json!({"list_id": l.id, "entries": hits}),
        )
        .await?;
        tx.commit().await?;
        out.push(finish(&st, &l, clean, &format!("Approval of {} removed", app.name)).await?);
    }
    if out.is_empty() {
        return Err(ApiError::NotFound);
    }
    Ok(Json(ListChanges { lists: out }))
}

/// Publishes a list changed by hand where that publishes nothing else.
async fn finish(st: &AppState, l: &db::AppList, clean: bool, note: &str) -> ApiResult<ListChange> {
    let published = clean && may_publish();
    let policies = if published {
        publish_and_move(st, l.id, note).await?
    } else {
        vec![]
    };
    Ok(ListChange {
        list_id: l.id,
        list_name: l.name.clone(),
        published,
        policies,
    })
}
