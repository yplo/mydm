// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Icons of web apps found on their sites (docs/contracts/v1.md §28.3): a lookup is queued when an
//! entry is made or moves to another address, staging reads the site, and this module makes the
//! icon set from what it stored. An uploaded icon is never replaced unless an admin asks. A new
//! icon then goes into the assigned policies that use the web app, as a new signed version in
//! which nothing but the icon changes, when whoever asked for it may publish policies.

use crate::policy::{sign_group_assignments, sign_settings};
use crate::web_apps::store_icons;
use crate::{web_app_icons, AppState};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use mdm_core::policy::Setting;
use mdm_core::web_apps as core;
use mdm_db::{audit, web_apps as db};
use mdm_http::{ApiError, ApiResult};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;
use uuid::Uuid;

const ACTOR: &str = "system:web-app-icons";

/// Whether the caller's change may reach the assigned policies by itself.
pub(crate) fn may_publish() -> bool {
    crate::rbac::grants("policy.publish") && crate::rbac::scope().is_none()
}

/// Why an address isn't looked up, if it isn't.
async fn not_looked_up(st: &AppState, start_url: &str) -> ApiResult<Option<&'static str>> {
    let v = st.settings.get(&st.pool, st.tenant_id).await?;
    Ok(if !v.bool("web_apps.detect_icons") {
        Some("finding icons on sites is turned off (Settings, Web apps); upload an icon instead")
    } else if !start_url.starts_with("https://") {
        Some("icons are only looked up on https:// sites; upload an icon instead")
    } else {
        None
    })
}

/// Look for the entry's icon where that is possible; otherwise forget an earlier lookup.
pub(crate) async fn queue(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    w: &db::WebApp,
    actor: &str,
) -> ApiResult<()> {
    if not_looked_up(st, &w.start_url).await?.is_some() {
        db::drop_lookup(tx, st.tenant_id, w.id).await?;
    } else {
        db::queue_lookup(tx, st.tenant_id, w.id, &w.start_url, may_publish(), actor).await?;
    }
    Ok(())
}

/// `POST /api/v1/web-apps/{id}/icon/detect`: look for the icon on the site again. The icon found
/// replaces the current one, also an uploaded one.
pub async fn detect(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<(StatusCode, Response)> {
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let w = db::get(&mut tx, st.tenant_id, id)
        .await?
        .filter(|w| w.deleted_at.is_none())
        .ok_or(ApiError::NotFound)?;
    if let Some(why) = not_looked_up(&st, &w.start_url).await? {
        return Err(ApiError::Conflict(why.into()));
    }
    queue(&st, &mut tx, &w, &actor).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "web_app.icon_detect",
        &format!("web_app:{id}"),
        json!({"start_url": w.start_url}),
    )
    .await?;
    let w = db::get(&mut tx, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    tx.commit().await?;
    Ok((StatusCode::ACCEPTED, crate::web_apps::with_etag(w)))
}

/// Make icon sets from the files staging stored. Returns how many web apps got a new icon.
pub async fn apply_found(st: &AppState) -> anyhow::Result<usize> {
    let mut n = 0;
    for job in db::found_lookups(&st.pool, st.tenant_id).await? {
        match apply(st, &job).await {
            Ok(true) => n += 1,
            Ok(false) => {}
            Err(e) => {
                let msg = match e {
                    ApiError::BadRequest(m) => m,
                    e => {
                        tracing::warn!(web_app = %job.web_app_id, error = ?e, "web app icon");
                        "the icon could not be stored".into()
                    }
                };
                db::lookup_failed(&st.pool, st.tenant_id, job.request_id, &msg, None).await?;
            }
        }
    }
    Ok(n)
}

async fn apply(st: &AppState, job: &db::LookupJob) -> ApiResult<bool> {
    let cs = crate::apps::store(st)?;
    let mut files = Vec::new();
    for f in &job.candidates.0 {
        // A file that is gone counts as unreadable; the others may do.
        files.push(match cs.path(&f.sha256) {
            Some(p) => tokio::fs::read(p).await.unwrap_or_default(),
            None => vec![],
        });
    }
    let mut tx = st.pool.begin().await?;
    let Some(w) = db::get(&mut tx, st.tenant_id, job.web_app_id)
        .await?
        .filter(|w| w.deleted_at.is_none())
    else {
        db::drop_lookup(&mut tx, st.tenant_id, job.web_app_id).await?;
        tx.commit().await?;
        return Ok(false);
    };
    let (i, set) = found_set(files, w.background_color.clone()).await?;
    let file = &job.candidates.0[i];
    if !db::lookup_applied(&mut tx, st.tenant_id, job.request_id, &file.url).await? {
        return Ok(false);
    }
    let same =
        w.icon_origin == "detected" && w.icon_source_sha256.as_deref() == Some(&*file.sha256);
    if !same {
        let icons = store_icons(st, &mut tx, set, ACTOR).await?;
        let w = db::set_icons(
            &mut tx,
            st.tenant_id,
            w.id,
            Some(&file.sha256),
            "detected",
            &icons,
            job.publish,
        )
        .await?
        .ok_or(ApiError::NotFound)?;
        audit::append(
            &mut tx,
            st.tenant_id,
            ACTOR,
            "web_app.icon",
            &format!("web_app:{}", w.id),
            json!({"source_sha256": file.sha256, "found_at": file.url, "version": w.version}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(!same)
}

/// [`web_app_icons::make_found`] off the async threads.
pub(crate) async fn found_set(
    files: Vec<Vec<u8>>,
    background: Option<String>,
) -> ApiResult<(usize, Vec<web_app_icons::Made>)> {
    tokio::task::spawn_blocking(move || web_app_icons::make_found(&files, background.as_deref()))
        .await
        .map_err(|e| ApiError::Internal(e.into()))?
        .map_err(|e| ApiError::BadRequest(format!("the site's icon can't be used: {e}")))
}

/// Put the new icons into settings that still carry other ones; nothing else is touched. Returns
/// whether anything changed.
fn put_icons(settings: &mut [Setting], new: &HashMap<String, (i64, Value)>) -> bool {
    let mut changed = false;
    for s in settings {
        let android = s.setting_type == core::ANDROID_TYPE;
        if !android && s.setting_type != core::DESKTOP_TYPE {
            continue;
        }
        let Some((version, icons)) = s
            .value
            .pointer("/mdm/app_id")
            .and_then(Value::as_str)
            .and_then(|id| new.get(id))
        else {
            continue;
        };
        if s.value.pointer("/mdm/icons") == Some(icons) {
            continue;
        }
        s.value["mdm"]["icons"] = icons.clone();
        s.value["mdm"]["version"] = json!(version);
        if android {
            s.value["versionCode"] = json!(version);
        }
        changed = true;
    }
    changed
}

/// Publish new icons into the assigned policies that use them. Only where the assigned version is
/// the policy's latest and nobody has a draft of it, so no admin's unfinished work is passed over;
/// the others get the icon with their next version. Returns how many policies got a new version.
pub async fn publish_icons(st: &AppState) -> ApiResult<usize> {
    if db::icons_to_publish(&st.pool, st.tenant_id)
        .await?
        .is_empty()
    {
        return Ok(0);
    }
    let mut tx = st.pool.begin().await?;
    // Shared with app-update rollouts, which move the same assignments.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('mdm.app_updates.rollout'))")
        .execute(&mut *tx)
        .await?;
    let mut new = HashMap::new();
    for (id, version) in db::icons_to_publish(&st.pool, st.tenant_id).await? {
        if let Some(w) = db::get(&mut tx, st.tenant_id, id).await? {
            let icons =
                serde_json::to_value(&w.icons.0).map_err(|e| ApiError::Internal(e.into()))?;
            new.insert(id.to_string(), (w.version, icons));
            if w.version == version {
                db::icon_published(&mut tx, st.tenant_id, id, version).await?;
            }
        }
    }
    let moved = publish_changed(st, &mut tx, ACTOR, |s| put_icons(s, &new)).await?;
    tx.commit().await?;
    Ok(moved)
}

/// Sign a new version of each policy whose assigned version is its latest, that nobody has a draft
/// of and in which `change` changed something, and move its groups to it. The caller holds the lock
/// of app-update rollouts. Returns how many there were.
pub(crate) async fn publish_changed(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    actor: &str,
    change: impl Fn(&mut [Setting]) -> bool,
) -> ApiResult<usize> {
    let latest = db::assigned_latest(tx, st.tenant_id).await?;
    publish_changed_among(st, tx, actor, latest, change).await
}

/// [`publish_changed`] over the given latest versions (policy, version, envelope), assigned to a
/// group or not: a group on one of them moves to the new version.
pub(crate) async fn publish_changed_among(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    actor: &str,
    latest: Vec<(Uuid, i64, Value)>,
    change: impl Fn(&mut [Setting]) -> bool,
) -> ApiResult<usize> {
    let mut moved: BTreeMap<Uuid, (i64, i64)> = BTreeMap::new();
    for (policy_id, version, envelope) in latest {
        let mut settings = crate::app_updates::payload_of(&envelope)?.settings;
        if !change(&mut settings) {
            continue;
        }
        let p = sign_settings(st, tx, policy_id, settings, actor).await?;
        if p.version != version + 1 {
            return Err(ApiError::Conflict(
                "a policy was published meanwhile; trying again".into(),
            ));
        }
        moved.insert(policy_id, (version, p.version));
    }
    if !moved.is_empty() {
        let mut groups: BTreeMap<Uuid, Vec<(Uuid, i64, i32)>> = BTreeMap::new();
        for a in mdm_db::app_updates::assigned_policies(tx, st.tenant_id).await? {
            groups
                .entry(a.group_id)
                .or_default()
                .push((a.policy_id, a.version, a.priority));
        }
        for (group_id, mut items) in groups {
            let mut any = false;
            for it in &mut items {
                if let Some((_, to)) = moved.get(&it.0).filter(|(from, _)| *from == it.1) {
                    it.1 = *to;
                    any = true;
                }
            }
            if any {
                sign_group_assignments(st, tx, group_id, &items, actor).await?;
            }
        }
    }
    Ok(moved.len())
}

/// Both steps, every few seconds: the admin is waiting for the icon in the console.
pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        let mut warned = false;
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            if let Err(e) = apply_found(&st).await {
                tracing::warn!(error = %e, "web app icons");
            }
            // Without signing keys there are no policies; with a failing signer, say so once.
            match publish_icons(&st).await {
                Ok(0) => warned = false,
                Ok(n) => {
                    warned = false;
                    tracing::info!(policies = n, "new web app icons published");
                }
                Err(e) if !warned => {
                    warned = true;
                    tracing::warn!(error = ?e, "web app icons not published; trying again");
                }
                Err(_) => {}
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_icon_of_the_named_web_app_changes() {
        let s = |t: &str, app: &str| Setting {
            setting_type: t.into(),
            id: app.into(),
            scope: Default::default(),
            value: json!({"name": "Old name", "versionCode": 1,
                          "mdm": {"app_id": app, "version": 1, "icons": ["old"]}}),
            platforms: vec![],
        };
        let mut all = vec![
            s(core::DESKTOP_TYPE, "a"),
            s(core::ANDROID_TYPE, "a"),
            s(core::DESKTOP_TYPE, "b"),
            s("desktop.store_app@1", "a"),
        ];
        let before = all.clone();
        let new = HashMap::from([("a".to_string(), (4, json!(["new"])))]);
        assert!(put_icons(&mut all, &new));
        assert_eq!(
            all[0].value,
            json!({"name": "Old name", "versionCode": 1,
                   "mdm": {"app_id": "a", "version": 4, "icons": ["new"]}})
        );
        assert_eq!(all[1].value["versionCode"], 4);
        assert_eq!(all[2].value, before[2].value);
        assert_eq!(all[3].value, before[3].value);
        assert!(!put_icons(&mut all, &new), "nothing left to change");
    }
}
