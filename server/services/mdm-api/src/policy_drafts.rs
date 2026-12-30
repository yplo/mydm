// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Policy drafts (docs/design/policy-drafts-and-install-plans.md, "A. Policy drafts"): at most one
//! unpublished next version per policy, shared by its editors. A draft is never signed, never in
//! a manifest and never sent to a device.
//!
//! - `GET /policies/{id}/draft` (`policy.view`): the draft with the problems a publish would
//!   refuse, and its `ETag`.
//! - `PUT /policies/{id}/draft` (`policy.edit`): save it; problems are listed, never refused, so
//!   work is not lost. `If-Match` with the ETag refuses a save over someone else's (`412`).
//! - `DELETE /policies/{id}/draft` (`policy.edit`): discard.
//! - `POST /policies/{id}/draft/publish` (`policy.publish`): publish as the next version through
//!   the same path as `POST …/versions` (`policy::publish_in`), then delete the draft. A draft
//!   started from an older version than the latest is refused (`409`), so the author compares
//!   and merges first.
//!
//! A version MyDM makes by itself doesn't outdate a draft: [`carry`] puts its change into the
//! draft where the two don't touch the same thing.
//!
//! Audited: `policy.draft_saved` (at most hourly per editor, since the console autosaves),
//! `policy.draft_published`, `policy.draft_discarded`.

use crate::policy::{check_settings, publish_in, PublishVersion, PublishedVersion};
use crate::AppState;
use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use mdm_core::policy::Setting;
use mdm_db::{audit, policies};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

/// Largest draft body kept (the serialized settings).
const MAX_DRAFT_BYTES: usize = 4 << 20;

#[derive(Serialize)]
pub struct DraftOut {
    pub policy_id: Uuid,
    pub settings: Value,
    /// A stacked draft's layers and exceptions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stack: Option<Value>,
    pub base_version: Option<i64>,
    /// The latest published version now; when it is above `base_version` the draft is outdated.
    pub latest_version: Option<i64>,
    pub outdated: bool,
    pub etag: String,
    pub created_by: String,
    pub updated_by: String,
    pub updated_at: chrono::DateTime<chrono::Utc>,
    /// What a publish would refuse, in order.
    pub problems: Vec<String>,
    /// Windows services the draft turns off that need confirming at publish (contract §26.4).
    pub warnings: Vec<String>,
}

#[derive(Deserialize)]
pub struct SaveDraft {
    settings: Vec<Setting>,
    /// The published version the draft starts from; default: the latest now.
    #[serde(default)]
    base_version: Option<i64>,
    /// A stacked policy's layers and exceptions (docs/design/policy-stacking.md).
    #[serde(default)]
    stack: Option<mdm_core::policy_stack::Stack>,
}

#[derive(Deserialize, Default)]
pub struct PublishDraft {
    /// As in `POST …/versions`: the admin accepts the service warnings.
    #[serde(default)]
    confirm_warnings: bool,
    /// As in `POST …/versions`: sign the same content again.
    #[serde(default)]
    sign_again: bool,
}

async fn live_policy(st: &AppState, id: Uuid) -> ApiResult<policies::Policy> {
    policies::get(&st.pool, st.tenant_id, id)
        .await?
        .filter(|p| p.deleted_at.is_none())
        .ok_or(ApiError::NotFound)
}

async fn out(st: &AppState, d: policies::Draft, latest: Option<i64>) -> ApiResult<DraftOut> {
    let body: PublishVersion =
        serde_json::from_value(d.body.0.clone()).map_err(|e| ApiError::Internal(e.into()))?;
    // A stacked draft is checked as what it resolves to.
    let mut stack_problems = vec![];
    let settings = match &body.stack {
        Some(stack) => {
            let mut conn = st.pool.acquire().await?;
            match crate::stacks::load(st, &mut conn, Some(d.policy_id), stack, &body.settings).await
            {
                Ok(loaded) => {
                    let (r, p) = crate::stacks::resolve_loaded(&loaded);
                    stack_problems = p;
                    r.settings
                }
                Err(ApiError::BadRequest(m)) => {
                    stack_problems.push(m);
                    body.settings.clone()
                }
                Err(e) => return Err(e),
            }
        }
        None => body.settings.clone(),
    };
    let mut warnings = crate::policy::service_warnings(&settings);
    warnings.extend(
        crate::cert_trust::check(st, d.policy_id, &settings)
            .await?
            .warnings,
    );
    let (_, mut problems) = match check_settings(st, d.policy_id, settings).await {
        Ok(v) => v,
        Err(ApiError::BadRequest(m)) => (vec![], vec![m]),
        Err(e) => return Err(e),
    };
    stack_problems.append(&mut problems);
    let problems = stack_problems;
    Ok(DraftOut {
        policy_id: d.policy_id,
        settings: d.body.0.get("settings").cloned().unwrap_or(json!([])),
        stack: d.body.0.get("stack").cloned(),
        base_version: d.base_version,
        latest_version: latest,
        outdated: latest.unwrap_or(0) > d.base_version.unwrap_or(0),
        etag: d.etag,
        created_by: d.created_by,
        updated_by: d.updated_by,
        updated_at: d.updated_at,
        problems,
        warnings,
    })
}

fn with_etag(d: DraftOut, status: StatusCode) -> Response {
    let tag = HeaderValue::from_str(&format!("\"{}\"", d.etag)).ok();
    let mut r = (status, Json(d)).into_response();
    if let Some(t) = tag {
        r.headers_mut().insert(header::ETAG, t);
    }
    r
}

/// `GET /api/v1/policies/{id}/draft`.
pub async fn get(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<Response> {
    let p = live_policy(&st, id).await?;
    let d = policies::draft(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(with_etag(
        out(&st, d, p.latest_version).await?,
        StatusCode::OK,
    ))
}

/// `PUT /api/v1/policies/{id}/draft`.
pub async fn save(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(body): Json<SaveDraft>,
) -> ApiResult<Response> {
    let p = live_policy(&st, id).await?;
    let if_match = headers
        .get(header::IF_MATCH)
        .map(|v| {
            v.to_str()
                .map(|s| {
                    s.trim()
                        .trim_start_matches("W/")
                        .trim_matches('"')
                        .to_string()
                })
                .map_err(|_| ApiError::BadRequest("If-Match must be the draft's ETag".into()))
        })
        .transpose()?;
    if body
        .base_version
        .is_some_and(|v| v < 1 || Some(v) > p.latest_version)
    {
        return Err(ApiError::BadRequest(
            "`base_version` must be a published version of this policy".into(),
        ));
    }
    let stored = match &body.stack {
        Some(s) => json!({"settings": body.settings, "stack": s}),
        None => json!({"settings": body.settings}),
    };
    if stored.to_string().len() > MAX_DRAFT_BYTES {
        return Err(ApiError::BadRequest(format!(
            "a draft is at most {} MiB",
            MAX_DRAFT_BYTES >> 20
        )));
    }
    // Nothing to keep, unless an earlier draft is changed back.
    if policies::draft(&st.pool, st.tenant_id, id).await?.is_none() {
        crate::unpublished::refuse_same_draft(&st, &p, &body.settings, body.stack.as_ref()).await?;
    }
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    crate::policy::refuse_managed(&mut tx, &st, id).await?;
    let etag = Uuid::new_v4().simple().to_string();
    let saved = policies::save_draft(
        &mut tx,
        st.tenant_id,
        id,
        &stored,
        body.base_version.or(p.latest_version),
        if_match.as_deref(),
        &etag,
        &actor,
    )
    .await?;
    let (d, created) = match saved {
        Ok(v) => v,
        Err(policies::DraftRefused::Changed(_)) => {
            return Err(ApiError::PreconditionFailed(
                "the draft was saved by someone else since you opened it; reload it".into(),
            ))
        }
    };
    if policies::draft_needs_audit(&mut tx, st.tenant_id, id, &actor).await? {
        audit::append(
            &mut tx,
            st.tenant_id,
            &actor,
            "policy.draft_saved",
            &format!("policy:{id}"),
            json!({"base_version": d.base_version, "settings": body.settings.len(), "created": created}),
        )
        .await?;
    }
    tx.commit().await?;
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok(with_etag(out(&st, d, p.latest_version).await?, status))
}

/// `DELETE /api/v1/policies/{id}/draft`.
pub async fn discard(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<StatusCode> {
    live_policy(&st, id).await?;
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    if !policies::delete_draft(&mut tx, st.tenant_id, id).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "policy.draft_discarded",
        &format!("policy:{id}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Three-way merge of one value: what changed from `before` to `after`, put into `draft`. `None`
/// when both changed the same thing in different ways.
fn merge3(before: &Value, after: &Value, draft: &Value) -> Option<Value> {
    if before == after || after == draft {
        return Some(draft.clone());
    }
    if draft == before {
        return Some(after.clone());
    }
    let (Value::Object(b), Value::Object(a), Value::Object(d)) = (before, after, draft) else {
        return None;
    };
    let mut out = serde_json::Map::new();
    for k in a
        .keys()
        .chain(d.keys())
        .chain(b.keys())
        .collect::<std::collections::BTreeSet<_>>()
    {
        // A missing key and `null` mean the same in a setting.
        let of = |m: &serde_json::Map<String, Value>| m.get(k).cloned().unwrap_or(Value::Null);
        let v = merge3(&of(b), &of(a), &of(d))?;
        if !v.is_null() {
            out.insert(k.clone(), v);
        }
    }
    Some(Value::Object(out))
}

fn app_of(s: &Setting) -> Option<&str> {
    s.value.pointer("/mdm/app_id").and_then(Value::as_str)
}

/// The draft's settings with what a new version changed. A setting the draft took out stays out.
/// `None` when the draft and the version changed the same setting differently, or both added the
/// same app: the author compares them then.
fn carried(before: &[Setting], after: &[Setting], draft: &[Setting]) -> Option<Vec<Setting>> {
    let same = |a: &Setting, b: &Setting| a.setting_type == b.setting_type && a.id == b.id;
    let find = |l: &[Setting], s: &Setting| l.iter().find(|x| same(x, s)).cloned();
    let mut out = vec![];
    for d in draft {
        match (find(before, d), find(after, d)) {
            // Taken out by the new version: only where the draft left it as it was.
            (Some(b), None) if b == *d => {}
            (Some(_), None) => return None,
            (Some(b), Some(a)) => {
                let v = |s: &Setting| serde_json::to_value(s).ok();
                let m = merge3(&v(&b)?, &v(&a)?, &v(d)?)?;
                out.push(serde_json::from_value(m).ok()?);
            }
            (None, Some(a)) if a != *d => return None,
            (None, _) => out.push(d.clone()),
        }
    }
    for a in after {
        if find(before, a).is_none() && find(draft, a).is_none() {
            if app_of(a).is_some() && draft.iter().any(|d| app_of(d) == app_of(a)) {
                return None;
            }
            out.push(a.clone());
        }
    }
    Some(out)
}

/// After MyDM published `version` by itself: bring the policy's draft along when it was up to
/// date and the two don't conflict. Otherwise the draft stays outdated, as after a version a
/// person published. The ETag stays: an editor open meanwhile still saves, with the older base
/// version it names, and is then asked to compare.
pub(crate) async fn carry(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    id: Uuid,
    version: i64,
    actor: &str,
) -> ApiResult<()> {
    let Some(d) = policies::draft_for_update(&mut *tx, st.tenant_id, id).await? else {
        return Ok(());
    };
    // A stacked draft holds layers, not the settings the version was signed with.
    if d.base_version != Some(version - 1) || d.body.0.get("stack").is_some() {
        return Ok(());
    }
    let mut both = vec![];
    for v in [version - 1, version] {
        let Some(row) = policies::version(&mut *tx, st.tenant_id, id, v).await? else {
            return Ok(());
        };
        both.push(crate::app_updates::payload_of(&row.envelope)?.settings);
    }
    let mut body = d.body.0.clone();
    let Ok(draft) = serde_json::from_value::<Vec<Setting>>(body["settings"].clone()) else {
        return Ok(());
    };
    let Some(settings) = carried(&both[0], &both[1], &draft) else {
        return Ok(());
    };
    body["settings"] = json!(settings);
    policies::carry_draft(&mut *tx, st.tenant_id, id, &body, version).await?;
    audit::append(
        &mut *tx,
        st.tenant_id,
        actor,
        "policy.draft_carried",
        &format!("policy:{id}"),
        json!({"version": version, "settings": settings.len()}),
    )
    .await?;
    Ok(())
}

/// `POST /api/v1/policies/{id}/draft/publish`.
pub async fn publish(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    body: Option<Json<PublishDraft>>,
) -> ApiResult<(StatusCode, Json<PublishedVersion>)> {
    let asked = body.map(|b| b.0).unwrap_or_default();
    let p = live_policy(&st, id).await?;
    let mut again = false;
    if let Some(d) = policies::draft(&st.pool, st.tenant_id, id)
        .await?
        .filter(|d| p.latest_version.unwrap_or(0) <= d.base_version.unwrap_or(0))
    {
        let mut body: PublishVersion =
            serde_json::from_value(d.body.0).map_err(|e| ApiError::Internal(e.into()))?;
        body.sign_again = asked.sign_again;
        again = crate::unpublished::refuse_unchanged(&st, id, &body).await?;
    }
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let d = policies::draft_for_update(&mut tx, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if p.latest_version.unwrap_or(0) > d.base_version.unwrap_or(0) {
        return Err(ApiError::Conflict(format!(
            "version {} was published after this draft was started from version {}; compare and merge, then save the draft again",
            p.latest_version.unwrap_or(0),
            d.base_version.unwrap_or(0)
        )));
    }
    let mut body: PublishVersion =
        serde_json::from_value(d.body.0.clone()).map_err(|e| ApiError::Internal(e.into()))?;
    body.confirm_warnings = asked.confirm_warnings;
    let published = publish_in(&st, &mut tx, id, body, &actor).await?;
    if again {
        crate::unpublished::note_signed_again(&st, &mut tx, id, published.version, &actor).await?;
    }
    policies::delete_draft(&mut tx, st.tenant_id, id).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "policy.draft_published",
        &format!("policy:{id}"),
        json!({"version": published.version, "drafted_by": d.updated_by, "base_version": d.base_version}),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(published)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(id: &str, version: &str) -> Setting {
        serde_json::from_value(
            json!({"type": "desktop.applications@1", "id": id, "platforms": ["windows"],
            "value": {"name": id, "version": version, "mdm": {"app_id": format!("app-{id}")}}}),
        )
        .unwrap()
    }
    fn ids(l: &[Setting]) -> Vec<String> {
        l.iter()
            .map(|s| format!("{} {}", s.id, s.value["version"].as_str().unwrap()))
            .collect()
    }

    /// The owner's case (26 Dec 2026): two apps taken out in a draft, then another is approved
    /// and MyDM publishes a version with it.
    #[test]
    fn a_draft_keeps_its_removals_and_takes_the_new_app() {
        let before = [app("git", "1"), app("hwmonitor", "1")];
        let after = [app("git", "2"), app("hwmonitor", "2"), app("cpu-z", "3")];
        let got = carried(&before, &after, &[app("git", "1")]).unwrap();
        assert_eq!(ids(&got), ["git 2", "cpu-z 3"]);
    }

    #[test]
    fn different_fields_merge_and_the_same_field_does_not() {
        let before = [app("git", "1")];
        let after = [app("git", "2")];
        let mut mine = app("git", "1");
        mine.value["uninstall_on_removal"] = json!(true);
        let got = carried(&before, &after, &[mine.clone()]).unwrap();
        assert_eq!(got[0].value["version"], "2");
        assert_eq!(got[0].value["uninstall_on_removal"], true);
        assert!(carried(&before, &after, &[app("git", "9")]).is_none());
        // The version took out what the draft changed.
        assert!(carried(&before, &[], &[mine]).is_none());
        assert_eq!(carried(&before, &[], &before).unwrap().len(), 0);
    }

    #[test]
    fn the_same_app_added_twice_is_left_to_the_author() {
        let mut mine = app("mine", "1");
        mine.value["mdm"]["app_id"] = json!("app-cpu-z");
        assert!(carried(&[], &[app("cpu-z", "3")], &[mine]).is_none());
        assert_eq!(
            carried(&[], &[app("cpu-z", "3")], &[app("cpu-z", "3")])
                .unwrap()
                .len(),
            1
        );
    }
}
