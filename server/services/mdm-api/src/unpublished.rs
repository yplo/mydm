// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What a policy's next version would change (docs/design/app-version-choices.md, "No version
//! without a change"): a version that says the same as the one before isn't signed.
//!
//! Compared is what would be signed, not what was sent: the policy's name, and the settings as
//! MyDM fills them in from the catalog, the app lists and the policies a stack builds on. The
//! order of the settings means nothing to a device.
//!
//! A new signing key needs no new version, because MyDM signs what is stored again by itself
//! (`resign.rs`). Only a version it refuses to sign again needs a person to sign it as a new one.
//! Versions MyDM makes by itself don't pass here: it makes them because something changed.

use crate::policy::{check_settings, PublishVersion};
use crate::AppState;
use axum::{
    extract::{Path, State},
    Json,
};
use mdm_core::policy::Setting;
use mdm_db::{policies, policy_stacks};
use mdm_http::{ApiError, ApiResult};
use serde::Serialize;
use serde_json::{json, Value};
use uuid::Uuid;

/// Why the latest version would be signed differently now, though nobody edited its settings.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// The policy was renamed; its name is in what devices get.
    Name,
    /// What MyDM fills in changed: an app's details, an app list, a script, a web app's icon.
    FilledIn,
    /// A policy or template it builds on has a newer version.
    Base,
    /// The latest version lacks a signature of the active key, and MyDM won't add it by itself.
    Signature,
}

#[derive(Serialize)]
pub struct Unpublished {
    /// The latest published version; absent before the first.
    pub version: Option<i64>,
    /// Why publishing the latest version's own settings again would change something.
    pub reasons: Vec<Reason>,
    /// Whether the saved draft says something else than the latest version; absent without a draft.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub draft: Option<bool>,
}

/// Settings in an order of their own, `null` left out like a missing field.
fn normal(settings: &[Setting]) -> Vec<String> {
    fn without_null(v: Value) -> Value {
        match v {
            Value::Object(o) => Value::Object(
                o.into_iter()
                    .filter(|(_, v)| !v.is_null())
                    .map(|(k, v)| (k, without_null(v)))
                    .collect(),
            ),
            Value::Array(a) => Value::Array(a.into_iter().map(without_null).collect()),
            v => v,
        }
    }
    let mut out: Vec<String> = settings
        .iter()
        .map(|s| without_null(json!(s)).to_string())
        .collect();
    out.sort();
    out
}

pub(crate) fn same(a: &[Setting], b: &[Setting]) -> bool {
    normal(a) == normal(b)
}

/// The latest version: its number, name, settings and what its stack was built on.
struct Latest {
    version: i64,
    name: String,
    settings: Vec<Setting>,
    /// The publish body it came from: a stacked version's own settings and layers.
    body: PublishVersion,
    bases: Vec<policy_stacks::Base>,
    /// A stacked version's exceptions, as recorded.
    exceptions: Option<Value>,
}

async fn latest(st: &AppState, p: &policies::Policy) -> ApiResult<Option<Latest>> {
    let Some(version) = p.latest_version else {
        return Ok(None);
    };
    let mut conn = st.pool.acquire().await?;
    let Some(row) = policies::version(&mut conn, st.tenant_id, p.id, version).await? else {
        return Ok(None);
    };
    let payload = crate::app_updates::payload_of(&row.envelope)?;
    let bases = policy_stacks::bases_of(&mut *conn, st.tenant_id, p.id, version).await?;
    let body = match crate::stacks::latest_body(st, &mut conn, p.id).await? {
        Some(b) => b,
        None => PublishVersion {
            settings: payload.settings.clone(),
            confirm_warnings: false,
            sign_again: false,
            stack: None,
        },
    };
    let stack = policy_stacks::stack_of(&mut conn, st.tenant_id, p.id, version).await?;
    Ok(Some(Latest {
        version,
        name: payload.name,
        settings: payload.settings,
        body,
        bases,
        exceptions: stack.map(|s| s["exceptions"].clone()),
    }))
}

/// Which bases, in which version: what a stack is built on.
fn built_on(bases: &[policy_stacks::Base]) -> Vec<Value> {
    bases
        .iter()
        .map(|b| {
            json!([
                b.layer,
                b.kind,
                b.base_policy_id,
                b.base_version,
                b.follow_latest,
                b.template_id,
                b.template_sha256
            ])
        })
        .collect()
}

/// What publishing `body` would change against `l`: the name, the settings, the bases. No
/// connection is held while the settings are filled in, which takes one of its own.
async fn differences(
    st: &AppState,
    p: &policies::Policy,
    l: &Latest,
    body: &PublishVersion,
) -> ApiResult<Vec<Reason>> {
    let mut out = vec![];
    if l.name != p.name {
        out.push(Reason::Name);
    }
    let (settings, bases, exceptions) = match &body.stack {
        Some(stack) => {
            let mut conn = st.pool.acquire().await?;
            let loaded =
                crate::stacks::load(st, &mut conn, Some(p.id), stack, &body.settings).await?;
            (
                crate::stacks::resolve_loaded(&loaded).0.settings,
                built_on(&loaded.bases),
                Some(json!(loaded.stack)["exceptions"].clone()),
            )
        }
        None => (body.settings.clone(), vec![], None),
    };
    // An exception's reason and an own setting that another layer hides are recorded with the
    // version, though devices never see them.
    if bases != built_on(&l.bases)
        || exceptions != l.exceptions
        || (body.stack.is_some() && !same(&body.settings, &l.body.settings))
    {
        out.push(Reason::Base);
    }
    let (settings, _) = check_settings(st, p.id, settings).await?;
    if !same(&settings, &l.settings) {
        out.push(Reason::FilledIn);
    }
    Ok(out)
}

/// The latest version can't be signed again by MyDM, so only a new version gets a valid signature.
async fn needs_signature(st: &AppState, id: Uuid, version: i64) -> ApiResult<bool> {
    let Some(signer) = &st.signer else {
        return Ok(false);
    };
    let target = format!("policy:{id}");
    Ok(signer
        .unsigned(st.tenant_id)
        .await
        .map_err(crate::policy::signer_err)?
        .iter()
        .any(|u| u.target == target && u.item == version.to_string() && u.reason.is_some()))
}

/// Refuses to sign a version that says the same as the latest one. `body` as it was sent.
/// Returns whether the same content is signed again because its signature can't be renewed.
pub(crate) async fn refuse_unchanged(
    st: &AppState,
    id: Uuid,
    body: &PublishVersion,
) -> ApiResult<bool> {
    let p = policies::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let Some(l) = latest(st, &p).await? else {
        return Ok(false);
    };
    if !differences(st, &p, &l, body).await?.is_empty() {
        return Ok(false);
    }
    let v = l.version;
    if !needs_signature(st, id, v).await? {
        return Err(ApiError::Conflict(format!(
            "no changes since version {v}: there is nothing to sign"
        )));
    }
    if body.sign_again {
        return Ok(true);
    }
    Err(ApiError::Conflict(format!(
        "no changes since version {v}, but it lacks a signature of the current key: send sign_again to sign it as a new version"
    )))
}

/// Audits that a version only renews a signature: the content came from a version MyDM refused
/// to sign again, so somebody looked at it and vouched for it.
pub(crate) async fn note_signed_again(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    id: Uuid,
    version: i64,
    actor: &str,
) -> ApiResult<()> {
    mdm_db::audit::append(
        tx,
        st.tenant_id,
        actor,
        "policy.signed_again",
        &format!("policy:{id}"),
        json!({"version": version, "same_as": version - 1}),
    )
    .await?;
    Ok(())
}

/// Refuses a first draft that says the same as the latest version: there is nothing to keep.
pub(crate) async fn refuse_same_draft(
    st: &AppState,
    p: &policies::Policy,
    settings: &[Setting],
    stack: Option<&mdm_core::policy_stack::Stack>,
) -> ApiResult<()> {
    let Some(l) = latest(st, p).await? else {
        return Ok(());
    };
    // As it was sent, or as it would be signed: an editor may leave out what MyDM fills in. A draft
    // that can't be resolved yet has problems, so it isn't the same.
    let same_as_sent = same(settings, &l.body.settings) && json!(stack) == json!(l.body.stack);
    let body = PublishVersion {
        settings: settings.to_vec(),
        confirm_warnings: false,
        sign_again: false,
        stack: stack.cloned(),
    };
    if same_as_sent || matches!(differences(st, p, &l, &body).await, Ok(d) if d.is_empty()) {
        return Err(ApiError::Conflict(format!(
            "no changes since version {}: there is nothing to save",
            l.version
        )));
    }
    Ok(())
}

/// `GET /api/v1/policies/{id}/unpublished`: whether a new version would say anything new.
pub async fn get(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<Json<Unpublished>> {
    let p = policies::get(&st.pool, st.tenant_id, id)
        .await?
        .filter(|p| p.deleted_at.is_none())
        .ok_or(ApiError::NotFound)?;
    let draft = policies::draft(&st.pool, st.tenant_id, id).await?;
    let Some(l) = latest(&st, &p).await? else {
        return Ok(Json(Unpublished {
            version: None,
            reasons: vec![],
            draft: draft.map(|_| true),
        }));
    };
    let mut reasons = differences(&st, &p, &l, &l.body).await?;
    let draft = match draft {
        Some(d) => {
            let body: PublishVersion =
                serde_json::from_value(d.body.0).map_err(|e| ApiError::Internal(e.into()))?;
            // A draft that can't be resolved is one with problems, not one without changes.
            Some(match differences(&st, &p, &l, &body).await {
                Ok(d) => !d.is_empty(),
                Err(ApiError::BadRequest(_)) => true,
                Err(e) => return Err(e),
            })
        }
        None => None,
    };
    if needs_signature(&st, id, l.version).await? {
        reasons.push(Reason::Signature);
    }
    Ok(Json(Unpublished {
        version: Some(l.version),
        reasons,
        draft,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(id: &str, value: Value) -> Setting {
        serde_json::from_value(json!({"type": "desktop.applications@1", "id": id, "value": value}))
            .unwrap()
    }

    #[test]
    fn order_and_null_are_no_change() {
        let a = [s("a", json!({"x": 1, "y": null})), s("b", json!({}))];
        let b = [s("b", json!({})), s("a", json!({"x": 1}))];
        assert!(same(&a, &b));
        assert!(!same(&a, &[s("a", json!({"x": 2})), s("b", json!({}))]));
        assert!(!same(&a, &a[..1]));
        // Twice the same setting isn't the same as once.
        assert!(!same(&[a[1].clone(), a[1].clone()], &a[1..]));
    }
}
