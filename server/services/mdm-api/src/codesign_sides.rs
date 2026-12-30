// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The two sides of code signing, ECDSA and RSA (docs/design/rsa-code-signing.md; owner, 29 Dec
//! 2026: "keep both signing ca roots. this is in case of vulnerable ecdsa security", "also allow
//! stop trusting rsa signatures"): which files still carry a signature of one side, signing them
//! again with the other, and taking a side's trust away from Windows devices or giving it back.
//! Security path. Never both sides: the table holds one row per tenant.

use crate::answers::Items;
use crate::key_approval::{gate, Held, Op, Run};
use crate::rbac::actor;
use crate::AppState;
use axum::{
    extract::{Query, State},
    http::StatusCode,
    Json,
};
use mdm_core::policy::Setting;
use mdm_db::{apps, audit, codesign as db};
use mdm_http::codesign as cs;
use mdm_http::{ApiError, ApiResult};
use mdm_pki::KeyFamily;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use uuid::Uuid;

/// Files signed again in one request; the caller asks again while some are left.
const AT_ONCE: usize = 10;

/// One side of code signing.
#[derive(Debug, Clone, Serialize)]
pub struct Side {
    /// `ecdsa` or `rsa`.
    pub key_family: String,
    /// Its code-signing CA in use, if it has one.
    pub ca_id: Option<Uuid>,
    /// Since when Windows devices no longer trust its signatures.
    pub stopped_at: Option<chrono::DateTime<chrono::Utc>>,
    pub stopped_by: Option<String>,
}

pub(crate) async fn sides(st: &AppState) -> ApiResult<Vec<Side>> {
    let stopped = db::stopped(&st.pool, st.tenant_id).await?;
    let mut out = vec![];
    for family in ["ecdsa", "rsa"] {
        let ca = mdm_db::pki::active_in(&st.pool, st.tenant_id, "code_signing", family).await?;
        let s = stopped.as_ref().filter(|s| s.key_family == family);
        out.push(Side {
            key_family: family.into(),
            ca_id: ca.map(|c| c.id),
            stopped_at: s.map(|s| s.stopped_at),
            stopped_by: s.map(|s| s.stopped_by.clone()),
        });
    }
    Ok(out)
}

fn parse(family: &str) -> ApiResult<KeyFamily> {
    KeyFamily::parse(family)
        .ok_or_else(|| ApiError::BadRequest("key_family must be ecdsa or rsa".into()))
}

fn other(family: KeyFamily) -> KeyFamily {
    match family {
        KeyFamily::Ecdsa => KeyFamily::Rsa,
        KeyFamily::Rsa => KeyFamily::Ecdsa,
    }
}

fn in_words(family: KeyFamily) -> &'static str {
    match family {
        KeyFamily::Ecdsa => "ECDSA",
        KeyFamily::Rsa => "RSA",
    }
}

// ---- files ----

/// Calls `f` with every package a value names: an object with both `sha256` and `size`.
fn packages(v: &mut Value, f: &mut impl FnMut(&mut serde_json::Map<String, Value>)) {
    match v {
        Value::Object(o) => {
            if o.get("sha256").is_some_and(Value::is_string) && o.contains_key("size") {
                f(o);
            }
            o.values_mut().for_each(|v| packages(v, f));
        }
        Value::Array(a) => a.iter_mut().for_each(|v| packages(v, f)),
        _ => {}
    }
}

fn named(mut v: Value) -> HashSet<String> {
    let mut out = HashSet::new();
    packages(&mut v, &mut |o| {
        out.extend(o["sha256"].as_str().map(str::to_ascii_lowercase));
    });
    out
}

/// Point every package in `settings` that was signed again at its new copy.
fn replace(settings: &mut [Setting], new: &HashMap<String, (String, i64)>) -> bool {
    let mut changed = false;
    for s in settings {
        packages(&mut s.value, &mut |o| {
            let old = o["sha256"]
                .as_str()
                .unwrap_or_default()
                .to_ascii_lowercase();
            if let Some((sha, size)) = new.get(&old) {
                o.insert("sha256".into(), json!(sha));
                o.insert("size".into(), json!(size));
                changed = true;
            }
        });
    }
    changed
}

/// A policy that names a signed copy.
#[derive(Debug, Clone, Serialize)]
pub struct UsedBy {
    pub policy_id: Uuid,
    pub name: String,
    pub version: i64,
    /// It is not the policy's newest version: a group is kept on it.
    pub older: bool,
    /// Somebody has an unpublished draft of the policy, so signing again leaves it alone.
    pub draft: bool,
}

/// A file whose signature is of the side asked for and that policies still use.
#[derive(Debug, Clone, Serialize)]
pub struct SignedFile {
    pub sha256: String,
    /// The upload as it came.
    pub source_sha256: String,
    pub filename: Option<String>,
    pub key_family: String,
    pub policies: Vec<UsedBy>,
}

/// Which signatures are meant: those of one side, of one code-signing CA, or both together.
#[derive(Clone, Copy, Default)]
pub(crate) struct By {
    pub family: Option<KeyFamily>,
    pub ca: Option<Uuid>,
}

impl By {
    fn of(family: Option<&str>, ca: Option<Uuid>) -> ApiResult<By> {
        if family.is_none() && ca.is_none() {
            return Err(ApiError::BadRequest("give key_family or ca_id".into()));
        }
        Ok(By {
            family: family.map(parse).transpose()?,
            ca,
        })
    }
}

/// Files with such a signature that policies still use. Takes the caller's connection, so that it
/// can count inside a transaction.
pub(crate) async fn files_of(
    conn: &mut sqlx::PgConnection,
    tenant: Uuid,
    by: By,
) -> ApiResult<Vec<SignedFile>> {
    let family = by.family.map(KeyFamily::as_str);
    let copies = db::copies(&mut *conn, tenant, family, by.ca).await?;
    if copies.is_empty() {
        return Ok(vec![]);
    }
    let mut used: HashMap<String, Vec<UsedBy>> = HashMap::new();
    for p in db::live_policies(&mut *conn, tenant).await? {
        let settings = crate::app_updates::payload_of(&p.envelope)?.settings;
        let mut shas = named(json!(settings));
        if let Some(d) = p.draft.clone().filter(|_| p.latest) {
            shas.extend(named(d));
        }
        for sha in shas {
            used.entry(sha).or_default().push(UsedBy {
                policy_id: p.policy_id,
                name: p.name.clone(),
                version: p.version,
                older: !p.latest,
                draft: p.latest && p.draft.is_some(),
            });
        }
    }
    Ok(copies
        .into_iter()
        .filter_map(|c| {
            Some(SignedFile {
                policies: used.remove(&c.signed)?,
                sha256: c.signed,
                source_sha256: c.source,
                filename: c.filename,
                key_family: c.key_family,
            })
        })
        .collect())
}

#[derive(Deserialize)]
pub struct FilesQuery {
    /// `ecdsa` or `rsa`; or `ca_id`.
    #[serde(default)]
    key_family: Option<String>,
    /// Only signatures made below this code-signing CA.
    #[serde(default)]
    ca_id: Option<Uuid>,
}

/// `GET /api/v1/code-signing/files`: files with a signature of one side, or of one code-signing CA,
/// that policies still use.
pub async fn files(
    State(st): State<AppState>,
    Query(q): Query<FilesQuery>,
) -> ApiResult<Json<Items<SignedFile>>> {
    let by = By::of(q.key_family.as_deref(), q.ca_id)?;
    let items = files_of(&mut *st.pool.acquire().await?, st.tenant_id, by).await?;
    Ok(Json(Items { items }))
}

#[derive(Deserialize)]
pub struct SignAgainIn {
    /// The side whose signatures are replaced: `ecdsa` or `rsa`; or `ca_id`.
    #[serde(default)]
    key_family: Option<String>,
    /// Replace the signatures of this revoked code-signing CA, also by a newer CA of the same side.
    #[serde(default)]
    ca_id: Option<Uuid>,
}

/// A file that could not be signed again.
#[derive(Serialize)]
pub struct NotSigned {
    pub sha256: String,
    pub filename: Option<String>,
    pub reason: String,
}

#[derive(Serialize)]
pub struct SignedAgain {
    /// Files signed again by this call.
    pub signed: usize,
    pub failed: Vec<NotSigned>,
    /// Policies that got a new version.
    pub policies: usize,
    /// Files with the old signature that policies still use.
    pub left: Vec<SignedFile>,
    /// Another call would go on.
    pub more: bool,
}

/// `POST /api/v1/code-signing/sign-again`: sign files that carry a signature of one side again with
/// the other, or those of one revoked code-signing CA with the one in use, a few at a time, and point the policies that name them at the new copies. Policies
/// somebody has an unpublished draft of, and groups kept on an older version, are left alone.
pub async fn sign_again(
    State(st): State<AppState>,
    Json(b): Json<SignAgainIn>,
) -> ApiResult<Json<SignedAgain>> {
    let by = By::of(b.key_family.as_deref(), b.ca_id)?;
    let values = crate::settings::values(&st).await?;
    let to = cs::family(&st.pool, st.tenant_id, &values).await?;
    if let Some(id) = by.ca {
        let ca = mdm_db::pki::get(&st.pool, st.tenant_id, id)
            .await?
            .filter(|c| c.role == "code_signing")
            .ok_or(ApiError::NotFound)?;
        // Its certificates are revoked with it, so nothing keeps their signatures.
        if ca.status != "revoked" {
            return Err(ApiError::Conflict(
                "only files of a revoked code-signing CA are signed again this way".into(),
            ));
        }
    } else if let Some(from) = by.family.filter(|f| *f == to) {
        return Err(ApiError::Conflict(format!(
            "MyDM signs with {} now: {}",
            in_words(from),
            match from {
                KeyFamily::Ecdsa =>
                    "create the RSA code-signing CA first, and leave Kind of signature on RSA",
                KeyFamily::Rsa => "set Kind of signature to ECDSA first",
            }
        )));
    }
    if st.signer.is_none() {
        return Err(ApiError::Unavailable("MDM_KEK is not set".into()));
    }
    // Only what a new policy version would change.
    let movable = |f: &SignedFile| f.policies.iter().any(|p| !p.older && !p.draft);
    let mut todo = files_of(&mut *st.pool.acquire().await?, st.tenant_id, by).await?;
    todo.retain(movable);
    let more = todo.len() > AT_ONCE;
    todo.truncate(AT_ONCE);
    let (mut new, mut failed) = (HashMap::new(), vec![]);
    for f in todo {
        let done = match apps::blob(&st.pool, st.tenant_id, &f.source_sha256).await? {
            Some(blob) => crate::codesign::sign_blob(&st, &values, &blob, None, true).await,
            None => Err(ApiError::NotFound),
        };
        let reason = match done {
            Ok(o) if o.status == "signed" => {
                // The App Store's picture of the app comes from the copy a policy names.
                crate::package_icons::icon_of(&st, &o.sha256).await;
                new.insert(f.sha256, (o.sha256, o.size));
                continue;
            }
            Ok(o) => o.reason.unwrap_or_else(|| o.status.into()),
            Err(ApiError::NotFound) => "the upload is no longer stored: upload it again".into(),
            // The CA or the key is missing: the same for every file.
            Err(e @ ApiError::Unavailable(_)) => return Err(e),
            Err(e) => {
                tracing::warn!(error = ?e, file = %f.source_sha256, "not signed again");
                "signing failed; the server's log says why".into()
            }
        };
        failed.push(NotSigned {
            sha256: f.sha256,
            filename: f.filename,
            reason,
        });
    }
    let signed = new.len();
    let mut policies = 0;
    if signed > 0 {
        let me = actor();
        let mut tx = st.pool.begin().await?;
        // Shared with app-update rollouts, which move the same assignments.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext('mdm.app_updates.rollout'))")
            .execute(&mut *tx)
            .await?;
        // Every policy that names a file, assigned to a group or not: an unassigned one would
        // otherwise hand out the old signature once it is assigned, and keep counting as left.
        let latest = mdm_db::web_apps::latest_without_draft(&mut tx, st.tenant_id, false).await?;
        policies = crate::web_app_detect::publish_changed_among(&st, &mut tx, &me, latest, |s| {
            replace(s, &new)
        })
        .await?;
        let files: BTreeMap<_, _> = new.iter().map(|(old, (sha, _))| (old, sha)).collect();
        audit::append(
            &mut tx,
            st.tenant_id,
            &me,
            "codesign.sign_again",
            &match (by.ca, by.family) {
                (Some(ca), _) => format!("ca:{ca}"),
                (None, f) => format!("code_signing:{}", f.unwrap_or(to).as_str()),
            },
            json!({"from": by.family.map(KeyFamily::as_str), "from_ca": by.ca, "to": to.as_str(), "files": files,
                "policies": policies}),
        )
        .await?;
        tx.commit().await?;
    }
    Ok(Json(SignedAgain {
        signed,
        // Files that can't be signed come first in every round: only go on while it gets anywhere.
        more: more && signed > 0,
        failed,
        policies,
        left: files_of(&mut *st.pool.acquire().await?, st.tenant_id, by).await?,
    }))
}

// ---- trust ----

#[derive(Clone, Serialize, Deserialize)]
pub struct StopIn {
    /// The side Windows devices stop trusting: `ecdsa` or `rsa`.
    pub key_family: String,
    /// Go ahead although this many files policies use still carry its signature.
    #[serde(default)]
    pub confirm_files: Option<i64>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct TrustIn {
    /// `ecdsa` or `rsa`.
    pub key_family: String,
}

/// Whether Windows devices are to trust a side's signatures.
#[derive(Debug, Clone, Serialize)]
pub struct Trusted {
    pub key_family: String,
    pub trusted: bool,
}

/// `POST /api/v1/code-signing/stop-trusting`: Windows devices stop trusting one side's signatures
/// and its root, and MyDM never signs with it. Refused without a code-signing CA of the other side.
pub async fn stop_trusting(
    State(st): State<AppState>,
    Json(b): Json<StopIn>,
) -> ApiResult<Held<Trusted>> {
    gate(&st, Op::StopSignatures(b))
        .await?
        .signatures(StatusCode::OK)
}

/// `POST /api/v1/code-signing/trust-again`: undo `stop-trusting`.
pub async fn trust_again(
    State(st): State<AppState>,
    Json(b): Json<TrustIn>,
) -> ApiResult<Held<Trusted>> {
    gate(&st, Op::TrustSignatures(b))
        .await?
        .signatures(StatusCode::OK)
}

pub(crate) async fn stop(
    st: &AppState,
    conn: &mut sqlx::PgConnection,
    b: &StopIn,
    run: &Run,
) -> ApiResult<Trusted> {
    let family = parse(&b.key_family)?;
    let left = other(family);
    // Locked like a change of the CAs, so the other side can't be withdrawn meanwhile.
    let ready =
        mdm_db::pki::active_in(&mut *conn, st.tenant_id, "code_signing", left.as_str()).await?;
    let ready = match ready {
        Some(ca) => mdm_db::pki::lock_intermediate(conn, st.tenant_id, ca.id)
            .await?
            .is_some_and(|c| c.status == "active"),
        None => false,
    };
    if !ready {
        return Err(ApiError::Conflict(format!(
            "there is no {0} code-signing CA in use: nothing MyDM signs would be trusted. Create it \
             first (Certificate authorities, New intermediate, used for code signing, key {0})",
            in_words(left)
        )));
    }
    if !db::stop(conn, st.tenant_id, family.as_str(), &actor()).await? {
        let now = db::stopped(&mut *conn, st.tenant_id).await?;
        return Err(ApiError::Conflict(
            if now.is_some_and(|s| s.key_family == family.as_str()) {
                format!("{} signatures are already not trusted", in_words(family))
            } else {
                format!(
                    "{} signatures are already not trusted: one side has to stay",
                    in_words(left)
                )
            },
        ));
    }
    let by = By {
        family: Some(family),
        ca: None,
    };
    let files = files_of(&mut *conn, st.tenant_id, by).await?.len() as i64;
    if files > b.confirm_files.unwrap_or(0) {
        return Err(ApiError::Conflict(format!(
            "{files} files that policies use are signed with {}: sign them again first, or confirm \
             that number",
            in_words(family)
        )));
    }
    audit::append(
        conn,
        st.tenant_id,
        &actor(),
        "codesign.stop_trusting",
        &format!("code_signing:{}", family.as_str()),
        run.detail(json!({"key_family": family.as_str(), "files_left": files})),
    )
    .await?;
    Ok(Trusted {
        key_family: family.as_str().into(),
        trusted: false,
    })
}

pub(crate) async fn allow(
    st: &AppState,
    conn: &mut sqlx::PgConnection,
    b: &TrustIn,
    run: &Run,
) -> ApiResult<Trusted> {
    let family = parse(&b.key_family)?;
    if !db::trust_again(conn, st.tenant_id, family.as_str()).await? {
        return Err(ApiError::Conflict(format!(
            "{} signatures are trusted already",
            in_words(family)
        )));
    }
    audit::append(
        conn,
        st.tenant_id,
        &actor(),
        "codesign.trust_again",
        &format!("code_signing:{}", family.as_str()),
        run.detail(json!({"key_family": family.as_str()})),
    )
    .await?;
    Ok(Trusted {
        key_family: family.as_str().into(),
        trusted: true,
    })
}

/// Devices learn it: the roots policy and the groups' Settings policies follow. The change stands
/// whatever happens here; both are brought in line within minutes when it fails.
pub(crate) async fn after_change(st: &AppState) {
    if let Err(e) = crate::default_policies::sync_roots(st).await {
        tracing::warn!(error = %format!("{e:#}"), "MyDM's roots not published yet");
    }
    if let Err(e) = crate::agent_settings::sync_all(st, &actor()).await {
        tracing::warn!("code-signing trust not published to the groups yet: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_packages_signed_again_change() {
        let mut s = vec![Setting {
            setting_type: "desktop.applications@1".into(),
            id: "x".into(),
            scope: Default::default(),
            value: json!({"mdm": {"sha256": "AA", "size": 1, "icon": {"sha256": "ii", "size": 9}},
                "rule": {"sha256": "aa"}, "more": [{"sha256": "bb", "size": 2}]}),
            platforms: vec![],
        }];
        let new = HashMap::from([("aa".to_string(), ("cc".to_string(), 5))]);
        assert_eq!(
            named(json!(s)),
            HashSet::from(["aa".to_string(), "ii".into(), "bb".into()])
        );
        assert!(replace(&mut s, &new));
        assert_eq!(
            s[0].value,
            json!({"mdm": {"sha256": "cc", "size": 5, "icon": {"sha256": "ii", "size": 9}},
                "rule": {"sha256": "aa"}, "more": [{"sha256": "bb", "size": 2}]})
        );
        assert!(!replace(&mut s, &new), "nothing left to change");
    }
}
