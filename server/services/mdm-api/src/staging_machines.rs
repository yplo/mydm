// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Paired remote staging machines (docs/design/network-edge-and-staging-sites.md, "Remote staging:
//! design (phase 2)"): `/api/v1/staging-machines`. Adding one returns its one-time join token,
//! shown once; the machine exchanges it at `POST /staging/v1/join` on `mdm-device` for its
//! credential (and a certificate from the `staging` CA once it exists), registering its first
//! results bundle key. Admins see and revoke its keys; every change is audited.

use crate::AppState;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use chrono::{Duration, Utc};
use mdm_core::secrets;
use mdm_db::{audit, staging_bundles as bundles, staging_machines as db};
use mdm_http::{check_len, ApiError, ApiResult};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

#[derive(Deserialize)]
pub struct NewMachine {
    name: String,
}

async fn join_token(st: &AppState) -> ApiResult<(String, String, chrono::DateTime<Utc>)> {
    let hours = st
        .settings
        .get(&st.pool, st.tenant_id)
        .await?
        .int("edge.join_token_hours");
    let token = secrets::generate_secret("mdmstj");
    let hash = secrets::hash_secret(&token);
    Ok((token, hash, Utc::now() + Duration::hours(hours.max(1))))
}

/// `GET /api/v1/staging-machines`: every paired machine with its bundle keys.
pub async fn list(State(st): State<AppState>) -> ApiResult<Json<Value>> {
    let mut items = vec![];
    for m in db::list(&st.pool, st.tenant_id).await? {
        let keys = db::keys(&st.pool, st.tenant_id, m.id).await?;
        let mut v = serde_json::to_value(&m).unwrap_or_default();
        v["keys"] = serde_json::to_value(keys).unwrap_or_default();
        items.push(v);
    }
    Ok(Json(
        json!({ "items": items, "server_version": crate::agent_updates::SERVER_VERSION }),
    ))
}

/// `POST /api/v1/staging-machines`: a new machine and its one-time join token (shown once).
pub async fn create(
    State(st): State<AppState>,
    Json(body): Json<NewMachine>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let name = body.name.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest("`name` is required".into()));
    }
    check_len("name", Some(name), 100)?;
    let (token, hash, expires) = join_token(&st).await?;
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let m = db::create(&mut tx, st.tenant_id, name, &hash, expires, &actor)
        .await?
        .ok_or_else(|| {
            ApiError::BadRequest(format!("a staging machine named `{name}` already exists"))
        })?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "staging_machine.create",
        &format!("staging:{}", m.id),
        json!({ "name": name, "join_expires_at": expires }),
    )
    .await?;
    tx.commit().await?;
    let setup = setup_file(&st, &m, &token, expires).await?;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({ "machine": m, "join_token": token, "join_expires_at": expires, "setup": setup }),
        ),
    ))
}

/// The setup file for a new staging machine (`setup_format` 1; docs/design/network-edge-and-
/// staging-sites.md, "First run and updates"): everything `mdm-staging setup <file>` needs for
/// either mode. Paired over HTTPS it joins with the token at `server_url` (pinned to `ca_sha256`);
/// air-gapped it writes a join request file for an admin to import (`POST …/{id}/join`). It
/// carries the trust roots and the signed key manifest, so the machine checks work bundles from
/// the first one. **It holds the one-time join token: treat it as a secret.**
async fn setup_file(
    st: &AppState,
    m: &db::Machine,
    token: &str,
    expires: chrono::DateTime<Utc>,
) -> ApiResult<Value> {
    let (roots, manifest) = trust_bundle(st).await?;
    Ok(json!({
        "setup_format": 1,
        "name": m.name,
        "staging_id": m.id,
        "tenant_id": st.tenant_id,
        "server_url": st.install.as_ref().map(|i| i.server_url.clone()),
        "ca_sha256": st.install.as_ref().and_then(|i| i.ca_sha256.clone()),
        "join_token": token,
        "join_expires_at": expires,
        "trust_roots": roots,
        "key_manifest": manifest,
        "server_version": crate::agent_updates::SERVER_VERSION,
    }))
}

/// The latest signed key manifest and the trust roots it names (with its signer), as devices get
/// them at enrollment.
async fn trust_bundle(st: &AppState) -> ApiResult<(Vec<Value>, Option<Value>)> {
    let Some(m) = mdm_db::keys::latest_manifest(&st.pool, st.tenant_id).await? else {
        return Ok((vec![], None));
    };
    let env: Option<mdm_core::envelope::Envelope> = serde_json::from_value(m.body.clone()).ok();
    let parsed = env.as_ref().and_then(|e| {
        let k: mdm_core::envelope::KeyManifest =
            mdm_core::envelope::parse_payload(&e.payload_bytes().ok()?).ok()?;
        Some(k)
    });
    let Some((env, manifest)) = env.zip(parsed) else {
        return Ok((vec![], None));
    };
    let mut roots: Vec<Value> = manifest
        .trust_roots
        .iter()
        .filter_map(|r| serde_json::to_value(r).ok())
        .collect();
    if !manifest.trust_roots.iter().any(|r| r.kid == env.kid) {
        if let Some(k) = mdm_db::keys::get(&st.pool, st.tenant_id, &env.kid).await? {
            roots.push(json!({"kid": k.kid, "alg": k.algorithm, "public_key": k.public_key, "status": "retiring"}));
        }
    }
    Ok((roots, Some(m.body)))
}

/// `POST /api/v1/staging-machines/{id}/join-token`: a new one-time join token and setup file for a
/// machine that hasn't joined yet (the old token stops working).
pub async fn new_join_token(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    let (token, hash, expires) = join_token(&st).await?;
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let m = db::new_join_token(&mut tx, st.tenant_id, id, &hash, expires)
        .await?
        .ok_or_else(|| {
            ApiError::Conflict("only a machine that hasn't joined gets a new join token".into())
        })?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "staging_machine.join_token",
        &format!("staging:{id}"),
        json!({ "join_expires_at": expires }),
    )
    .await?;
    tx.commit().await?;
    let setup = setup_file(&st, &m, &token, expires).await?;
    Ok(Json(
        json!({ "machine": m, "join_token": token, "join_expires_at": expires, "setup": setup }),
    ))
}

#[derive(Deserialize)]
pub struct JoinRequest {
    token: String,
    bundle_key: JoinKey,
    #[serde(default)]
    version: Option<String>,
}

#[derive(Deserialize)]
struct JoinKey {
    kid: String,
    public_key: String,
}

/// `POST /api/v1/staging-machines/{id}/join`: an air-gapped machine's join request file, brought
/// in by an admin (the same body the machine would send to `POST /staging/v1/join`). The token
/// must be this machine's and still valid; its first bundle key is registered and it is paired.
/// No credential is handed out: the machine never calls the server.
pub async fn offline_join(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<JoinRequest>,
) -> ApiResult<Json<Value>> {
    if body.token.len() > 200 {
        return Err(ApiError::BadRequest("not a join token".into()));
    }
    let pk = mdm_exchange::check_bundle_key(&body.bundle_key.kid, &body.bundle_key.public_key)?;
    let version: Option<String> = body
        .version
        .as_deref()
        .map(|v| v.chars().take(40).collect());
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    // A credential nobody holds: air-gapped machines only exchange bundles.
    let unused = secrets::hash_secret(&secrets::generate_secret("mdmstg"));
    let joined = db::join(
        &mut tx,
        &secrets::hash_secret_all(&body.token),
        &unused,
        &body.bundle_key.kid,
        &pk,
        version.as_deref(),
    )
    .await?;
    match joined {
        Some(m) if m.id == id && m.tenant_id == st.tenant_id => {}
        // Another machine's token (or none valid): nothing is kept.
        _ => {
            return Err(ApiError::BadRequest(
                "the join request doesn't carry this machine's valid join token".into(),
            ))
        }
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "staging_machine.join_offline",
        &format!("staging:{id}"),
        json!({ "kid": body.bundle_key.kid, "version": version }),
    )
    .await?;
    tx.commit().await?;
    let m = db::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(Json(json!({ "machine": m })))
}

/// `DELETE /api/v1/staging-machines/{id}`: revoke at once (credential, certificates, bundle keys).
pub async fn revoke(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<StatusCode> {
    let mut tx = st.pool.begin().await?;
    if !db::revoke(&mut tx, st.tenant_id, id).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &crate::rbac::actor(),
        "staging_machine.revoke",
        &format!("staging:{id}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /api/v1/staging-machines/{id}/keys/{kid}`: revoke one bundle key at once (emergency).
pub async fn revoke_key(
    State(st): State<AppState>,
    Path((id, kid)): Path<(Uuid, String)>,
) -> ApiResult<StatusCode> {
    let mut tx = st.pool.begin().await?;
    if !db::revoke_key(&mut tx, st.tenant_id, id, &kid).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &crate::rbac::actor(),
        "staging_machine.key_revoke",
        &format!("staging:{id}"),
        json!({ "kid": kid }),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The exchange code `mdm-device` shares ([`mdm_exchange`]), acting for the signed-in admin.
fn exchange(st: &AppState) -> mdm_exchange::Exchange {
    mdm_exchange::Exchange {
        pool: st.pool.clone(),
        tenant_id: st.tenant_id,
        content: st.content.clone(),
        settings: st.settings.clone(),
        actor: crate::rbac::actor(),
    }
}

/// `POST /api/v1/staging-machines/{id}/work`: a new work bundle for the machine (step c of the
/// design), numbered after the last one and signed with the command key. Answered as the tar
/// file itself.
pub async fn export_work(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::response::Response> {
    use axum::response::IntoResponse;
    let signer = crate::policy::signer(&st)?;
    let w = mdm_exchange::make_work(&exchange(&st), signer, id, None)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok((
        [
            (
                axum::http::header::CONTENT_TYPE,
                "application/x-tar".to_string(),
            ),
            (
                axum::http::header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"mydm-work-{id}-{}.tar\"", w.number),
            ),
        ],
        w.tar,
    )
        .into_response())
}

/// `POST /api/v1/staging-machines/{id}/results`: take in a results bundle from the machine (the
/// tar file as the body, in one request; large bundles go in parts through `…/results/uploads`).
/// It must be signed by one of the machine's valid bundle keys, numbered after the last one
/// imported, and every file must match.
pub async fn import_results(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    body: axum::body::Body,
) -> ApiResult<Json<Value>> {
    Ok(Json(
        mdm_exchange::import_results(&exchange(&st), id, body).await?,
    ))
}

/// `POST /api/v1/staging-machines/{id}/results/uploads`: start sending a results bundle in parts.
/// The answer fixes the part size (setting `staging.bundle_part_mb`) and the number of parts;
/// every part but the last is exactly that size.
pub async fn start_upload(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<mdm_exchange::NewUpload>,
) -> ApiResult<(StatusCode, Json<bundles::Upload>)> {
    let up = mdm_exchange::start_upload(&exchange(&st), id, body).await?;
    Ok((StatusCode::CREATED, Json(up)))
}

/// `GET /api/v1/staging-machines/{id}/results/uploads`: unfinished uploads (to resume one).
pub async fn list_uploads(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    let items = bundles::uploads(&st.pool, st.tenant_id, id).await?;
    Ok(Json(json!({ "items": items })))
}

/// `GET /api/v1/staging-machines/{id}/results/uploads/{upload}`: which parts arrived.
pub async fn get_upload(
    State(st): State<AppState>,
    Path((id, upload)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<bundles::Upload>> {
    Ok(Json(
        bundles::upload(&st.pool, st.tenant_id, id, upload)
            .await?
            .ok_or(ApiError::NotFound)?,
    ))
}

/// `PUT /api/v1/staging-machines/{id}/results/uploads/{upload}/parts/{n}`: part `n` (from 0),
/// exactly the part size (the last: the rest). With `Mdm-Part-Sha256` the part's hash is checked
/// too. Sending a part again replaces it.
pub async fn put_part(
    State(st): State<AppState>,
    Path((id, upload, n)): Path<(Uuid, Uuid, u64)>,
    headers: axum::http::HeaderMap,
    body: axum::body::Body,
) -> ApiResult<StatusCode> {
    mdm_exchange::put_part(&exchange(&st), (id, upload, n), headers, body).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/staging-machines/{id}/results/uploads/{upload}/complete`: join the parts (all
/// must be there), check the whole, and take the bundle in as `POST …/results` does. The upload
/// is gone afterwards whether the bundle was taken or refused; a missing part answers 409 and
/// keeps it.
pub async fn complete_upload(
    State(st): State<AppState>,
    Path((id, upload)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<Value>> {
    Ok(Json(
        mdm_exchange::complete_upload(&exchange(&st), (id, upload)).await?,
    ))
}

/// `DELETE /api/v1/staging-machines/{id}/results/uploads/{upload}`: discard an unfinished upload.
pub async fn discard_upload(
    State(st): State<AppState>,
    Path((id, upload)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    mdm_exchange::discard_upload(&exchange(&st), (id, upload)).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Every 10 minutes: end the bundle key overlap of rotations older than 7 days
/// (`retire_old_keys`), and delete expired uploads with their parts.
pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(600)).await;
            if let Err(e) = db::retire_old_keys(&st.pool, 7).await {
                tracing::warn!("retiring old staging bundle keys: {e}");
            }
            if let Err(e) = bundles::prune_work_log(&st.pool, 30).await {
                tracing::warn!("removing old staging work bundles from the log: {e}");
            }
            match bundles::take_expired_uploads(&st.pool).await {
                Ok(ids) => {
                    if let Some(store) = &st.content {
                        for id in ids {
                            let _ =
                                tokio::fs::remove_dir_all(mdm_exchange::parts_dir(store, id)).await;
                        }
                    }
                }
                Err(e) => tracing::warn!("removing expired staging uploads: {e}"),
            }
        }
    });
}

/// `GET /api/v1/staging-machines/{id}/bundles`: the bundles exchanged with the machine, newest first.
pub async fn list_bundles(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    let items = bundles::list(&st.pool, st.tenant_id, id, 200).await?;
    Ok(Json(json!({ "items": items })))
}
