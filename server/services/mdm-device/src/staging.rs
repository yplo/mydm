// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `/staging/v1`: the server side of paired remote staging machines (docs/design/network-edge-and-
//! staging-sites.md, "Remote staging: design (phase 2)"). A machine joins with its one-time token,
//! registering its first results bundle key (Ed25519 public half; the private half never leaves
//! it) and, once the tenant's `staging` CA is active, getting a certificate for mTLS. It rotates
//! its bundle key by announcing the next one and switching to it (the old one stays accepted
//! while `retiring`). It fetches its work bundles and sends its results here by itself, through the
//! same code as an admin who carries them ([`mdm_exchange`]). Like `/edge/v1`: the certificate first, else the bearer credential; a caller
//! with neither gets the quiet 404, a wrong one 401.

use crate::AppState;
use axum::{
    body::Body,
    extract::{DefaultBodyLimit, Path, Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
    Extension, Json, Router,
};
use mdm_core::secrets;
use mdm_db::{audit, staging_bundles as bundles, staging_machines as db};
use mdm_http::{bearer, ApiError, ApiResult};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Clone)]
struct Gated(db::Identity);

pub fn router(state: AppState) -> Router<AppState> {
    Router::new()
        .route(
            "/join",
            post(join).layer(middleware::from_fn(mdm_http::guard::limit_enroll)),
        )
        .route("/keys", post(announce_key))
        .route("/keys/{kid}/activate", post(activate_key))
        .route("/certificate/renew", post(renew))
        .route("/status", get(status))
        .route("/work", get(work))
        .route("/results", post(results).layer(DefaultBodyLimit::disable()))
        .route("/results/uploads", get(uploads).post(start_upload))
        .route("/results/uploads/{upload}", delete(discard_upload))
        .route(
            "/results/uploads/{upload}/parts/{n}",
            put(put_part).layer(DefaultBodyLimit::disable()),
        )
        .route("/results/uploads/{upload}/complete", post(complete_upload))
        .fallback(mdm_http::guard::unrecognised_fallback)
        .layer(middleware::map_response(mdm_http::version_header::<1>))
        .layer(middleware::from_fn_with_state(state, gate))
}

async fn gate(State(st): State<AppState>, mut req: Request, next: Next) -> Response {
    let path = req.uri().path();
    if path.strip_prefix("/staging/v1").unwrap_or(path) == "/join" {
        return next.run(req).await;
    }
    let diag = mdm_http::guard::diagnostics(&req);
    let cert = req
        .extensions()
        .get::<crate::certs::PeerCertSha256>()
        .cloned();
    if let Some(c) = &cert {
        match db::find_by_cert(&st.pool, &c.0).await {
            Ok(Some(m)) => {
                req.extensions_mut().insert(Gated(m));
                return next.run(req).await;
            }
            Ok(None) => {}
            Err(e) => return ApiError::from(e).into_response(),
        }
    }
    let Some(credential) = bearer(req.headers()).map(str::to_string) else {
        return if cert.is_some() || diag {
            mdm_http::guard::as_probe(ApiError::Unauthorized.into_response())
        } else {
            mdm_http::guard::unrecognised()
        };
    };
    match db::find_by_credential(&st.pool, &secrets::hash_secret_all(&credential)).await {
        Ok(Some(m)) => {
            if m.used_next {
                if let Err(e) = db::promote_next_credential(&st.pool, m.tenant_id, m.id).await {
                    return ApiError::from(e).into_response();
                }
            }
            if let Err(e) = db::touch(&st.pool, m.tenant_id, m.id).await {
                return ApiError::from(e).into_response();
            }
            req.extensions_mut().insert(Gated(m));
            next.run(req).await
        }
        Ok(None) => mdm_http::guard::as_probe(ApiError::Unauthorized.into_response()),
        Err(e) => ApiError::from(e).into_response(),
    }
}

/// A bundle key as the machine sends it: `kid` and the Ed25519 public key in hex.
#[derive(Deserialize)]
struct BundleKey {
    kid: String,
    public_key: String,
}

fn check_key(k: &BundleKey) -> ApiResult<String> {
    mdm_exchange::check_bundle_key(&k.kid, &k.public_key)
}

#[derive(Deserialize)]
struct Join {
    token: String,
    bundle_key: BundleKey,
    #[serde(default)]
    csr: Option<String>,
    #[serde(default)]
    version: Option<String>,
}

/// Issue a staging certificate from the tenant's active `staging` CA, in the caller's transaction.
async fn issue_cert(
    st: &AppState,
    conn: &mut sqlx::PgConnection,
    tenant_id: uuid::Uuid,
    staging_id: uuid::Uuid,
    csr_text: &str,
) -> ApiResult<Option<Value>> {
    let Some(ca) = mdm_db::pki::active(&st.pool, tenant_id, "staging").await? else {
        return Ok(None);
    };
    let days = st
        .settings
        .get(&st.pool, tenant_id)
        .await?
        .int("devices.cert_days");
    let kek = st
        .kek
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("MDM_KEK is not set".into()))?;
    let key = kek
        .unwrap(
            ca.key_kek_kid.as_deref().unwrap_or_default(),
            &format!("ca_key:{tenant_id}:staging"),
            ca.key_wrapped.as_deref().unwrap_or_default(),
        )
        .map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
    let ca_pem = ca.cert_pem.clone().unwrap_or_default();
    let ca_der =
        mdm_pki::pem_to_der(&ca_pem).map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
    let csr = crate::certs::csr_der(csr_text)?;
    let issued = mdm_pki::issue_staging_cert(
        &ca_der,
        &key,
        &csr,
        &tenant_id.to_string(),
        &staging_id.to_string(),
        days,
        &mdm_pki::IssuerLinks::for_ca(mdm_http::tls::pki_base_url().as_deref(), &ca.id.to_string()),
    )
    .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    db::record_cert(
        conn,
        tenant_id,
        ca.id,
        staging_id,
        &issued.sha256,
        &issued.serial_hex,
        issued.not_before,
        issued.not_after,
    )
    .await?;
    audit::append(
        conn,
        tenant_id,
        &format!("staging:{staging_id}"),
        "staging_machine.certificate.issue",
        &format!("staging:{staging_id}"),
        json!({"sha256": issued.sha256, "serial": issued.serial_hex, "not_after": issued.not_after, "ca": ca.id}),
    )
    .await?;
    Ok(Some(json!({
        "certificate_chain": [mdm_pki::der_to_pem(&issued.der), ca_pem],
        "not_before": issued.not_before,
        "not_after": issued.not_after,
    })))
}

/// `POST /staging/v1/join`: the one-time token for a credential, the first bundle key registered,
/// and a certificate when the `staging` CA is active.
async fn join(
    State(st): State<AppState>,
    Json(body): Json<Join>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    if body.token.len() > 200 {
        return Err(ApiError::Unauthorized);
    }
    let pk = check_key(&body.bundle_key)?;
    let credential = secrets::generate_secret("mdmstg");
    let mut tx = st.pool.begin().await?;
    let version: Option<String> = body
        .version
        .as_deref()
        .map(|v| v.chars().take(40).collect());
    let m = db::join(
        &mut tx,
        &secrets::hash_secret_all(&body.token),
        &secrets::hash_secret(&credential),
        &body.bundle_key.kid,
        &pk,
        version.as_deref(),
    )
    .await?
    .ok_or(ApiError::Unauthorized)?;
    let certificate = match &body.csr {
        Some(csr) => issue_cert(&st, &mut tx, m.tenant_id, m.id, csr).await?,
        None => None,
    };
    audit::append(
        &mut tx,
        m.tenant_id,
        &format!("staging:{}", m.id),
        "staging_machine.join",
        &format!("staging:{}", m.id),
        json!({"kid": body.bundle_key.kid, "version": version}),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "staging_id": m.id,
            "tenant_id": m.tenant_id,
            "credential": credential,
            "certificate": certificate,
            "server_time": chrono::Utc::now(),
        })),
    ))
}

/// `POST /staging/v1/keys`: announce the next bundle key (rotation step 1).
async fn announce_key(
    State(st): State<AppState>,
    Extension(Gated(m)): Extension<Gated>,
    Json(k): Json<BundleKey>,
) -> ApiResult<StatusCode> {
    let pk = check_key(&k)?;
    let mut tx = st.pool.begin().await?;
    if !db::announce_key(&mut tx, m.tenant_id, m.id, &k.kid, &pk).await? {
        return Err(ApiError::Conflict(format!(
            "key `{}` is already known",
            k.kid
        )));
    }
    audit::append(
        &mut tx,
        m.tenant_id,
        &format!("staging:{}", m.id),
        "staging_machine.key_announce",
        &format!("staging:{}", m.id),
        json!({"kid": k.kid}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::CREATED)
}

/// `POST /staging/v1/keys/{kid}/activate`: switch to the announced key (the previous one stays
/// accepted while retiring).
async fn activate_key(
    State(st): State<AppState>,
    Extension(Gated(m)): Extension<Gated>,
    Path(kid): Path<String>,
) -> ApiResult<StatusCode> {
    let mut tx = st.pool.begin().await?;
    if !db::activate_key(&mut tx, m.tenant_id, m.id, &kid).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        m.tenant_id,
        &format!("staging:{}", m.id),
        "staging_machine.key_activate",
        &format!("staging:{}", m.id),
        json!({"kid": kid}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct Renew {
    csr: String,
}

/// `POST /staging/v1/certificate/renew`: a new certificate for a new key (404 without the CA).
async fn renew(
    State(st): State<AppState>,
    Extension(Gated(m)): Extension<Gated>,
    Json(body): Json<Renew>,
) -> ApiResult<Json<Value>> {
    let mut tx = st.pool.begin().await?;
    let cert = issue_cert(&st, &mut tx, m.tenant_id, m.id, &body.csr)
        .await?
        .ok_or(ApiError::NotFound)?;
    tx.commit().await?;
    Ok(Json(cert))
}

/// The exchange code `mdm-api` shares, acting for the machine itself.
fn exchange(st: &AppState, m: &db::Identity) -> mdm_exchange::Exchange {
    mdm_exchange::Exchange {
        pool: st.pool.clone(),
        tenant_id: m.tenant_id,
        content: st.content.clone(),
        settings: st.settings.clone(),
        actor: format!("staging:{}", m.id),
    }
}

/// `GET /staging/v1/status`: the number of the last results bundle taken in, so a machine whose
/// connection broke knows whether its bundle arrived.
async fn status(
    State(st): State<AppState>,
    Extension(Gated(m)): Extension<Gated>,
) -> ApiResult<Json<Value>> {
    let mut conn = st.pool.acquire().await?;
    let last = bundles::lock_results_number(&mut conn, m.tenant_id, m.id)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    Ok(Json(json!({
        "last_results_number": last,
        "server_version": mdm_http::SERVER_VERSION,
        "server_roots": crate::certs::server_roots(&st, m.tenant_id).await?,
        "server_time": chrono::Utc::now(),
    })))
}

/// `GET /staging/v1/work`: a new work bundle (a tar file) with its `ETag`; `204` when
/// `If-None-Match` names what the server would send.
async fn work(
    State(st): State<AppState>,
    Extension(Gated(m)): Extension<Gated>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let kek = st
        .kek
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("signing is not configured (MDM_KEK)".into()))?;
    let signer = mdm_signer::Signer::new(st.pool.clone(), kek.clone());
    let have = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim().trim_matches('"'));
    Ok(
        match mdm_exchange::make_work(&exchange(&st, &m), &signer, m.id, have).await? {
            Some(w) => (
                [
                    (header::CONTENT_TYPE, "application/x-tar".to_string()),
                    (header::ETAG, format!("\"{}\"", w.etag)),
                ],
                w.tar,
            )
                .into_response(),
            None => StatusCode::NO_CONTENT.into_response(),
        },
    )
}

/// `POST /staging/v1/results`: a results bundle in one request (small ones).
async fn results(
    State(st): State<AppState>,
    Extension(Gated(m)): Extension<Gated>,
    body: Body,
) -> ApiResult<Json<Value>> {
    Ok(Json(
        mdm_exchange::import_results(&exchange(&st, &m), m.id, body).await?,
    ))
}

/// `GET /staging/v1/results/uploads`: the machine's unfinished uploads with the parts received.
async fn uploads(
    State(st): State<AppState>,
    Extension(Gated(m)): Extension<Gated>,
) -> ApiResult<Json<Value>> {
    let items = bundles::uploads(&st.pool, m.tenant_id, m.id).await?;
    Ok(Json(json!({ "items": items })))
}

/// `POST /staging/v1/results/uploads`: start sending a results bundle in parts.
async fn start_upload(
    State(st): State<AppState>,
    Extension(Gated(m)): Extension<Gated>,
    Json(body): Json<mdm_exchange::NewUpload>,
) -> ApiResult<(StatusCode, Json<bundles::Upload>)> {
    let up = mdm_exchange::start_upload(&exchange(&st, &m), m.id, body).await?;
    Ok((StatusCode::CREATED, Json(up)))
}

/// `PUT /staging/v1/results/uploads/{upload}/parts/{n}`: one part, exactly its length.
async fn put_part(
    State(st): State<AppState>,
    Extension(Gated(m)): Extension<Gated>,
    Path((upload, n)): Path<(uuid::Uuid, u64)>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<StatusCode> {
    mdm_exchange::put_part(&exchange(&st, &m), (m.id, upload, n), headers, body).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /staging/v1/results/uploads/{upload}/complete`: check the whole bundle and take it in.
async fn complete_upload(
    State(st): State<AppState>,
    Extension(Gated(m)): Extension<Gated>,
    Path(upload): Path<uuid::Uuid>,
) -> ApiResult<Json<Value>> {
    Ok(Json(
        mdm_exchange::complete_upload(&exchange(&st, &m), (m.id, upload)).await?,
    ))
}

/// `DELETE /staging/v1/results/uploads/{upload}`: discard an unfinished upload.
async fn discard_upload(
    State(st): State<AppState>,
    Extension(Gated(m)): Extension<Gated>,
    Path(upload): Path<uuid::Uuid>,
) -> ApiResult<StatusCode> {
    mdm_exchange::discard_upload(&exchange(&st, &m), (m.id, upload)).await?;
    Ok(StatusCode::NO_CONTENT)
}
