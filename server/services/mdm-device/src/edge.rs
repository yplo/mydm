// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `/edge/v1`: the server side of branch-site edges (docs/design/network-edge-and-staging-sites.md,
//! phase 1). An edge joins with its one-time token and gets its own credential; with it, it asks
//! what its site needs (`/wanted`), downloads those blobs (`/content/{sha256}`), reports its state
//! (`/status`) and rolls its credential (`/credential/rotate`).
//!
//! **Identity:** once the tenant's `edge` intermediate CA is active (made like the other
//! intermediates: CSR from the server, signed offline with the root), a joining edge sends a CSR
//! and gets an edge certificate (`certificate/renew` renews it); it then signs in with it over
//! mTLS, matched by exact SHA-256 against `issued_certs.edge_id`, so revoking is immediate.
//! Without that CA, or on a plain-HTTP lab listener, the edge uses its bearer credential (stored
//! only as a hash, rotatable, two valid during a rotation). Like the device API, a caller
//! without either gets the quiet 404; a wrong one 401. The edge never sees policies, keys or the database: only content by hash, which devices
//! check against their signed policies anyway.

use crate::AppState;
use axum::{
    extract::{Path, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use mdm_core::secrets;
use mdm_db::{audit, edges};
use mdm_http::{bearer, ApiError, ApiResult};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// The edge the gate resolved (request extension).
#[derive(Clone)]
struct GatedEdge(edges::EdgeIdentity);

pub fn router(state: AppState) -> Router<AppState> {
    Router::new()
        .route(
            "/join",
            post(join).layer(middleware::from_fn(mdm_http::guard::limit_enroll)),
        )
        .route("/wanted", get(wanted))
        .route("/content/{sha256}", get(content).head(content_head))
        .route("/status", post(status))
        .route("/credential/rotate", post(rotate))
        .route("/certificate/renew", post(renew))
        .fallback(mdm_http::guard::unrecognised_fallback)
        .layer(middleware::map_response(mdm_http::version_header::<1>))
        .layer(middleware::from_fn_with_state(state, gate))
}

/// Gate in front of `/edge/v1`: joining is open (rate-limited); everything else needs an active
/// edge's credential.
async fn gate(State(st): State<AppState>, mut req: Request, next: Next) -> Response {
    let path = req.uri().path();
    let path = path.strip_prefix("/edge/v1").unwrap_or(path);
    if path == "/join" {
        return next.run(req).await;
    }
    let diag = mdm_http::guard::diagnostics(&req);
    // An edge certificate presented over mTLS comes first; a valid one is enough.
    let cert = req
        .extensions()
        .get::<crate::certs::PeerCertSha256>()
        .cloned();
    if let Some(c) = &cert {
        match edges::find_by_cert(&st.pool, &c.0).await {
            Ok(Some(e)) => {
                req.extensions_mut().insert(GatedEdge(e));
                return next.run(req).await;
            }
            Ok(None) => {}
            Err(e) => return ApiError::from(e).into_response(),
        }
    }
    let Some(credential) = bearer(req.headers()).map(str::to_string) else {
        if cert.is_some() {
            return mdm_http::guard::as_probe(ApiError::Unauthorized.into_response());
        }
        return if diag {
            mdm_http::guard::as_probe(ApiError::Unauthorized.into_response())
        } else {
            mdm_http::guard::unrecognised()
        };
    };
    match edges::find_by_credential(&st.pool, &secrets::hash_secret_all(&credential)).await {
        Ok(Some(e)) => {
            if e.used_next {
                if let Err(err) = edges::promote_next_credential(&st.pool, e.tenant_id, e.id).await
                {
                    return ApiError::from(err).into_response();
                }
            }
            req.extensions_mut().insert(GatedEdge(e));
            next.run(req).await
        }
        Ok(None) => mdm_http::guard::as_probe(ApiError::Unauthorized.into_response()),
        Err(e) => ApiError::from(e).into_response(),
    }
}

#[derive(Deserialize)]
struct Join {
    token: String,
    #[serde(default)]
    version: Option<String>,
    /// PKCS#10 request (PEM or base64) for an edge certificate, when the edge has a key.
    #[serde(default)]
    csr: Option<String>,
}

/// Issue an edge certificate from the tenant's active `edge` CA, inside the caller's transaction.
/// `Ok(None)` when there is no such CA yet (the edge keeps its bearer credential).
async fn issue_cert(
    st: &AppState,
    conn: &mut sqlx::PgConnection,
    tenant_id: uuid::Uuid,
    edge_id: uuid::Uuid,
    csr_text: &str,
) -> ApiResult<Option<Value>> {
    let Some(ca) = mdm_db::pki::active(&st.pool, tenant_id, "edge").await? else {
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
            &format!("ca_key:{tenant_id}:edge"),
            ca.key_wrapped.as_deref().unwrap_or_default(),
        )
        .map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
    let ca_pem = ca.cert_pem.clone().unwrap_or_default();
    let ca_der =
        mdm_pki::pem_to_der(&ca_pem).map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
    let csr = crate::certs::csr_der(csr_text)?;
    let issued = mdm_pki::issue_edge_cert(
        &ca_der,
        &key,
        &csr,
        &tenant_id.to_string(),
        &edge_id.to_string(),
        days,
    )
    .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    edges::record_cert(
        conn,
        tenant_id,
        ca.id,
        edge_id,
        &issued.sha256,
        &issued.serial_hex,
        issued.not_before,
        issued.not_after,
    )
    .await?;
    audit::append(
        conn,
        tenant_id,
        &format!("edge:{edge_id}"),
        "edge.certificate.issue",
        &format!("edge:{edge_id}"),
        json!({"sha256": issued.sha256, "serial": issued.serial_hex, "not_after": issued.not_after, "ca": ca.id}),
    )
    .await?;
    Ok(Some(json!({
        "certificate_chain": [mdm_pki::der_to_pem(&issued.der), ca_pem],
        "not_before": issued.not_before,
        "not_after": issued.not_after,
    })))
}

/// `POST /edge/v1/join`: exchange the one-time join token for the edge's credential.
async fn join(
    State(st): State<AppState>,
    Json(body): Json<Join>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    if body.token.len() > 200 {
        return Err(ApiError::Unauthorized);
    }
    let credential = secrets::generate_secret("mdmedg");
    let mut tx = st.pool.begin().await?;
    let e = edges::join(
        &mut tx,
        &secrets::hash_secret_all(&body.token),
        &secrets::hash_secret(&credential),
    )
    .await?
    .ok_or(ApiError::Unauthorized)?;
    let certificate = match &body.csr {
        Some(csr) => issue_cert(&st, &mut tx, e.tenant_id, e.id, csr).await?,
        None => None,
    };
    audit::append(
        &mut tx,
        e.tenant_id,
        &format!("edge:{}", e.id),
        "edge.join",
        &format!("edge:{}", e.id),
        json!({ "site_id": e.site_id, "version": body.version.map(|v| v.chars().take(40).collect::<String>()) }),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "edge_id": e.id,
            "site_id": e.site_id,
            "credential": credential,
            "certificate": certificate,
            "server_time": chrono::Utc::now(),
        })),
    ))
}

#[derive(Deserialize)]
struct Renew {
    csr: String,
}

/// `POST /edge/v1/certificate/renew`: a new edge certificate for a new key (at 70 % of the
/// lifetime, like devices). 404 while the tenant has no `edge` CA.
async fn renew(
    State(st): State<AppState>,
    Extension(GatedEdge(e)): Extension<GatedEdge>,
    Json(body): Json<Renew>,
) -> ApiResult<Json<Value>> {
    let mut tx = st.pool.begin().await?;
    let cert = issue_cert(&st, &mut tx, e.tenant_id, e.id, &body.csr)
        .await?
        .ok_or(ApiError::NotFound)?;
    tx.commit().await?;
    Ok(Json(cert))
}

/// Every content hash in a value (policy payloads name content by SHA-256).
fn hashes_in(v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::String(s) if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) => {
            out.insert(s.to_ascii_lowercase());
        }
        Value::Array(a) => a.iter().for_each(|x| hashes_in(x, out)),
        Value::Object(o) => o.values().for_each(|x| hashes_in(x, out)),
        _ => {}
    }
}

/// `GET /edge/v1/wanted`: what the site's devices need: the content the policies assigned to its
/// groups name (only what is in the content store), and the current agent packages.
async fn wanted(
    State(st): State<AppState>,
    Extension(GatedEdge(e)): Extension<GatedEdge>,
) -> ApiResult<Json<Value>> {
    let mut hashes = BTreeSet::new();
    for env in edges::site_envelopes(&st.pool, e.tenant_id, e.site_id).await? {
        if let Some(p) = serde_json::from_value::<mdm_core::envelope::Envelope>(env)
            .ok()
            .and_then(|e| e.payload_bytes().ok())
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        {
            hashes_in(&p, &mut hashes);
        }
    }
    let list: Vec<String> = hashes.into_iter().collect();
    let mut items = edges::stored_sizes(&st.pool, e.tenant_id, &list).await?;
    for (sha, size) in edges::current_agent_blobs(&st.pool, e.tenant_id).await? {
        if !items.iter().any(|(s, _)| *s == sha) {
            items.push((sha, size));
        }
    }
    items.sort();
    edges::touch(&st.pool, e.tenant_id, e.id).await?;
    let total: i64 = items.iter().map(|(_, s)| *s).sum();
    Ok(Json(json!({
        "items": items.iter().map(|(s, n)| json!({"sha256": s, "size": n})).collect::<Vec<_>>(),
        "total_bytes": total,
        "generated_at": chrono::Utc::now(),
    })))
}

async fn serve(
    st: &AppState,
    e: &edges::EdgeIdentity,
    sha256: &str,
    headers: &HeaderMap,
    head: bool,
) -> ApiResult<Response> {
    if !mdm_content::is_sha256(sha256) {
        return Err(ApiError::NotFound);
    }
    let blob = mdm_db::apps::blob(&st.pool, e.tenant_id, sha256)
        .await?
        .ok_or(ApiError::NotFound)?;
    let (src, size) = crate::content::source(st, Some(e.tenant_id), sha256)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(crate::content::respond(
        src,
        size,
        sha256,
        &blob.media_type,
        headers,
        head,
    ))
}

/// `GET /edge/v1/content/{sha256}`: any blob of the edge's tenant (the edge checks the hash; the
/// devices check it again against their signed policy). Byte ranges, as for devices.
async fn content(
    State(st): State<AppState>,
    Extension(GatedEdge(e)): Extension<GatedEdge>,
    Path(sha256): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    serve(&st, &e, &sha256, &headers, false).await
}

async fn content_head(
    State(st): State<AppState>,
    Extension(GatedEdge(e)): Extension<GatedEdge>,
    Path(sha256): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    serve(&st, &e, &sha256, &headers, true).await
}

/// `POST /edge/v1/status`: what the edge reports (cache size and items, free space, version, WAN
/// state); kept as given, at most 16 KB, shown in the console.
async fn status(
    State(st): State<AppState>,
    Extension(GatedEdge(e)): Extension<GatedEdge>,
    Json(report): Json<Value>,
) -> ApiResult<StatusCode> {
    if !report.is_object() || report.to_string().len() > 16 * 1024 {
        return Err(ApiError::BadRequest(
            "the report must be a JSON object of at most 16 KB".into(),
        ));
    }
    edges::record_report(&st.pool, e.tenant_id, e.id, &report).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /edge/v1/credential/rotate`: a new credential; the current one keeps working until the
/// new one is first used (rule 2: two valid during a change).
async fn rotate(
    State(st): State<AppState>,
    Extension(GatedEdge(e)): Extension<GatedEdge>,
) -> ApiResult<Json<Value>> {
    let credential = secrets::generate_secret("mdmedg");
    let mut tx = st.pool.begin().await?;
    edges::set_next_credential(
        &mut tx,
        e.tenant_id,
        e.id,
        &secrets::hash_secret(&credential),
    )
    .await?;
    audit::append(
        &mut tx,
        e.tenant_id,
        &format!("edge:{}", e.id),
        "edge.credential_rotate",
        &format!("edge:{}", e.id),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({ "credential": credential })))
}

/// One device's report about an edge it downloaded from.
#[derive(Deserialize)]
struct EdgeReport {
    /// The edge's address, as `mdm.content_sources@1` named it.
    url: String,
    /// `hash_mismatch`, `unreachable` or `http_error`.
    kind: String,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    detail: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct EdgeReports {
    reports: Vec<EdgeReport>,
}

/// `POST /device/v1/edge-reports` (owner, 5 Dec 2026; additive, older agents never send it):
/// what downloads from the site's edges did wrong. Reports for addresses that aren't one of the
/// tenant's edges are ignored. A hash mismatch from `edge.revoke_after_mismatch_devices`
/// different devices within 24 hours revokes the edge at once (its credential and certificates);
/// `mdm-api` then republishes the site's `Edges:` policy without it. Unreachable and HTTP errors
/// are only shown in the console.
pub(crate) async fn device_reports(
    State(st): State<AppState>,
    crate::AuthedDevice(dev): crate::AuthedDevice,
    Json(body): Json<EdgeReports>,
) -> ApiResult<Json<Value>> {
    if body.reports.len() > 50 {
        return Err(ApiError::BadRequest("at most 50 reports at a time".into()));
    }
    let threshold = st
        .settings
        .get(&st.pool, dev.tenant_id)
        .await?
        .int("edge.revoke_after_mismatch_devices");
    let (mut recorded, mut revoked) = (0, vec![]);
    for r in &body.reports {
        let kind = r.kind.as_str();
        if !matches!(kind, "hash_mismatch" | "unreachable" | "http_error") || r.url.len() > 300 {
            continue;
        }
        let url = r.url.trim().trim_end_matches('/');
        let Some(edge_id) = edges::edge_by_url(&st.pool, dev.tenant_id, url).await? else {
            continue;
        };
        let sha = r
            .sha256
            .as_deref()
            .map(str::to_ascii_lowercase)
            .filter(|s| mdm_content::is_sha256(s));
        let detail: Option<String> = r.detail.as_deref().map(|d| d.chars().take(300).collect());
        let mut tx = st.pool.begin().await?;
        edges::insert_report(
            &mut tx,
            dev.tenant_id,
            edge_id,
            dev.id,
            kind,
            sha.as_deref(),
            detail.as_deref(),
        )
        .await?;
        recorded += 1;
        if kind == "hash_mismatch" && threshold > 0 {
            let devices = edges::mismatch_devices(&mut tx, dev.tenant_id, edge_id).await?;
            if devices >= threshold && edges::revoke_edge(&mut tx, dev.tenant_id, edge_id).await? {
                audit::append(
                    &mut tx,
                    dev.tenant_id,
                    "system:edge-reports",
                    "edge.revoke",
                    &format!("edge:{edge_id}"),
                    json!({"reason": "hash mismatches reported by devices", "devices": devices, "threshold": threshold}),
                )
                .await?;
                tracing::warn!(%edge_id, devices, "edge revoked: devices reported files that didn't match their hash");
                revoked.push(edge_id);
            }
        }
        tx.commit().await?;
    }
    Ok(Json(json!({ "recorded": recorded, "revoked": revoked })))
}
