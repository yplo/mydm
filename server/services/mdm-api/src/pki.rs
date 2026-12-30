// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! PKI administration (PLAN.md, "Built-in certificate authority"): register the offline root,
//! create intermediates (key wrapped under the KEK, CSR signed offline by the root), list the CAs,
//! and replace the root: the next one is announced to devices, switched to, and the old one
//! retired (docs/design/root-ca-rotation.md; the signed list of roots is `server_trust.rs`).

use crate::key_approval::{gate, Held, Op, Run};
use crate::rbac::actor;
use crate::{server_trust, AppState};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use mdm_db::served_certs::{self, ServedCert};
use mdm_db::{audit, pki};
use mdm_http::{ApiError, ApiResult};
use mdm_pki::CaRole;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgConnection;
use uuid::Uuid;

fn bad(e: impl std::fmt::Display) -> ApiError {
    ApiError::BadRequest(e.to_string())
}

#[derive(Serialize)]
pub struct PkiOverview {
    authorities: Vec<pki::Ca>,
    live_issued_certificates: i64,
    rotation: Rotation,
    blocks: crate::codesign_block::BlockState,
}

/// How far devices are with the newest list of trusted roots (contract §50).
#[derive(Serialize)]
pub struct Rotation {
    /// Version of the newest list; `null` until a second root is registered.
    trust_version: Option<i64>,
    devices: pki::TrustCounts,
    /// Root by the intermediate it signed: both IDs, for intermediates in use.
    signed_by: Vec<SignedBy>,
}

#[derive(Serialize)]
pub struct SignedBy {
    intermediate_id: Uuid,
    root_id: Uuid,
}

/// The root that signed an intermediate.
fn signer_of<'a>(
    ca: &pki::Ca,
    mut roots: impl Iterator<Item = &'a pki::Ca>,
) -> Option<&'a pki::Ca> {
    let der = mdm_pki::pem_to_der(ca.cert_pem.as_deref()?).ok()?;
    roots.find(|r| mdm_http::tls::signed_by_root(&der, r))
}

fn signer_of_der<'a>(der: &[u8], roots: &'a [pki::Ca]) -> Option<&'a pki::Ca> {
    roots.iter().find(|r| mdm_http::tls::signed_by_root(der, r))
}

/// The certificate authorities, and how far a root rotation has come on the devices.
pub async fn overview(State(st): State<AppState>) -> ApiResult<Json<PkiOverview>> {
    let cas = pki::list(&st.pool, st.tenant_id).await?;
    let issued = pki::issued_count(&st.pool, st.tenant_id).await?;
    let trust_version = pki::latest_server_trust(&st.pool, st.tenant_id)
        .await?
        .map(|(v, _)| v);
    let blocks = crate::codesign_block::state(&st, &cas).await?;
    let mut conn = st.pool.acquire().await?;
    let devices =
        pki::trust_counts(&mut conn, st.tenant_id, trust_version.unwrap_or_default()).await?;
    let signed_by = cas
        .iter()
        .filter(|c| c.role != "root" && c.status == "active")
        .filter_map(|c| {
            let root = signer_of(c, cas.iter().filter(|r| r.role == "root"))?;
            Some(SignedBy {
                intermediate_id: c.id,
                root_id: root.id,
            })
        })
        .collect();
    Ok(Json(PkiOverview {
        authorities: cas,
        live_issued_certificates: issued,
        rotation: Rotation {
            trust_version,
            devices,
            signed_by,
        },
        blocks,
    }))
}

#[derive(Clone, Serialize, Deserialize)]
pub struct RootIn {
    pub(crate) certificate_pem: String,
    /// For the next root: its name and key signed by the root in use
    /// (`mydmctl keytool ca-root-next`), so devices that know only the old root stay connected.
    #[serde(default)]
    pub(crate) cross_certificate_pem: Option<String>,
}

/// Key hashes (SubjectPublicKeyInfo, `mdm_pki::spki_sha256`) of a tenant's CAs whose status is in
/// `statuses`, except `except`.
async fn keys_of(
    pool: &sqlx::PgPool,
    t: Uuid,
    statuses: &[&str],
    except: Option<Uuid>,
) -> sqlx::Result<Vec<String>> {
    Ok(pki::list(pool, t)
        .await?
        .into_iter()
        .filter(|c| statuses.contains(&c.status.as_str()) && Some(c.id) != except)
        .filter_map(|c| mdm_pki::pem_to_der(c.cert_pem.as_deref()?).ok())
        .filter_map(|d| mdm_pki::spki_sha256(&d).ok())
        .collect())
}

/// Keys of the CAs devices must keep trusting: roots `active`, `next` or `retiring` and
/// intermediates in use. Never listed as revoked (contract §50.6).
pub async fn keys_in_use(
    pool: &sqlx::PgPool,
    t: Uuid,
    except: Option<Uuid>,
) -> sqlx::Result<Vec<String>> {
    keys_of(pool, t, &["active", "next", "retiring"], except).await
}

/// Refuse a CA certificate whose key was revoked as leaked: devices refuse every certificate of
/// that key (contract §50.6), so it could never be used.
async fn refuse_revoked_key(st: &AppState, der: &[u8]) -> ApiResult<()> {
    let key = mdm_pki::spki_sha256(der).map_err(bad)?;
    if keys_of(&st.pool, st.tenant_id, &["revoked"], None)
        .await?
        .contains(&key)
    {
        return Err(ApiError::Conflict(
            "this certificate's key was revoked as leaked and can't be used again: make a new key"
                .into(),
        ));
    }
    Ok(())
}

/// Refuse to revoke a CA whose key another CA in use holds: devices would refuse that one too.
async fn refuse_key_in_use(st: &AppState, ca: &pki::Ca, id: Uuid) -> ApiResult<()> {
    let Some(der) = ca
        .cert_pem
        .as_deref()
        .and_then(|p| mdm_pki::pem_to_der(p).ok())
    else {
        return Ok(());
    };
    let key = mdm_pki::spki_sha256(&der).map_err(bad)?;
    if keys_in_use(&st.pool, st.tenant_id, Some(id))
        .await?
        .contains(&key)
    {
        return Err(ApiError::Conflict(
            "a CA in use has the same key: devices would refuse it too. Replace that one first"
                .into(),
        ));
    }
    Ok(())
}

/// Register the public half of an offline root (`mdm-keytool ca-root-new`). Its SHA-256 is the pin
/// devices check at first contact (`MDM_CA_SHA256`, QR `ca_sha256`). A later root becomes the next
/// one and is announced to devices; registering it again adds a missing cross-signed certificate.
/// `202` with `request` when a second admin must approve it (`keys.two_admin`), as for every step
/// below.
pub async fn add_root(
    State(st): State<AppState>,
    Json(b): Json<RootIn>,
) -> ApiResult<Held<pki::Ca>> {
    let done = gate(&st, Op::AddRoot(b)).await?;
    // `200`: the root was there and got its cross-signed certificate.
    let code = if done.added() {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    done.ca(code)
}

/// The root, and whether it is new here.
pub(crate) async fn register_root(
    st: &AppState,
    conn: &mut PgConnection,
    b: &RootIn,
    run: &Run,
) -> ApiResult<(pki::Ca, bool)> {
    let der = mdm_pki::pem_to_der(&b.certificate_pem).map_err(bad)?;
    let info = mdm_pki::inspect(&der).map_err(bad)?;
    if !info.is_ca || info.subject != info.issuer || !mdm_pki::signed_by(&der, &der) {
        return Err(ApiError::BadRequest(
            "a root must be a self-signed CA certificate".into(),
        ));
    }
    if info.not_after <= chrono::Utc::now() {
        return Err(bad("this root has ended"));
    }
    let cross = b
        .cross_certificate_pem
        .as_deref()
        .filter(|p| !p.trim().is_empty())
        .map(mdm_pki::pem_to_der)
        .transpose()
        .map_err(bad)?;
    refuse_revoked_key(st, &der).await?;
    // Its key family's chain: an RSA root rotates beside the ECDSA one, never into it.
    let family = mdm_pki::family_of(&der).map_err(bad)?;
    let sha = mdm_pki::sha256_hex(&der);
    let roots = pki::lock_roots(conn, st.tenant_id, family.as_str()).await?;
    let known = roots.iter().find(|r| r.cert_sha256.as_ref() == Some(&sha));
    // The root this one follows: the one in use, or for a root already switched to, the one
    // registered before it.
    let before = match known {
        Some(k) => roots.iter().rev().find(|r| r.created_at < k.created_at),
        None => roots.iter().rev().find(|r| r.status == "active"),
    };
    if let Some(old) = before {
        let old = mdm_pki::pem_to_der(old.cert_pem.as_deref().unwrap_or_default())
            .map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
        mdm_pki::check_next_root(&der, cross.as_deref(), &old).map_err(bad)?;
    } else if cross.is_some() {
        return Err(bad(
            "there is no older root that could have signed this one",
        ));
    }
    let cross_pem = cross.as_deref().map(mdm_pki::der_to_pem);
    let (new, ca) = match known {
        Some(k) if matches!(k.status.as_str(), "retired" | "revoked") => {
            return Err(ApiError::Conflict(
                "this root was retired and can't come back: make a new one".into(),
            ))
        }
        Some(k) => match (&k.cross_cert_pem, &cross_pem) {
            (None, Some(pem)) => (
                false,
                pki::set_cross_cert(conn, st.tenant_id, k.id, pem).await?,
            ),
            _ => {
                return Err(ApiError::Conflict("this root is registered already".into()));
            }
        },
        None => {
            if roots.iter().any(|r| r.status == "next") {
                return Err(ApiError::Conflict(
                    "another root is waiting to be switched to: switch to it or give it up first"
                        .into(),
                ));
            }
            let status = if roots.iter().any(|r| r.status == "active") {
                "next"
            } else {
                "active"
            };
            let ca = pki::insert_root(
                conn,
                st.tenant_id,
                &mdm_pki::der_to_pem(&der),
                cross_pem.as_deref(),
                &sha,
                info.not_after,
                status,
                &actor(),
                family.as_str(),
            )
            .await?;
            (true, ca)
        }
    };
    audit::append(
        conn,
        st.tenant_id,
        &actor(),
        "pki.root.register",
        &format!("ca:{}", ca.id),
        run.detail(
            json!({"sha256": sha, "subject": info.subject, "status": ca.status,
            "cross_signed": ca.cross_cert_pem.is_some(), "key_family": family.as_str()}),
        ),
    )
    .await?;
    Ok((ca, new))
}

/// What follows once a change of the roots is committed: devices are told.
pub(crate) async fn after_root_change(st: &AppState) {
    server_trust::publish_now(st).await;
    crate::default_policies::sync_roots_soon(st);
}

#[derive(Clone, Serialize, Deserialize)]
pub struct RootStepIn {
    /// How many devices may be left without the new list, as the overview counts them. Needed only
    /// when there are any.
    #[serde(default)]
    pub(crate) confirm_missing: Option<i64>,
    /// Retiring only: the old root's key may be in other hands. Its chain is no longer sent, so
    /// devices that know nothing newer must be enrolled again.
    #[serde(default)]
    pub(crate) compromised: bool,
}

/// The key family of a root, for its rotation steps.
async fn root_family(st: &AppState, id: Uuid) -> ApiResult<String> {
    match pki::get(&st.pool, st.tenant_id, id).await? {
        Some(c) if c.role == "root" => Ok(c.key_family),
        _ => Err(ApiError::NotFound),
    }
}

/// Stop unless the admin confirmed at least this many devices that a step leaves behind.
fn confirm(missing: i64, confirmed: Option<i64>, what: &str) -> ApiResult<()> {
    if missing > confirmed.unwrap_or(0) {
        return Err(ApiError::Conflict(format!(
            "{missing} devices {what}: wait for them, or confirm that number"
        )));
    }
    Ok(())
}

/// With `settings.two_admin` on, whoever registered a root can't take the next step with it alone.
/// A step that goes through a request (`keys.two_admin`) has its second admin already.
async fn second_admin(st: &AppState, registered_by: Option<String>, run: &Run) -> ApiResult<()> {
    if run.asks_second_admin() {
        return Ok(());
    }
    let on = st
        .settings
        .get(&st.pool, st.tenant_id)
        .await?
        .bool("settings.two_admin");
    if !on {
        return Ok(());
    }
    crate::break_glass::refuse_as_second_admin(st).await?;
    if registered_by.as_deref() == Some(actor().as_str()) {
        return Err(ApiError::Forbidden {
            code: "second_admin_required",
            message: "another admin must switch to a root you registered",
        });
    }
    Ok(())
}

/// Switch to a root: new intermediates are signed by it from now on, and the one before is
/// retiring. Refused while devices still lack the list that names it, unless their number is
/// confirmed.
pub async fn activate_root(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<RootStepIn>,
) -> ApiResult<Held<pki::Ca>> {
    gate(&st, Op::ActivateRoot { id, step: b })
        .await?
        .ca(StatusCode::OK)
}

pub(crate) async fn switch_root(
    st: &AppState,
    conn: &mut PgConnection,
    id: Uuid,
    b: &RootStepIn,
    run: &Run,
) -> ApiResult<pki::Ca> {
    let family = root_family(st, id).await?;
    let roots = pki::lock_roots(conn, st.tenant_id, &family).await?;
    let root = roots
        .iter()
        .find(|r| r.id == id)
        .ok_or(ApiError::NotFound)?;
    let others = roots.iter().any(|r| r.id != id && r.status == "active");
    if root.status != "next" && !(root.status == "active" && others) {
        return Err(ApiError::Conflict(format!(
            "this root is {}: only the next one can be switched to",
            root.status
        )));
    }
    second_admin(st, pki::created_by(conn, st.tenant_id, id).await?, run).await?;
    let version = pki::latest_server_trust(&st.pool, st.tenant_id)
        .await?
        .map_or(0, |(v, _)| v);
    let n = pki::trust_counts(conn, st.tenant_id, version).await?;
    // Without a list nobody has been told, whatever version they report.
    let mut missing = if version == 0 {
        n.current + n.behind
    } else {
        n.behind
    };
    if root.cross_cert_pem.is_none() {
        // Nothing else leads an older agent to the new root.
        missing += n.not_reported;
    }
    confirm(missing, b.confirm_missing, "don't know the next root yet")?;
    let ca = pki::switch_root(conn, st.tenant_id, id).await?;
    audit::append(
        conn,
        st.tenant_id,
        &actor(),
        "pki.root.activate",
        &format!("ca:{id}"),
        run.detail(json!({"sha256": ca.cert_sha256, "devices": n, "missing": missing})),
    )
    .await?;
    Ok(ca)
}

/// Retire a replaced root, or give up the next one. Devices drop it with the next list. Refused
/// while an intermediate in use is signed by it.
pub async fn retire_root(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<RootStepIn>,
) -> ApiResult<Held<pki::Ca>> {
    gate(&st, Op::RetireRoot { id, step: b })
        .await?
        .ca(StatusCode::OK)
}

pub(crate) async fn end_root(
    st: &AppState,
    conn: &mut PgConnection,
    id: Uuid,
    b: &RootStepIn,
    run: &Run,
) -> ApiResult<pki::Ca> {
    let family = root_family(st, id).await?;
    let roots = pki::lock_roots(conn, st.tenant_id, &family).await?;
    let root = roots
        .iter()
        .find(|r| r.id == id)
        .ok_or(ApiError::NotFound)?;
    let mut missing = 0;
    match root.status.as_str() {
        "next" => {}
        "retiring" => {
            let cas = pki::list(&st.pool, st.tenant_id).await?;
            let using: Vec<&str> = cas
                .iter()
                .filter(|c| c.role != "root" && c.status == "active")
                .filter(|c| signer_of(c, std::iter::once(root)).is_some())
                .map(|c| c.role.as_str())
                .collect();
            if !using.is_empty() {
                return Err(ApiError::Conflict(format!(
                    "this root still signs intermediates in use ({}): replace them first",
                    using.join(", ")
                )));
            }
            if b.compromised {
                let version = pki::latest_server_trust(&st.pool, st.tenant_id)
                    .await?
                    .map_or(0, |(v, _)| v);
                let n = pki::trust_counts(conn, st.tenant_id, version).await?;
                missing = n.behind + n.not_reported;
                if version == 0 {
                    missing += n.current;
                }
                confirm(
                    missing,
                    b.confirm_missing,
                    "may know only this root and would have to be enrolled again",
                )?;
            }
        }
        // The RSA chain is optional: its last root can go once its intermediates are withdrawn.
        // Default policies then take it out of device trust stores.
        "active"
            if family != pki::ECDSA
                && !roots.iter().any(|r| r.id != id && r.status == "active") =>
        {
            let cas = pki::list(&st.pool, st.tenant_id).await?;
            let using: Vec<&str> = cas
                .iter()
                .filter(|c| c.role != "root" && c.status == "active")
                .filter(|c| signer_of(c, std::iter::once(root)).is_some())
                .map(|c| c.role.as_str())
                .collect();
            if !using.is_empty() {
                return Err(ApiError::Conflict(format!(
                    "this root still signs intermediates in use ({}): withdraw them first",
                    using.join(", ")
                )));
            }
        }
        "active" => {
            return Err(ApiError::Conflict(
                "this root is in use: switch to another one first".into(),
            ))
        }
        other => return Err(ApiError::Conflict(format!("this root is already {other}"))),
    }
    let to = if b.compromised { "revoked" } else { "retired" };
    if b.compromised {
        refuse_key_in_use(st, root, id).await?;
    }
    let was = root.status.clone();
    let ca = pki::end_root(conn, st.tenant_id, id, to).await?;
    audit::append(
        conn,
        st.tenant_id,
        &actor(),
        "pki.root.retire",
        &format!("ca:{id}"),
        run.detail(json!({"sha256": ca.cert_sha256, "from": was, "to": to, "missing": missing})),
    )
    .await?;
    Ok(ca)
}

/// The organization (O) and country (C) new CAs name: the Organization and Region settings, each
/// else the active root's, so the chain names one organization.
pub async fn organization(st: &AppState) -> ApiResult<(String, String)> {
    let v = st.settings.get(&st.pool, st.tenant_id).await?;
    let mut org = v.str("branding.organization").trim().to_string();
    let mut country = mdm_pki::country_code(Some(&v.str("locale.region"))).unwrap_or_default();
    if org.is_empty() || country.is_empty() {
        if let Some(root) = pki::active(&st.pool, st.tenant_id, "root").await? {
            let der = mdm_pki::pem_to_der(root.cert_pem.as_deref().unwrap_or_default());
            if let Ok((o, c)) = der.and_then(|d| mdm_pki::subject_org(&d)) {
                if org.is_empty() {
                    org = o.unwrap_or_default();
                }
                if country.is_empty() {
                    country = c.unwrap_or_default();
                }
            }
        }
    }
    Ok((org, country))
}

#[derive(Clone, Serialize, Deserialize)]
pub struct IntermediateIn {
    pub(crate) role: String,
    /// `ecdsa-p384` (default) or `rsa-4096`: the chain the intermediate joins, signed by that
    /// family's root. `ecdsa-p256` only for installs that still want it.
    #[serde(default)]
    pub(crate) key_type: Option<String>,
}

/// Start an intermediate: the key is made here and wrapped under the KEK; the CSR goes to the
/// offline root (`mdm-keytool ca-sign-intermediate`).
pub async fn new_intermediate(
    State(st): State<AppState>,
    Json(b): Json<IntermediateIn>,
) -> ApiResult<Held<pki::Ca>> {
    gate(&st, Op::CreateIntermediate(b))
        .await?
        .ca(StatusCode::CREATED)
}

/// Whether an intermediate can be made as asked, without making its key.
pub(crate) fn check_intermediate(
    st: &AppState,
    b: &IntermediateIn,
) -> ApiResult<(CaRole, mdm_pki::KeyType)> {
    let role = CaRole::parse(&b.role)
        .ok_or_else(|| bad("`role` must be device_identity, server_tls or network"))?;
    kek(st)?;
    let key_type = match b.key_type.as_deref() {
        None | Some("") => mdm_pki::KeyType::EcdsaP384,
        Some(k) => mdm_pki::KeyType::parse(k)
            .ok_or_else(|| bad("`key_type` must be ecdsa-p384, rsa-4096 or ecdsa-p256"))?,
    };
    // Only server TLS (for clients that take only RSA) and code signing (docs/design/
    // rsa-code-signing.md) have an RSA twin; devices, edges and the network role use the ECDSA
    // chain, so an RSA one would never be used.
    if key_type.family() == mdm_pki::KeyFamily::Rsa
        && !matches!(role, CaRole::ServerTls | CaRole::CodeSigning)
    {
        return Err(bad(
            "RSA intermediates are for server_tls and code_signing only",
        ));
    }
    Ok((role, key_type))
}

fn kek(st: &AppState) -> ApiResult<&mdm_signer::Kek> {
    Ok(&st
        .signer
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("MDM_KEK is not set".into()))?
        .kek)
}

pub(crate) async fn create_intermediate(
    st: &AppState,
    conn: &mut PgConnection,
    b: &IntermediateIn,
    run: &Run,
) -> ApiResult<pki::Ca> {
    let (role, key_type) = check_intermediate(st, b)?;
    let (org, country) = organization(st).await?;
    let tenant = st.tenant_id.to_string();
    // An RSA 4096 key takes seconds to make: off the request threads.
    let (key, csr) = tokio::task::spawn_blocking(move || {
        let names = mdm_pki::Org {
            name: Some(org.as_str()),
            country: Some(country.as_str()),
        };
        mdm_pki::new_intermediate_csr_for(role, &tenant, names, key_type)
    })
    .await
    .map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?
    .map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
    let (kek_kid, wrapped) =
        kek(st)?.wrap(&format!("ca_key:{}:{}", st.tenant_id, role.as_str()), &key);
    let csr_pem = pem("CERTIFICATE REQUEST", &csr);
    let ca = pki::insert_pending(
        conn,
        st.tenant_id,
        role.as_str(),
        &csr_pem,
        &kek_kid,
        &wrapped,
        &actor(),
        key_type.family().as_str(),
    )
    .await?;
    audit::append(
        conn,
        st.tenant_id,
        &actor(),
        "pki.intermediate.create",
        &format!("ca:{}", ca.id),
        run.detail(json!({"role": role.as_str(), "key_type": key_type.as_str()})),
    )
    .await?;
    Ok(ca)
}

fn pem(label: &str, der: &[u8]) -> String {
    mdm_pki::der_to_pem(der).replace("CERTIFICATE", label)
}

#[derive(Deserialize)]
pub struct CertIn {
    certificate_pem: String,
}

/// Upload the root-signed certificate for a pending intermediate and make it active.
pub async fn upload_intermediate(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<CertIn>,
) -> ApiResult<Held<pki::Ca>> {
    gate(
        &st,
        Op::AddIntermediateCertificate {
            id,
            certificate_pem: b.certificate_pem,
        },
    )
    .await?
    .ca(StatusCode::OK)
}

pub(crate) async fn activate_intermediate(
    st: &AppState,
    conn: &mut PgConnection,
    id: Uuid,
    certificate_pem: &str,
    run: &Run,
) -> ApiResult<pki::Ca> {
    let ca = pki::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if ca.status != "pending" {
        return Err(ApiError::Conflict(
            "this intermediate is not waiting for a certificate".into(),
        ));
    }
    let der = mdm_pki::pem_to_der(certificate_pem).map_err(bad)?;
    let info = mdm_pki::inspect(&der).map_err(bad)?;
    if !info.is_ca {
        return Err(bad("the certificate is not a CA certificate"));
    }
    refuse_revoked_key(st, &der).await?;
    // It must be signed by a root in use of its own chain and carry the key we generated.
    let roots = pki::all_roots_in(&st.pool, st.tenant_id, &ca.key_family).await?;
    match signer_of_der(&der, &roots).map(|r| r.status.as_str()) {
        Some("active") => {}
        Some("next") => {
            return Err(bad(
                "the certificate is signed by the next root: switch to that root first",
            ))
        }
        Some(_) => {
            return Err(bad(
                "the certificate is signed by a replaced root: sign it with the one in use",
            ))
        }
        None => return Err(bad("the certificate is not signed by a registered root")),
    }
    let key = kek(st)?
        .unwrap(
            ca.key_kek_kid.as_deref().unwrap_or_default(),
            &format!("ca_key:{}:{}", st.tenant_id, ca.role),
            ca.key_wrapped.as_deref().unwrap_or_default(),
        )
        .map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
    if mdm_pki::public_key_of(&key).map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?
        != info.public_key_der
    {
        return Err(bad(
            "the certificate does not match this intermediate's key",
        ));
    }
    let sha = mdm_pki::sha256_hex(&der);
    let ca = pki::activate(
        conn,
        st.tenant_id,
        id,
        &mdm_pki::der_to_pem(&der),
        &sha,
        info.not_after,
    )
    .await?
    .ok_or(ApiError::NotFound)?;
    audit::append(
        conn,
        st.tenant_id,
        &actor(),
        "pki.intermediate.activate",
        &format!("ca:{id}"),
        run.detail(json!({"role": ca.role, "sha256": sha})),
    )
    .await?;
    Ok(ca)
}

/// One certificate authority's end date (docs/design/root-ca-rotation.md, "Certificate health").
#[derive(Debug, Serialize)]
pub struct CaHealth {
    id: Uuid,
    role: String,
    /// `ecdsa` or `rsa` (the server TLS chain for clients that take only RSA).
    key_family: String,
    status: String,
    cert_sha256: Option<String>,
    not_after: Option<chrono::DateTime<chrono::Utc>>,
    /// Whole days until it ends; negative once it has ended; `null` without a certificate.
    days_left: Option<i64>,
    /// `ok`, `ending_soon` (within `ca_warn_days`), `ended`, or `no_certificate` (an intermediate
    /// whose request waits for the offline signature).
    state: &'static str,
    /// Admins are warned about it: an active or next CA that ends soon or has ended. A retiring
    /// one is already being replaced.
    warn: bool,
}

/// The certificate one of MyDM's services shows right now, as that service reports it.
#[derive(Debug, Serialize)]
pub struct ServerCertHealth {
    /// `device_api`, `mqtt`, `device_sso` (the certificate address of silent sign-in) or
    /// `reverse_proxy` (files written for a reverse proxy).
    service: String,
    /// The machine or container it runs on.
    host: String,
    /// Where it listens, or the folder it writes the files to.
    address: String,
    /// `ca`: issued from the server TLS CA and renewed by the service; `file`: read from files.
    source: String,
    names: Vec<String>,
    issuer: Option<String>,
    /// `ecdsa` or `rsa`; `null` for another kind of key.
    key_family: Option<String>,
    /// `null` while the service has no certificate.
    sha256: Option<String>,
    valid_from: Option<chrono::DateTime<chrono::Utc>>,
    not_after: Option<chrono::DateTime<chrono::Utc>>,
    days_left: Option<i64>,
    /// When the service renews it by itself; `null` for one from files.
    renews_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Since when the service shows this certificate.
    served_since: chrono::DateTime<chrono::Utc>,
    /// Why getting or replacing it fails, while it does.
    error: Option<String>,
    error_since: Option<chrono::DateTime<chrono::Utc>>,
    reported_at: chrono::DateTime<chrono::Utc>,
    /// `ok`, `ending_soon` (one from files), `ended`, `failing` (replacing it fails; the one shown
    /// still works) or `no_certificate`.
    state: &'static str,
    /// Admins are warned about it.
    warn: bool,
}

/// Hours that getting or replacing a certificate must have failed before admins are warned:
/// services try every minute, and a database restart isn't a problem to look at.
const SERVED_GRACE_HOURS: i64 = 1;

/// A server certificate's state on `now` and whether to warn. One from files is ending soon within
/// `warn_days`, but not before the last quarter of its lifetime, so that a short-lived one somebody
/// renews on time never warns. A service without a certificate is no fault before there is a
/// server TLS CA (`has_ca`) to get it from.
pub fn served_state(
    c: &ServedCert,
    now: chrono::DateTime<chrono::Utc>,
    warn_days: i64,
    has_ca: bool,
) -> (&'static str, bool) {
    let lasting = c
        .error_since
        .is_some_and(|t| now - t >= chrono::Duration::hours(SERVED_GRACE_HOURS));
    if c.sha256.is_none() {
        let expected = has_ca || c.source == served_certs::FROM_FILE;
        return ("no_certificate", lasting && expected);
    }
    if let Some(end) = c.not_after {
        if end <= now {
            return ("ended", true);
        }
        let quarter = c.valid_from.map(|start| (end - start) / 4);
        let soon = chrono::Duration::days(warn_days);
        let soon = quarter.map_or(soon, |q| q.min(soon));
        if c.source == served_certs::FROM_FILE && end - now <= soon {
            return ("ending_soon", true);
        }
    }
    match c.error {
        Some(_) => ("failing", lasting),
        None => ("ok", false),
    }
}

/// Certificate health: when the CAs end, and how the certificates issued to devices, edges and
/// staging machines stand.
#[derive(Debug, Serialize)]
pub struct PkiHealth {
    /// Setting `pki.ca_warn_days`: CAs ending within this many days are `ending_soon`.
    ca_warn_days: i64,
    /// Setting `pki.cert_warn_days`: issued certificates ending within this many days count as
    /// ending soon.
    cert_warn_days: i64,
    /// Every CA that isn't retired, roots first.
    authorities: Vec<CaHealth>,
    /// Per kind of holder: `device`, `edge`, `staging`.
    issued: Vec<pki::IssuedHealth>,
    /// Each service renews a server certificate made from the server TLS CA this many days before
    /// it ends, and whenever the CA changes.
    server_renew_days: i64,
    /// The certificates the services show now. A service that hasn't reported for a quarter of an
    /// hour is left out.
    server_certs: Vec<ServerCertHealth>,
    /// Setting `pki.key_warn_days`: signing keys ending within this many days are `ending_soon`.
    key_warn_days: i64,
    /// Signing keys in use or announced (`active`, `next`), ending first. The same states as the
    /// CAs' (`ca_state`), from `valid_until`.
    keys: Vec<KeyHealth>,
    /// The client certificate MyDM signs in with at the OpenID Connect provider, while that is
    /// the method in use (`cert_warn_days` applies).
    #[serde(skip_serializing_if = "Option::is_none")]
    oidc_client: Option<crate::oidc_client_key::ClientCertHealth>,
    /// Keys from the server's environment (`MDM_KEK` and others) and since when they are in use.
    environment_keys: Vec<crate::environment_keys::EnvironmentKeyHealth>,
}

/// One signing key's end date.
#[derive(Debug, Serialize)]
pub struct KeyHealth {
    kid: String,
    role: String,
    algorithm: String,
    status: String,
    valid_until: chrono::DateTime<chrono::Utc>,
    /// Whole days until it ends; negative once it has ended.
    days_left: i64,
    /// `ok`, `ending_soon` (within `key_warn_days`) or `ended`.
    state: &'static str,
    /// Admins are warned about it: an active key that ends soon or has ended (a next key that
    /// ends soon is announced but not signing yet, so its replacement isn't urgent).
    warn: bool,
}

/// A CA's state on `now`, given its end date and the warning time.
pub fn ca_state(
    not_after: Option<chrono::DateTime<chrono::Utc>>,
    now: chrono::DateTime<chrono::Utc>,
    warn_days: i64,
) -> (&'static str, Option<i64>) {
    let Some(end) = not_after else {
        return ("no_certificate", None);
    };
    let left = end - now;
    let days = left.num_days();
    let state = if left <= chrono::Duration::zero() {
        "ended"
    } else if left <= chrono::Duration::days(warn_days) {
        "ending_soon"
    } else {
        "ok"
    };
    (state, Some(days))
}

/// When the certificate authorities and signing keys end and how many issued certificates end
/// soon or have ended.
pub async fn health(State(st): State<AppState>) -> ApiResult<Json<PkiHealth>> {
    Ok(Json(load_health(&st).await?))
}

/// The certificate health answer, for the route and the home page (`dashboard.rs`), so both
/// count the same things.
pub async fn load_health(st: &AppState) -> ApiResult<PkiHealth> {
    let v = st.settings.get(&st.pool, st.tenant_id).await?;
    let ca_warn_days = v.int("pki.ca_warn_days");
    let cert_warn_days = v.int("pki.cert_warn_days");
    let key_warn_days = v.int("pki.key_warn_days");
    let now = chrono::Utc::now();
    let mut authorities: Vec<CaHealth> = pki::list(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .filter(|c| c.status != "retired" && c.status != "revoked")
        .map(|c| {
            let (state, days_left) = ca_state(c.not_after, now, ca_warn_days);
            let warn = matches!(c.status.as_str(), "active" | "next")
                && matches!(state, "ending_soon" | "ended");
            CaHealth {
                id: c.id,
                role: c.role,
                key_family: c.key_family,
                status: c.status,
                cert_sha256: c.cert_sha256,
                not_after: c.not_after,
                days_left,
                state,
                warn,
            }
        })
        .collect();
    authorities.sort_by_key(|c| {
        (
            c.role != "root",
            c.key_family != mdm_db::pki::ECDSA,
            c.not_after,
        )
    });
    let issued = pki::issued_health(
        &st.pool,
        st.tenant_id,
        i32::try_from(cert_warn_days).unwrap_or(i32::MAX),
    )
    .await?;
    let mut keys: Vec<KeyHealth> = mdm_db::keys::list(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .filter(|k| matches!(k.status.as_str(), "active" | "next"))
        .map(|k| {
            let (state, days_left) = ca_state(Some(k.valid_until), now, key_warn_days);
            KeyHealth {
                warn: k.status == "active" && matches!(state, "ending_soon" | "ended"),
                kid: k.kid,
                role: k.role,
                algorithm: k.algorithm,
                status: k.status,
                valid_until: k.valid_until,
                days_left: days_left.unwrap_or_default(),
                state,
            }
        })
        .collect();
    keys.sort_by_key(|k| k.valid_until);
    let oidc_client = crate::oidc_client_key::health(st, now, cert_warn_days).await?;
    let has_ca = authorities
        .iter()
        .any(|c| c.role == "server_tls" && c.status == "active");
    let server_certs = served_certs::list(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .map(|c| {
            let (state, warn) = served_state(&c, now, cert_warn_days, has_ca);
            ServerCertHealth {
                days_left: c.not_after.map(|end| (end - now).num_days()),
                service: c.service,
                host: c.host,
                address: c.address,
                source: c.source,
                names: c.names,
                issuer: c.issuer,
                key_family: c.key_family,
                sha256: c.sha256,
                valid_from: c.valid_from,
                not_after: c.not_after,
                renews_at: c.renews_at,
                served_since: c.served_since,
                error: c.error,
                error_since: c.error_since,
                reported_at: c.reported_at,
                state,
                warn,
            }
        })
        .collect();
    Ok(PkiHealth {
        ca_warn_days,
        cert_warn_days,
        authorities,
        issued,
        server_renew_days: mdm_http::tls::SERVER_RENEW_BEFORE_DAYS,
        server_certs,
        key_warn_days,
        keys,
        oidc_client,
        environment_keys: crate::environment_keys::health(st, &v, now).await?,
    })
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct WithdrawIn {
    /// The CA's key may be in other hands: revoke it and every certificate it issued.
    #[serde(default)]
    pub(crate) compromised: bool,
    /// How many devices would have to be enrolled again, as the refusal counted them.
    #[serde(default)]
    pub(crate) confirm_devices: Option<i64>,
    /// With `compromised`: Windows devices also refuse everything this CA signed or issued
    /// (docs/design/untrusted-certificates.md).
    #[serde(default)]
    pub(crate) block: bool,
    /// With `block`: go ahead although this many files policies use still carry its signature.
    #[serde(default)]
    pub(crate) confirm_files: Option<i64>,
}

/// Withdraw an intermediate: cancel a pending one, retire the RSA server CA (RSA-only clients then
/// get nothing; everything else uses the ECDSA chain), or revoke a replaced one whose key may be in
/// other hands. An ECDSA intermediate in use is replaced, not withdrawn: making a new one retires
/// it, so devices and services are never left without an issuer.
pub async fn withdraw_intermediate(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<WithdrawIn>,
) -> ApiResult<Held<pki::Ca>> {
    gate(&st, Op::WithdrawIntermediate { id, withdraw: b })
        .await?
        .ca(StatusCode::OK)
}

pub(crate) async fn end_intermediate(
    st: &AppState,
    conn: &mut PgConnection,
    id: Uuid,
    b: &WithdrawIn,
    run: &Run,
) -> ApiResult<pki::Ca> {
    if b.block && !b.compromised {
        return Err(bad(
            "`block` goes with `compromised`: only a CA revoked as compromised is blocked",
        ));
    }
    // Locked and read inside the transaction: an upload that activates it, or a second
    // withdrawal, waits for this one and then sees the new status.
    let ca = pki::lock_intermediate(conn, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let mut devices = 0;
    let to = match (ca.status.as_str(), b.compromised) {
        ("pending", _) => "retired",
        ("active", _) if ca.key_family != pki::ECDSA => {
            if b.compromised {
                "revoked"
            } else {
                "retired"
            }
        }
        ("active", _) => {
            return Err(ApiError::Conflict(format!(
                "this {} intermediate is in use: create a new one with New intermediate and sign it; that retires this one, and you can then revoke it",
                ca.role
            )))
        }
        ("retired", true) => "revoked",
        ("retired", false) => {
            return Err(ApiError::Conflict(
                "this intermediate is retired already: it issues nothing, and what it issued runs out by itself. Revoke it only if its key may be in other hands".into(),
            ))
        }
        (other, _) => return Err(ApiError::Conflict(format!("this intermediate is already {other}"))),
    };
    // The only side of code signing Windows devices still trust: only a leaked key ends it.
    if ca.status == "active"
        && ca.role == "code_signing"
        && !b.compromised
        && mdm_db::codesign::stopped(&mut *conn, st.tenant_id)
            .await?
            .is_some_and(|s| s.key_family != ca.key_family)
    {
        return Err(ApiError::Conflict(
            "MyDM signs only with this code-signing CA, since the other kind of signature is no longer trusted: trust that one again first".into(),
        ));
    }
    if to == "revoked" {
        refuse_key_in_use(st, &ca, id).await?;
        // Devices whose certificate it issued lose their connection and have to be enrolled
        // again: say how many, and go on only once that number is confirmed.
        devices = pki::devices_with_live_certs(conn, st.tenant_id, id).await?;
        confirm(
            devices,
            b.confirm_devices,
            "hold a certificate from this intermediate and would have to be enrolled again",
        )?;
    }
    let ended = pki::end_intermediate(conn, st.tenant_id, id, &ca.status, to)
        .await?
        .ok_or_else(|| {
            ApiError::Conflict("this intermediate changed meanwhile: look again".into())
        })?;
    let certs = if to == "revoked" {
        // The publisher and time-stamping certificates are kept apart from the issued ones.
        pki::revoke_issued_by(conn, st.tenant_id, id, "ca_compromised").await?
            + mdm_db::codesign::revoke_issued_by(conn, st.tenant_id, id).await?
    } else {
        0
    };
    audit::append(
        conn,
        st.tenant_id,
        &actor(),
        "pki.intermediate.withdraw",
        &format!("ca:{id}"),
        run.detail(json!({"role": ca.role, "key_family": ca.key_family, "from": ca.status, "to": to, "devices": devices, "certificates_revoked": certs})),
    )
    .await?;
    if b.block {
        let by = actor();
        return crate::codesign_block::block_in(st, conn, id, b.confirm_files, &by, run).await;
    }
    Ok(ended)
}

#[cfg(test)]
mod health_tests {
    use super::{ca_state, served_state, ServedCert};
    use chrono::{Duration, Utc};

    #[test]
    fn a_server_certificate_warns_when_somebody_must_act() {
        let now = Utc::now();
        let cert = |source: &str, lasted: i64, left: i64, failing: Option<i64>| ServedCert {
            service: "device_api".into(),
            host: "mdm".into(),
            address: "0.0.0.0:8443".into(),
            source: source.into(),
            names: vec!["mdm.lan".into()],
            issuer: None,
            key_family: Some("ecdsa".into()),
            sha256: Some("aa".into()),
            valid_from: Some(now - Duration::days(lasted)),
            not_after: Some(now + Duration::days(left)),
            renews_at: None,
            served_since: now,
            error: failing.map(|_| "no".into()),
            error_since: failing.map(|m| now - Duration::minutes(m)),
            reported_at: now,
        };
        let state = |c: &ServedCert| served_state(c, now, 30, true);
        // Issued ones renew themselves: only a failure that lasts, or the end, is worth a warning.
        assert_eq!(state(&cert("ca", 40, 7, None)), ("ok", false));
        assert_eq!(state(&cert("ca", 40, 7, Some(5))), ("failing", false));
        assert_eq!(state(&cert("ca", 40, 7, Some(60))), ("failing", true));
        assert_eq!(state(&cert("ca", 47, -1, Some(60))), ("ended", true));
        // From files: 30 days before the end, or the last quarter of a short lifetime.
        assert_eq!(state(&cert("file", 334, 31, None)), ("ok", false));
        assert_eq!(state(&cert("file", 335, 30, None)), ("ending_soon", true));
        assert_eq!(state(&cert("file", 60, 30, None)), ("ok", false));
        assert_eq!(state(&cert("file", 70, 20, None)), ("ending_soon", true));
        // None yet: no fault while key setup hasn't made the server TLS CA.
        let mut none = cert("ca", 0, 0, Some(600));
        (none.sha256, none.valid_from, none.not_after) = (None, None, None);
        assert_eq!(state(&none), ("no_certificate", true));
        assert!(!served_state(&none, now, 30, false).1);
    }

    #[test]
    fn a_ca_is_ending_soon_within_the_warning_time() {
        let now = Utc::now();
        assert_eq!(ca_state(None, now, 180), ("no_certificate", None));
        assert_eq!(ca_state(Some(now + Duration::days(400)), now, 180).0, "ok");
        let (s, d) = ca_state(
            Some(now + Duration::days(90) + Duration::hours(1)),
            now,
            180,
        );
        assert_eq!((s, d), ("ending_soon", Some(90)));
        assert_eq!(
            ca_state(Some(now + Duration::days(180)), now, 180).0,
            "ending_soon"
        );
        let (s, d) = ca_state(Some(now - Duration::days(2) - Duration::hours(1)), now, 180);
        assert_eq!((s, d), ("ended", Some(-2)));
    }
}
