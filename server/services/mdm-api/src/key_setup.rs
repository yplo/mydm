// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What the server's signing keys and certificate authorities are missing
//! (docs/design/key-setup-and-upgrade-wizards.md, "Server changes"): `GET /api/v1/key-setup`
//! tells the console's key setup page which steps are left and the upgrade wizard whether the
//! `signing_keys` check passes. Read-only: the page does each step through the existing key and
//! PKI endpoints, which check `key.manage` and audit every call. Holds no secret.

use crate::AppState;
use axum::{extract::State, Json};
use mdm_db::{keys, pki};
use mdm_http::ApiResult;
use serde::Serialize;

/// Roles of online signing keys a working server needs.
pub const KEY_ROLES: &[&str] = &["policy", "command", "vault"];
/// Intermediate CAs a working server needs (device certificates; the HTTPS device API and MQTT).
pub const REQUIRED_CAS: &[&str] = &["device_identity", "server_tls"];
/// Intermediates a site needs only for branch edges or remote staging.
pub const OPTIONAL_CAS: &[&str] = &["edge", "staging", "network"];

#[derive(Serialize)]
pub struct KeyState {
    pub role: String,
    /// `active`, `next` (made, waiting for a signed manifest) or `missing`.
    pub status: String,
    pub kid: Option<String>,
    pub algorithm: Option<String>,
}

#[derive(Serialize)]
pub struct CaState {
    pub role: String,
    /// `active`, `pending` (certificate request waiting for the offline root) or `missing`.
    pub status: String,
    pub id: Option<uuid::Uuid>,
    pub required: bool,
}

#[derive(Serialize)]
pub struct Pin {
    /// What devices pin now: the variable's value when set, else the database's root.
    pub sha256: Option<String>,
    /// `environment`, `database` or `none`.
    pub source: String,
    /// The database's active root, also when the variable wins.
    pub database: Option<String>,
    /// The variable and the database name different roots (the variable is most likely stale).
    pub mismatch: bool,
}

#[derive(Serialize)]
pub struct KeySetup {
    /// Every key and CA a working server needs is active.
    pub complete: bool,
    /// Trust roots (Ed25519, and ML-DSA where registered).
    pub trust_roots: Vec<KeyState>,
    pub keys: Vec<KeyState>,
    /// The newest published key manifest's version.
    pub manifest_version: Option<i64>,
    pub root_ca: Option<String>,
    /// SHA-256 of the RSA chain's root in use, when there is one.
    pub rsa_root_ca: Option<String>,
    /// ECDSA chain (the one agents use).
    pub authorities: Vec<CaState>,
    /// RSA chain: its server TLS CA, for clients that take only RSA. Never required.
    pub rsa_authorities: Vec<CaState>,
    pub pin: Pin,
    /// Keys and certificates can be made (`MDM_KEK` is set).
    pub kek: bool,
}

fn key_state(role: &str, all: &[keys::SigningKey], alg: Option<&str>) -> KeyState {
    let mine: Vec<_> = all
        .iter()
        .filter(|k| k.role == role && alg.is_none_or(|a| k.algorithm == a))
        .collect();
    let pick = mine
        .iter()
        .find(|k| k.status == "active")
        .or_else(|| mine.iter().find(|k| k.status == "next"));
    KeyState {
        role: role.into(),
        status: pick.map_or("missing".into(), |k| k.status.clone()),
        kid: pick.map(|k| k.kid.clone()),
        algorithm: pick.map(|k| k.algorithm.clone()),
    }
}

/// The state behind the answer, shared with the upgrade checks.
pub async fn state(st: &AppState) -> ApiResult<KeySetup> {
    let all = keys::list(&st.pool, st.tenant_id).await?;
    let mut trust_roots = vec![key_state(
        "trust_root",
        &all,
        Some(mdm_core::envelope::PRIMARY_ALG),
    )];
    if all
        .iter()
        .any(|k| k.role == "trust_root" && k.algorithm == mdm_core::pq::ALG)
    {
        trust_roots.push(key_state("trust_root", &all, Some(mdm_core::pq::ALG)));
    }
    let keys_now: Vec<KeyState> = KEY_ROLES.iter().map(|r| key_state(r, &all, None)).collect();
    let mut conn = st.pool.acquire().await?;
    let manifest_version = keys::latest_manifest_version(&mut conn, st.tenant_id).await?;
    drop(conn);

    let cas = pki::list(&st.pool, st.tenant_id).await?;
    let ca_state = |role: &str, required: bool, family: &str| {
        let mine: Vec<_> = cas
            .iter()
            .filter(|c| c.role == role && c.key_family == family)
            .collect();
        let pick = mine
            .iter()
            .find(|c| c.status == "active")
            .or_else(|| mine.iter().find(|c| c.status == "pending"));
        CaState {
            role: role.into(),
            status: pick.map_or("missing".into(), |c| c.status.clone()),
            id: pick.map(|c| c.id),
            required,
        }
    };
    let authorities: Vec<CaState> = REQUIRED_CAS
        .iter()
        .map(|r| ca_state(r, true, pki::ECDSA))
        .chain(OPTIONAL_CAS.iter().map(|r| ca_state(r, false, pki::ECDSA)))
        .collect();
    let rsa_authorities = vec![ca_state("server_tls", false, "rsa")];
    let rsa_root_ca = cas
        .iter()
        .find(|c| c.role == "root" && c.key_family == "rsa" && c.status == "active")
        .and_then(|c| c.cert_sha256.clone());
    let database = mdm_http::tls::root_pin(&st.pool, st.tenant_id).await?;
    let env = st.install.as_ref().and_then(|i| i.ca_sha256.clone());
    let pin = Pin {
        mismatch: matches!((&env, &database), (Some(e), Some(d)) if !e.eq_ignore_ascii_case(d)),
        source: if env.is_some() {
            "environment"
        } else if database.is_some() {
            "database"
        } else {
            "none"
        }
        .into(),
        sha256: env.or_else(|| database.clone()),
        database: database.clone(),
    };
    let complete = trust_roots[0].status == "active"
        && keys_now.iter().all(|k| k.status == "active")
        && database.is_some()
        && authorities
            .iter()
            .filter(|c| c.required)
            .all(|c| c.status == "active");
    Ok(KeySetup {
        complete,
        trust_roots,
        keys: keys_now,
        manifest_version,
        root_ca: database,
        rsa_root_ca,
        authorities,
        rsa_authorities,
        pin,
        kek: st.signer.is_some(),
    })
}

/// `GET /api/v1/key-setup`: which signing keys and certificate authorities exist and which are
/// missing, and the root CA hash devices pin with where it comes from.
pub async fn get_state(State(st): State<AppState>) -> ApiResult<Json<KeySetup>> {
    Ok(Json(state(&st).await?))
}
