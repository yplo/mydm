// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Token signing keys of MyDM's SSO provider (docs/design/identity-sso-and-sign-in-security.md,
//! "Token signing keys"; docs/design/key-inventory-and-rotation.md). One active key per algorithm:
//! ES256 (the default) and RS256 (for apps that need it), kids `sso-es256-N` / `sso-rs256-N`, kept
//! in `secret_keys` (purpose `sso_oidc`) with the private key sealed under the KEK (AAD
//! `sso_oidc:<tenant>:<kid>`).
//!
//! Rotation publishes before use: **Prepare next key** adds a `next` key to the JWKS that may sign
//! only from 7 days later (`sign_from`); **Activate** switches signing to it (the old key becomes
//! `retiring` and stays published); **Retire** drops a retiring key from the JWKS once no token it
//! signed can still be valid. **Emergency rotation** replaces the keys of an algorithm at once and
//! ends every SSO session and token.

use crate::AppState;
use base64::Engine;
use chrono::{Duration, Utc};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use mdm_db::sso as db;
use mdm_http::{ApiError, ApiResult};
use serde_json::{json, Value};
use uuid::Uuid;

/// How long a new key is published before it may sign.
pub const PUBLISH_DAYS: i64 = 7;
/// How long a key that stopped signing stays published at least (longest ID or access token
/// lifetime allowed, with room).
pub const KEEP_PUBLISHED_HOURS: i64 = 24;

pub const ALGS: [&str; 2] = ["ES256", "RS256"];

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn aad(tenant: Uuid, kid: &str) -> String {
    format!("sso_oidc:{tenant}:{kid}")
}

/// A new private key (PKCS#8 for ES256, PKCS#1 for RS256) and its public JWK.
fn generate(alg: &str, kid: &str) -> ApiResult<(Vec<u8>, Value)> {
    match alg {
        "ES256" => {
            use p256::pkcs8::EncodePrivateKey;
            let sk = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
            let der = sk
                .to_pkcs8_der()
                .map_err(|e| ApiError::Internal(anyhow::anyhow!("ES256 key: {e}")))?;
            let point = sk.verifying_key().to_encoded_point(false);
            let jwk = json!({
                "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": kid,
                "x": b64(point.x().expect("uncompressed point")),
                "y": b64(point.y().expect("uncompressed point")),
            });
            Ok((der.as_bytes().to_vec(), jwk))
        }
        "RS256" => {
            use rsa::pkcs1::EncodeRsaPrivateKey;
            use rsa::traits::PublicKeyParts;
            let sk = rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048)
                .map_err(|e| ApiError::Internal(anyhow::anyhow!("RS256 key: {e}")))?;
            let der = sk
                .to_pkcs1_der()
                .map_err(|e| ApiError::Internal(anyhow::anyhow!("RS256 key: {e}")))?;
            let jwk = json!({
                "kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
                "n": b64(&sk.n().to_bytes_be()), "e": b64(&sk.e().to_bytes_be()),
            });
            Ok((der.as_bytes().to_vec(), jwk))
        }
        _ => Err(ApiError::BadRequest("`alg` must be ES256 or RS256".into())),
    }
}

pub fn kek(st: &AppState) -> ApiResult<&mdm_signer::Kek> {
    st.signer.as_ref().map(|s| &s.kek).ok_or_else(|| {
        ApiError::Unavailable("single sign-on needs MDM_KEK for its signing keys".into())
    })
}

fn next_kid(keys: &[db::SigningKey], alg: &str) -> String {
    let prefix = format!("sso-{}-", alg.to_ascii_lowercase());
    let n = keys
        .iter()
        .filter_map(|k| k.kid.strip_prefix(&prefix)?.parse::<u32>().ok())
        .max()
        .unwrap_or(0);
    format!("{prefix}{}", n + 1)
}

async fn add_key(
    st: &AppState,
    tenant: Uuid,
    alg: &str,
    status: &str,
    sign_from: chrono::DateTime<Utc>,
) -> ApiResult<String> {
    let kek = kek(st)?;
    let keys = db::signing_keys(&st.pool, tenant).await?;
    let kid = next_kid(&keys, alg);
    let (der, jwk) = generate(alg, &kid)?;
    let sealed = kek.seal(&aad(tenant, &kid), &der);
    let mut tx = st.pool.begin().await?;
    db::insert_signing_key(
        &mut tx,
        tenant,
        &kid,
        alg,
        status,
        sealed.as_bytes(),
        kek.current_kid(),
        &jwk,
        sign_from,
    )
    .await?;
    mdm_db::audit::append(
        &mut tx,
        tenant,
        "system",
        "sso.key.created",
        &format!("sso_key:{kid}"),
        json!({"alg": alg, "status": status, "sign_from": sign_from}),
    )
    .await?;
    tx.commit().await?;
    Ok(kid)
}

/// Make sure each algorithm has an active key (the first keys sign at once: nothing was
/// published before them, so no app can be relying on another key).
pub async fn ensure(st: &AppState, tenant: Uuid) -> ApiResult<()> {
    let keys = db::signing_keys(&st.pool, tenant).await?;
    for alg in ALGS {
        if !keys
            .iter()
            .any(|k| k.algorithm == alg && k.status == "active")
        {
            add_key(st, tenant, alg, "active", Utc::now()).await?;
        }
    }
    Ok(())
}

/// Public keys in the JWKS: active, next and retiring.
pub async fn jwks(st: &AppState, tenant: Uuid) -> ApiResult<Value> {
    let keys = db::signing_keys(&st.pool, tenant).await?;
    let list: Vec<Value> = keys
        .into_iter()
        .filter(|k| k.status != "retired")
        .filter_map(|k| k.public_jwk)
        .collect();
    Ok(json!({ "keys": list }))
}

/// A loaded signing key.
pub struct Signing {
    pub kid: String,
    pub alg: Algorithm,
    key: EncodingKey,
}

impl Signing {
    /// Sign `claims` as a JWT with header type `typ` (`JWT`, `at+jwt`, `logout+jwt`).
    pub fn sign(&self, typ: &str, claims: &Value) -> ApiResult<String> {
        let mut h = Header::new(self.alg);
        h.kid = Some(self.kid.clone());
        h.typ = Some(typ.to_string());
        jsonwebtoken::encode(&h, claims, &self.key)
            .map_err(|e| ApiError::Internal(anyhow::anyhow!("signing a token: {e}")))
    }
}

/// The active key of `alg`.
pub async fn active(st: &AppState, tenant: Uuid, alg: &str) -> ApiResult<Signing> {
    let mut keys = db::signing_keys(&st.pool, tenant).await?;
    if !keys
        .iter()
        .any(|k| k.algorithm == alg && k.status == "active")
    {
        ensure(st, tenant).await?;
        keys = db::signing_keys(&st.pool, tenant).await?;
    }
    let k = keys
        .into_iter()
        .find(|k| k.algorithm == alg && k.status == "active")
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("no active {alg} key")))?;
    let sealed = String::from_utf8(k.wrapped_key.unwrap_or_default())
        .map_err(|_| ApiError::Internal(anyhow::anyhow!("bad sealed key")))?;
    let der = kek(st)?
        .open(&aad(tenant, &k.kid), &sealed)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("opening {}: {e}", k.kid)))?;
    let (alg, key) = match alg {
        "ES256" => (Algorithm::ES256, EncodingKey::from_ec_der(&der)),
        _ => (Algorithm::RS256, EncodingKey::from_rsa_der(&der)),
    };
    Ok(Signing {
        kid: k.kid,
        alg,
        key,
    })
}

/// Check a JWT signed by one of our published keys (ID token hints, access tokens). Expiry is
/// checked only when `check_exp`.
pub async fn verify_own(
    st: &AppState,
    tenant: Uuid,
    token: &str,
    check_exp: bool,
) -> Option<Value> {
    use jsonwebtoken::{decode, decode_header, jwk::Jwk, DecodingKey, Validation};
    let header = decode_header(token).ok()?;
    let kid = header.kid?;
    let keys = db::signing_keys(&st.pool, tenant).await.ok()?;
    let k = keys
        .into_iter()
        .find(|k| k.kid == kid && k.status != "retired")?;
    let jwk: Jwk = serde_json::from_value(k.public_jwk?).ok()?;
    let key = DecodingKey::from_jwk(&jwk).ok()?;
    let alg = match k.algorithm.as_str() {
        "ES256" => Algorithm::ES256,
        "RS256" => Algorithm::RS256,
        _ => return None,
    };
    if header.alg != alg {
        return None;
    }
    let mut v = Validation::new(alg);
    v.validate_exp = check_exp;
    v.validate_aud = false;
    v.required_spec_claims.clear();
    v.leeway = 0;
    decode::<Value>(token, &key, &v).ok().map(|d| d.claims)
}

/// Prepare the next key of `alg`: published now, may sign from 7 days on.
pub async fn prepare_next(st: &AppState, tenant: Uuid, alg: &str) -> ApiResult<String> {
    let keys = db::signing_keys(&st.pool, tenant).await?;
    if keys
        .iter()
        .any(|k| k.algorithm == alg && k.status == "next")
    {
        return Err(ApiError::Conflict(format!(
            "a next {alg} key is waiting already"
        )));
    }
    add_key(
        st,
        tenant,
        alg,
        "next",
        Utc::now() + Duration::days(PUBLISH_DAYS),
    )
    .await
}

/// Switch signing to a next key, refused before its `sign_from`.
pub async fn activate(st: &AppState, tenant: Uuid, kid: &str) -> ApiResult<()> {
    let keys = db::signing_keys(&st.pool, tenant).await?;
    let k = keys
        .iter()
        .find(|k| k.kid == kid && k.status == "next")
        .ok_or(ApiError::NotFound)?;
    if k.sign_from.is_some_and(|t| t > Utc::now()) {
        return Err(ApiError::Conflict(format!(
            "{kid} has been published for less than {PUBLISH_DAYS} days; apps may not know it yet (it may sign from {})",
            k.sign_from.map(|t| t.to_rfc3339()).unwrap_or_default()
        )));
    }
    let mut tx = st.pool.begin().await?;
    db::activate_signing_key(&mut tx, tenant, kid).await?;
    tx.commit().await?;
    Ok(())
}

/// Stop publishing a retiring key (or drop a next one), refused while tokens it signed may live.
pub async fn retire(st: &AppState, tenant: Uuid, kid: &str) -> ApiResult<()> {
    let keys = db::signing_keys(&st.pool, tenant).await?;
    let k = keys
        .iter()
        .find(|k| k.kid == kid && (k.status == "retiring" || k.status == "next"))
        .ok_or(ApiError::NotFound)?;
    if k.status == "retiring"
        && k.retired_at
            .is_some_and(|t| Utc::now() - t < Duration::hours(KEEP_PUBLISHED_HOURS))
    {
        return Err(ApiError::Conflict(format!(
            "{kid} stopped signing less than {KEEP_PUBLISHED_HOURS} hours ago; tokens it signed may still be in use"
        )));
    }
    let mut tx = st.pool.begin().await?;
    db::retire_signing_key(&mut tx, tenant, kid).await?;
    tx.commit().await?;
    Ok(())
}

/// Emergency: new active key at once, every other key of `alg` dropped, every SSO session and
/// token ended.
pub async fn emergency(st: &AppState, tenant: Uuid, alg: &str) -> ApiResult<String> {
    let mut tx = st.pool.begin().await?;
    db::retire_all_of(&mut tx, tenant, alg).await?;
    db::end_all(&mut tx, tenant, "emergency_key_rotation").await?;
    tx.commit().await?;
    add_key(st, tenant, alg, "active", Utc::now()).await
}

/// Re-wrap keys sealed under an older KEK (at start).
pub async fn rewrap(pool: &sqlx::PgPool, kek: &mdm_signer::Kek) -> anyhow::Result<usize> {
    let tenants: Vec<Uuid> =
        sqlx::query_scalar("SELECT DISTINCT tenant_id FROM secret_keys WHERE purpose = 'sso_oidc'")
            .fetch_all(pool)
            .await?;
    let mut n = 0;
    for t in tenants {
        for k in db::signing_keys(pool, t).await? {
            let Some(w) = k.wrapped_key.as_ref() else {
                continue;
            };
            let sealed = String::from_utf8(w.clone())?;
            if !kek.needs_rewrap(&sealed) {
                continue;
            }
            let plain = kek
                .open(&aad(t, &k.kid), &sealed)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let again = kek.seal(&aad(t, &k.kid), &plain);
            db::rewrap_signing_key(pool, k.id, again.as_bytes(), kek.current_kid()).await?;
            n += 1;
        }
    }
    Ok(n)
}
