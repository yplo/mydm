// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Offline release keys and signed agent releases (README phase 5, "signed self-update with
//! rollback"; docs/contracts/v1.md §14). The server never holds a release key: it registers the
//! public half (`POST /api/v1/key-manifests/offline-keys`) and stores releases signed with
//! `mdm-keytool release-sign` after checking them (`POST /api/v1/agent-releases/signed`).
//! Devices fetch the newest from `GET /device/v1/agent-release`.

use crate::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use chrono::{Duration, Utc};
use mdm_core::envelope::{verifying_key, Envelope};
use mdm_core::keys::{KeyRole, PayloadType};
use mdm_core::release::{self, AgentRelease};
use mdm_db::{audit, keys as dbkeys, releases};
use mdm_http::{ApiError, ApiResult};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
pub struct NewOfflineKey {
    role: KeyRole,
    public_key: String,
    /// `ed25519` (default) or `ml-dsa-65` (dual-signed releases, docs/contracts/v1.md §29).
    #[serde(default)]
    algorithm: Option<String>,
    /// The kid `mdm-keytool` printed: checked against the version the server would assign.
    kid: String,
    #[serde(default)]
    lifetime_days: Option<i64>,
}

/// `POST /api/v1/key-manifests/offline-keys`: register the public half of an offline key
/// (role `release`) in status `next`; list it in a key manifest, then activate it.
pub async fn add_offline_key(
    State(st): State<AppState>,
    Json(body): Json<NewOfflineKey>,
) -> ApiResult<(StatusCode, Json<dbkeys::SigningKey>)> {
    if body.role != KeyRole::Release {
        return Err(ApiError::BadRequest(
            "only `release` keys are registered here (trust roots: /key-manifests/trust-roots)"
                .into(),
        ));
    }
    let days = body.lifetime_days.unwrap_or(1095);
    if !(90..=3650).contains(&days) {
        return Err(ApiError::BadRequest(
            "`lifetime_days` must be 90-3650".into(),
        ));
    }
    let alg = body
        .algorithm
        .clone()
        .unwrap_or_else(|| mdm_core::envelope::PRIMARY_ALG.into());
    let ok = if alg == mdm_core::pq::ALG {
        mdm_core::envelope::unb64(&body.public_key)
            .is_some_and(|b| b.len() == mdm_core::pq::PUBLIC_KEY_LEN)
    } else {
        alg == mdm_core::envelope::PRIMARY_ALG
            && mdm_core::envelope::unb64(&body.public_key)
                .filter(|b| b.len() == 32)
                .and_then(|_| verifying_key(&body.public_key).ok())
                .is_some()
    };
    if !ok {
        return Err(ApiError::BadRequest(
            "`public_key` must be a base64url Ed25519 (or, with `algorithm: ml-dsa-65`, ML-DSA-65) public key".into(),
        ));
    }
    let mut tx = st.pool.begin().await?;
    let now = Utc::now();
    let k = dbkeys::add_next(
        &mut tx,
        st.tenant_id,
        &dbkeys::NewSigningKey {
            role: KeyRole::Release,
            algorithm: &alg,
            public_key: &body.public_key,
            key_ref: Some("offline"),
            valid_from: now,
            valid_until: now + Duration::days(days),
        },
    )
    .await?;
    if k.kid != body.kid {
        // Rolled back: nothing registered.
        return Err(ApiError::BadRequest(format!(
            "this would be release key version {} ({}); create it with `mdm-keytool release-key-new --version {}`",
            k.version, k.kid, k.version
        )));
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &crate::rbac::actor(),
        "release_key.register",
        &format!("signing_key:{}", k.kid),
        json!({"status": k.status}),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(k)))
}

#[derive(Deserialize)]
pub struct SignedReleaseIn {
    envelope: Envelope,
}

/// `POST /api/v1/agent-releases/signed`: store a release signed offline. Checked here as devices
/// will: the kid is a live release key of this tenant listed in a published manifest, the
/// signature verifies, the payload is an `agent_release@1` for this tenant, unexpired, with a
/// valid version, and every package was uploaded as an agent release with that flavour and hash.
pub async fn add_signed_release(
    State(st): State<AppState>,
    Json(body): Json<SignedReleaseIn>,
) -> ApiResult<(StatusCode, Json<releases::SignedRelease>)> {
    let env = body.envelope;
    if env.payload_type != PayloadType::AgentRelease {
        return Err(ApiError::BadRequest("not an agent_release envelope".into()));
    }
    let key = dbkeys::get(&st.pool, st.tenant_id, &env.kid)
        .await?
        .filter(|k| k.role == "release")
        .ok_or_else(|| {
            ApiError::BadRequest(format!("{} is not a release key of this tenant", env.kid))
        })?;
    if !matches!(key.status.as_str(), "active" | "retiring") {
        return Err(ApiError::BadRequest(format!(
            "release key {} is {}: activate it (after a key manifest lists it) first",
            key.kid, key.status
        )));
    }
    let now = Utc::now();
    if now > key.valid_until {
        return Err(ApiError::BadRequest(format!(
            "release key {} has expired",
            key.kid
        )));
    }
    let vk = verifying_key(&key.public_key).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let bytes = env
        .verify_with(&vk)
        .map_err(|e| ApiError::BadRequest(format!("signature: {e}")))?;
    let r: AgentRelease = serde_json::from_slice(&bytes)
        .map_err(|e| ApiError::BadRequest(format!("payload: {e}")))?;
    if r.format != release::RELEASE_FORMAT || r.tenant_id != st.tenant_id {
        return Err(ApiError::BadRequest(
            "not an agent_release@1 for this tenant".into(),
        ));
    }
    if r.expires_at <= now || release::parse_version(&r.version).is_none() || r.packages.is_empty()
    {
        return Err(ApiError::BadRequest(
            "expired, without a valid version, or without packages".into(),
        ));
    }
    for p in &r.packages {
        let mut versions =
            releases::package_versions(&st.pool, st.tenant_id, &p.flavour, &p.sha256).await?;
        if versions.is_empty() {
            // Not uploaded, but listed in the publisher's agent index: fetched now.
            versions
                .extend(crate::agent_updates::want_for_release(&st, &p.flavour, &p.sha256).await?);
        }
        if versions.is_empty() {
            return Err(ApiError::BadRequest(format!(
                "package {} {} was neither uploaded under Apps, agent releases nor listed in the agent index",
                p.flavour, p.sha256
            )));
        }
        // The signed version must be the one the package was uploaded as (read from the file),
        // allowing a lab suffix such as `-lab1700000000` on the upload.
        if !versions.iter().any(|v| {
            v == &r.version || v.split_once('-').map(|(up, _)| up) == Some(r.version.as_str())
        }) {
            return Err(ApiError::BadRequest(format!(
                "package {} {} was uploaded as version {}, not {}",
                p.flavour,
                p.sha256,
                versions.join(", "),
                r.version
            )));
        }
    }
    let envelope: Value = serde_json::to_value(&env).map_err(|e| ApiError::Internal(e.into()))?;
    let sha = env
        .payload_sha256()
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    let row = releases::insert(
        &mut tx,
        st.tenant_id,
        &releases::NewRelease {
            version: &r.version,
            kid: &env.kid,
            envelope: &envelope,
            payload_sha256: &sha,
            expires_at: r.expires_at,
            created_by: &actor,
        },
    )
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(d) if d.is_unique_violation() => {
            ApiError::Conflict(format!("version {} is already released", r.version))
        }
        e => e.into(),
    })?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "agent_release.publish",
        &format!("agent_release:{}", r.version),
        json!({"kid": env.kid, "packages": r.packages.len(), "payload_sha256": sha}),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(row)))
}

/// `GET /api/v1/agent-releases/signed`
pub async fn list_signed_releases(
    State(st): State<AppState>,
) -> ApiResult<Json<Vec<releases::SignedRelease>>> {
    Ok(Json(releases::list(&st.pool, st.tenant_id).await?))
}
