// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Windows devices refuse what a revoked intermediate CA signed or issued: its certificate goes
//! into their Untrusted Certificates (docs/design/untrusted-certificates.md; owner, 29 Dec 2026).
//! Every online CA can be blocked, once it was revoked as compromised. The groups' Settings
//! policies carry the block ([`crate::agent_settings`]). Security path. A CA in use is never
//! blocked, so a block can't take away the last kind of signature devices trust.

use crate::codesign_sides::{self as sides, By};
use crate::key_approval::{gate, Held, Op, Run};
use crate::rbac::actor;
use crate::AppState;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use mdm_core::policy::Setting;
use mdm_db::{audit, pki};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::PgConnection;
use uuid::Uuid;

/// The setting type that carries the block.
pub const SETTING_TYPE: &str = "windows.untrusted_certificates@1";

/// Most certificates the setting type takes.
const MAX: usize = 20;

/// Who blocks a CA revoked before MyDM could block one.
const ACTOR: &str = "system:untrusted-certificates";

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct BlockIn {
    /// Go ahead although this many files policies use still carry a signature of this CA.
    #[serde(default)]
    pub confirm_files: Option<i64>,
}

/// `POST /api/v1/pki/intermediates/{id}/block`: Windows devices refuse everything this revoked CA
/// signed or issued.
pub async fn block(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<BlockIn>,
) -> ApiResult<Held<pki::Ca>> {
    gate(&st, Op::BlockIntermediate { id, block: b })
        .await?
        .ca(StatusCode::OK)
}

/// `POST /api/v1/pki/intermediates/{id}/unblock`: undo `block`. The CA stays revoked. For a CA
/// nobody has chosen for yet, it records that it stays unblocked.
pub async fn unblock(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<Held<pki::Ca>> {
    gate(&st, Op::UnblockIntermediate { id })
        .await?
        .ca(StatusCode::OK)
}

async fn files_left(conn: &mut PgConnection, tenant: Uuid, ca: &pki::Ca) -> ApiResult<i64> {
    if ca.role != "code_signing" {
        return Ok(0);
    }
    Ok(sides::files_of(
        conn,
        tenant,
        By {
            family: None,
            ca: Some(ca.id),
        },
    )
    .await?
    .len() as i64)
}

/// Blocks a CA that is revoked already, in the caller's transaction.
pub(crate) async fn block_in(
    st: &AppState,
    conn: &mut PgConnection,
    id: Uuid,
    confirm_files: Option<i64>,
    by: &str,
    run: &Run,
) -> ApiResult<pki::Ca> {
    let ca = pki::lock_intermediate(conn, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if ca.status != "revoked" {
        return Err(ApiError::Conflict(
            "only a CA revoked as compromised can be blocked: devices would refuse what is in use"
                .into(),
        ));
    }
    if ca.blocked_at.is_some() {
        return Err(ApiError::Conflict("this CA is blocked already".into()));
    }
    if pki::blocked(&mut *conn, st.tenant_id).await?.len() >= MAX {
        return Err(ApiError::Conflict(format!(
            "{MAX} CAs are blocked, which is the most devices take: allow one again first"
        )));
    }
    let files = files_left(conn, st.tenant_id, &ca).await?;
    if files > confirm_files.unwrap_or(0) {
        return Err(ApiError::Conflict(format!(
            "{files} files that policies use are signed by this CA: sign them again first, or \
             confirm that number"
        )));
    }
    let blocked = pki::set_blocked(conn, st.tenant_id, id, Some(by))
        .await?
        .ok_or_else(|| ApiError::Conflict("this CA has no certificate to block".into()))?;
    audit::append(
        conn,
        st.tenant_id,
        by,
        "pki.ca.block",
        &format!("ca:{id}"),
        run.detail(json!({"role": ca.role, "key_family": ca.key_family,
            "sha256": ca.cert_sha256, "files_left": files})),
    )
    .await?;
    Ok(blocked)
}

pub(crate) async fn unblock_in(
    st: &AppState,
    conn: &mut PgConnection,
    id: Uuid,
    run: &Run,
) -> ApiResult<pki::Ca> {
    let ca = pki::lock_intermediate(conn, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if ca.status != "revoked" || (ca.blocked_at.is_none() && ca.block_decided_at.is_some()) {
        return Err(ApiError::Conflict("this CA is not blocked".into()));
    }
    let allowed = pki::set_blocked(conn, st.tenant_id, id, None)
        .await?
        .ok_or_else(|| ApiError::Conflict("this CA has no certificate".into()))?;
    audit::append(
        conn,
        st.tenant_id,
        &actor(),
        "pki.ca.unblock",
        &format!("ca:{id}"),
        run.detail(json!({"role": ca.role, "key_family": ca.key_family,
            "sha256": ca.cert_sha256, "was_blocked": ca.blocked_at.is_some()})),
    )
    .await?;
    Ok(allowed)
}

/// The groups' Settings policies follow. The change stands whatever happens here:
/// [`crate::windows_update::round`] brings a group this fails for in line within a minute.
pub(crate) async fn after_change(st: &AppState) {
    if let Err(e) = crate::agent_settings::sync_all(st, &actor()).await {
        tracing::warn!("blocked CAs not published to the groups yet: {e}");
    }
}

fn role_in_words(role: &str) -> &'static str {
    match role {
        "code_signing" => "Code Signing",
        "device_identity" => "Device Identity",
        "server_tls" => "Server TLS",
        "network" => "Network",
        "edge" => "Edge",
        "staging" => "Staging",
        _ => "Issuing",
    }
}

/// The value of [`SETTING_TYPE`] for the groups' Settings policies; `None` with nothing blocked.
/// Not tied to `codesign.trust_on_devices`: Windows may trust the root through MyDM's roots policy.
pub async fn device_block(st: &AppState) -> ApiResult<Option<Value>> {
    use base64::Engine;
    let mut certs = vec![];
    for ca in pki::blocked(&st.pool, st.tenant_id).await? {
        let (Some(pem), Some(at)) = (&ca.cert_pem, ca.blocked_at) else {
            continue;
        };
        let der = mdm_pki::pem_to_der(pem).map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
        certs.push(json!({
            "name": format!("MyDM {} CA (blocked {})", role_in_words(&ca.role), at.format("%Y-%m-%d")),
            "x509": base64::engine::general_purpose::STANDARD.encode(der),
        }));
    }
    Ok((!certs.is_empty()).then(|| json!({ "certificates": certs })))
}

/// Refused in an admin's own policy: a second copy would replace the server's on the devices.
pub(crate) fn refuse_own(settings: &[Setting]) -> ApiResult<()> {
    if settings.iter().any(|s| s.setting_type == SETTING_TYPE) {
        return Err(ApiError::BadRequest(format!(
            "{SETTING_TYPE} is kept by the server: revoke and block the certificate authority \
             under Settings, Certificate authorities"
        )));
    }
    Ok(())
}

/// CAs revoked by a release that couldn't block: one whose files nothing uses is blocked now. The
/// others wait for an admin ([`crate::upgrade`] says so) or until their files are signed again.
pub async fn block_earlier(st: &AppState) -> ApiResult<usize> {
    let mut done = 0;
    for ca in pki::block_undecided(&st.pool, st.tenant_id).await? {
        let mut tx = st.pool.begin().await?;
        // Looked at again under the lock: an admin may be choosing right now.
        let Some(now) = pki::lock_intermediate(&mut tx, st.tenant_id, ca.id).await? else {
            continue;
        };
        if now.block_decided_at.is_some() || files_left(&mut tx, st.tenant_id, &now).await? > 0 {
            continue;
        }
        match block_in(st, &mut tx, ca.id, None, ACTOR, &Run::Now).await {
            Ok(_) => {
                tx.commit().await?;
                done += 1;
            }
            Err(e) => tracing::warn!(ca = %ca.id, "revoked CA not blocked: {e}"),
        }
    }
    Ok(done)
}

/// What the console shows beside the CAs.
#[derive(Debug, Serialize)]
pub struct BlockState {
    /// How far the newest change has come; `null` with nothing blocked.
    pub devices: Option<pki::BlockReach>,
    /// Whether MyDM has a code-signing CA in use whose signatures devices still trust.
    pub can_sign: bool,
}

pub(crate) async fn state(st: &AppState, cas: &[pki::Ca]) -> ApiResult<BlockState> {
    let stopped = mdm_db::codesign::stopped(&st.pool, st.tenant_id).await?;
    let can_sign = cas.iter().any(|c| {
        c.role == "code_signing"
            && c.status == "active"
            && stopped
                .as_ref()
                .is_none_or(|s| s.key_family != c.key_family)
    });
    let devices = if cas.iter().any(|c| c.blocked_at.is_some()) {
        // Allowing a CA again changes the setting too.
        let since = cas.iter().filter_map(|c| c.block_decided_at).max();
        Some(
            pki::block_reach(
                &st.pool,
                st.tenant_id,
                SETTING_TYPE,
                since.unwrap_or_default(),
            )
            .await?,
        )
    } else {
        None
    };
    Ok(BlockState { devices, can_sign })
}
