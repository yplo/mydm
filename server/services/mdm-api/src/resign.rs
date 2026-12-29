// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! After a policy or command key is replaced, everything devices can still be sent is signed
//! again with the active key (docs/design/key-inventory-and-rotation.md, "Signing stored
//! envelopes again"; the checks and the signing are `mdm_signer`'s `resign`). It runs with the
//! admin's request that changed the keys and again in the background, so a round that failed or
//! was cut off is finished later.

use crate::{answers::Items, AppState};
use axum::{extract::State, Json};
use mdm_core::keys::KeyRole;
use mdm_db::audit;
use mdm_http::ApiResult;
use mdm_signer::Unsigned;
use serde::Serialize;
use serde_json::json;
use std::time::Duration;

const EVERY: Duration = Duration::from_secs(60);
/// Rounds a minute apart after a start and after the keys changed; hourly from then on.
const SOON: u32 = 10;
const HOURLY: u32 = 60;

/// Sign again what `role` signs. Never fails the request that changed a key: what goes wrong is
/// audited (`signing_key.resign_failed`) and the background round tries again. `last_error` keeps
/// the same failure from being audited every minute.
async fn sign_role(st: &AppState, role: KeyRole, actor: &str, last_error: &mut Option<String>) {
    let Some(signer) = &st.signer else { return };
    match signer.resign(st.tenant_id, role, actor).await {
        Ok(r) => {
            *last_error = None;
            if r.added > 0 {
                tracing::info!(%role, added = r.added, "stored envelopes signed again");
            }
            for u in &r.refused {
                tracing::warn!(target_item = %u.target, item = %u.item, signed_by = %u.kid,
                    reason = u.reason.unwrap_or_default(), "not signed again");
            }
        }
        Err(e) => {
            let e = e.to_string();
            tracing::warn!(%role, error = %e, "signing stored envelopes again stopped");
            if last_error.as_ref() != Some(&e) {
                if let Err(a) = audit_failure(st, role, actor, &e).await {
                    tracing::warn!(error = %a, "the failure wasn't audited");
                }
                *last_error = Some(e);
            }
        }
    }
}

async fn audit_failure(st: &AppState, role: KeyRole, actor: &str, error: &str) -> sqlx::Result<()> {
    let mut conn = st.pool.acquire().await?;
    audit::append(
        &mut conn,
        st.tenant_id,
        actor,
        "signing_key.resign_failed",
        &format!("signing_role:{role}"),
        json!({"role": role.as_str(), "error": error}),
    )
    .await
}

/// After a key of `role` (as stored) was activated or revoked, or before one is retired. Does
/// nothing for other roles.
pub(crate) async fn after_key_change(st: &AppState, role: &str) {
    let role = match role.parse::<KeyRole>() {
        Ok(r @ (KeyRole::Policy | KeyRole::Command)) => r,
        _ => return,
    };
    if role == KeyRole::Policy {
        // The list of trusted roots gets a new version with the new key (contract §50).
        crate::server_trust::publish_now(st).await;
    }
    sign_role(st, role, &crate::rbac::actor(), &mut None).await;
}

/// The kids of the active signing keys: when they change, there is something to sign.
async fn active_kids(st: &AppState) -> sqlx::Result<Vec<String>> {
    Ok(mdm_db::keys::list(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .filter(|k| k.status == "active")
        .map(|k| k.kid)
        .collect())
}

/// One background round for both roles.
pub async fn run_once(st: &AppState) {
    let mut errors = [None, None];
    round(st, &mut errors).await;
}

async fn round(st: &AppState, errors: &mut [Option<String>; 2]) {
    for (role, last) in [KeyRole::Policy, KeyRole::Command].into_iter().zip(errors) {
        sign_role(st, role, "system", last).await;
    }
}

pub fn spawn(st: AppState) {
    if st.signer.is_none() {
        return;
    }
    tokio::spawn(async move {
        let mut errors = [None, None];
        let mut kids: Vec<String> = vec![];
        let (mut soon, mut wait) = (SOON, 0);
        loop {
            match active_kids(&st).await {
                Ok(now) if now != kids => {
                    kids = now;
                    soon = SOON;
                }
                Ok(_) => {}
                Err(e) => tracing::warn!(error = %e, "signing keys not read"),
            }
            if soon > 0 || wait == 0 || errors.iter().any(Option::is_some) {
                round(&st, &mut errors).await;
                soon = soon.saturating_sub(1);
                wait = HOURLY;
            }
            wait -= 1;
            tokio::time::sleep(EVERY).await;
        }
    });
}

/// Something devices are sent that lacks a signature of the active key.
#[derive(Serialize)]
pub struct UnsignedItem {
    /// `policy:<id>`, `device_group:<id>`, `server_trust:<version>` or `device:<id>`.
    pub target: String,
    /// `policy_version`, `group_manifest`, `server_trust` or `command`.
    pub payload_type: String,
    /// Its version or revision, or the command's ID.
    pub item: String,
    /// The key it is signed by.
    pub kid: String,
    /// Why MyDM doesn't sign it again; absent when it only hasn't yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl From<Unsigned> for UnsignedItem {
    fn from(u: Unsigned) -> Self {
        UnsignedItem {
            target: u.target,
            payload_type: u.payload_type.into(),
            item: u.item,
            kid: u.kid,
            reason: u.reason.map(str::to_string),
        }
    }
}

/// What devices can be sent that the active signing keys haven't signed.
pub async fn unsigned(State(st): State<AppState>) -> ApiResult<Json<Items<UnsignedItem>>> {
    let items = match &st.signer {
        Some(s) => s
            .unsigned(st.tenant_id)
            .await
            .map_err(crate::policy::signer_err)?,
        None => vec![],
    };
    Ok(Json(Items {
        items: items.into_iter().map(Into::into).collect(),
    }))
}
