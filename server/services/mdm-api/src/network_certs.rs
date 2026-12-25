// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Company Wi-Fi on the admin side (docs/contracts/v1.md §54): what stops such a network from being
//! published, and network certificates that end early. Every ten minutes, the ones a newer
//! certificate replaced more than seven days ago are revoked, and those of devices whose policy no
//! longer has a Wi-Fi network with EAP-TLS. Retiring a device revokes its own at once
//! (`mdm_db::pki::revoke_device`).

use crate::{effective, AppState};
use chrono::{Duration, Utc};
use mdm_core::network_access::{self, certificate_days};
use mdm_db::{audit, pki};
use mdm_http::ApiResult;
use serde_json::{json, Value};
use std::collections::{btree_map::Entry, BTreeMap};

const ROUND: std::time::Duration = std::time::Duration::from_secs(600);
/// A phone that missed the answer with its new certificate can still connect with the old one.
const OVERLAP_DAYS: i64 = 7;

/// What stops an `android.wifi` value from being published, with what only the server knows: the
/// RADIUS CA must be a certificate, and EAP-TLS needs a CA that issues.
pub async fn problem(st: &AppState, value: &Value) -> ApiResult<Option<String>> {
    if let Some(p) = network_access::problem(value) {
        return Ok(Some(p));
    }
    let cas = value
        .pointer("/WiFi/EAP/ServerCAPEMs")
        .and_then(Value::as_array);
    for ca in cas.into_iter().flatten().filter_map(Value::as_str) {
        let body: String = ca.split_whitespace().collect();
        let der = mdm_core::envelope::unb64(
            &body
                .trim_end_matches('=')
                .replace('+', "-")
                .replace('/', "_"),
        );
        if der.is_none_or(|d| mdm_pki::not_after(&d).is_err()) {
            return Ok(Some(
                "the RADIUS server's CA is not a certificate (base64, without the BEGIN and END lines)"
                    .into(),
            ));
        }
    }
    if network_access::is_eap_tls(value)
        && pki::active(&st.pool, st.tenant_id, "network")
            .await?
            .is_none()
    {
        return Ok(Some(
            "EAP-TLS needs a network CA, and this server has none yet: make one under Settings, Key setup"
                .into(),
        ));
    }
    Ok(None)
}

/// How many certificates a round revoked.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Round {
    pub replaced: u64,
    pub dropped: u64,
}

/// One round, for the tenant of `st`.
pub async fn run_once(st: &AppState) -> ApiResult<Round> {
    // Certificates issued from here on belong to a policy this round hasn't read.
    let started = Utc::now();
    let mut round = Round {
        replaced: pki::revoke_replaced_network_certs(
            &st.pool,
            st.tenant_id,
            started - Duration::days(OVERLAP_DAYS),
        )
        .await?,
        dropped: 0,
    };
    let mut by_groups = BTreeMap::new();
    for h in pki::network_cert_holders(&st.pool, st.tenant_id).await? {
        let Some(d) = mdm_db::devices::get(&st.pool, st.tenant_id, h.device_id).await? else {
            continue;
        };
        // Its person's user groups can bring the Wi-Fi too.
        let groups = mdm_db::user_groups::policy_groups(&st.pool, st.tenant_id, &d).await?;
        if let Entry::Vacant(e) = by_groups.entry(groups.clone()) {
            e.insert(effective::device_settings(st, &d).await?);
        }
        let settings = &by_groups[&groups];
        if certificate_days(settings, h.management_mode.as_deref()).is_some() {
            continue;
        }
        let mut tx = st.pool.begin().await?;
        let n = pki::revoke_network_certs(&mut tx, h.device_id, started).await?;
        if n > 0 {
            audit::append(
                &mut tx,
                st.tenant_id,
                "system",
                "device.network_certificate.revoke",
                &format!("device:{}", h.device_id),
                json!({"reason": "no network in the policy needs it", "certificates_revoked": n}),
            )
            .await?;
        }
        tx.commit().await?;
        round.dropped += n;
    }
    Ok(round)
}

pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        let mut every = tokio::time::interval(ROUND);
        loop {
            every.tick().await;
            if let Err(e) = run_once(&st).await {
                tracing::warn!(error = ?e, "network certificate round failed");
            }
        }
    });
}
