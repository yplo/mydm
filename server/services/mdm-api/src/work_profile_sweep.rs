// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Personal phones whose work profile was removed without telling the server
//! (docs/design/android-work-profile-follow-ups.md, part 3, "Not told"): once an hour, a BYOD phone
//! silent longer than `devices.byod_removed_after_days` is marked **Work profile likely removed**,
//! and one marked longer than `devices.byod_unenroll_after_days` ago is unenrolled (retired, its
//! certificates and notice keys revoked). Time with work apps turned off doesn't count, a phone that
//! syncs again is unmarked by the sync, and company-owned or fully managed phones are never touched.

use chrono::{Duration, Utc};
use mdm_db::{audit, work_profile};
use mdm_http::ApiResult;
use serde_json::json;

use crate::AppState;

const ROUND: std::time::Duration = std::time::Duration::from_secs(3600);

/// What a round did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Round {
    pub marked: usize,
    pub unenrolled: usize,
}

/// One round, for the tenant of `st`.
pub async fn run_once(st: &AppState) -> ApiResult<Round> {
    let values = st.settings.get(&st.pool, st.tenant_id).await?;
    let mark_days = values.int("devices.byod_removed_after_days");
    let unenroll_days = values.int("devices.byod_unenroll_after_days");
    let mut round = Round::default();
    let now = Utc::now();
    let mut tx = st.pool.begin().await?;
    if mark_days > 0 {
        for id in work_profile::mark_likely_removed(
            &mut tx,
            st.tenant_id,
            now - Duration::days(mark_days),
        )
        .await?
        {
            audit::append(
                &mut tx,
                st.tenant_id,
                "system",
                "work_profile.likely_removed",
                &format!("device:{id}"),
                json!({ "silent_days": mark_days }),
            )
            .await?;
            round.marked += 1;
        }
    }
    if unenroll_days > 0 {
        for id in work_profile::likely_removed_before(
            &mut tx,
            st.tenant_id,
            now - Duration::days(unenroll_days),
        )
        .await?
        {
            if mdm_db::devices::retire(&mut tx, st.tenant_id, id).await? {
                let revoked =
                    mdm_db::pki::revoke_device(&mut tx, id, "cessation_of_operation").await?;
                work_profile::revoke_keys(&mut tx, id).await?;
                audit::append(
                    &mut tx,
                    st.tenant_id,
                    "system",
                    "device.retire",
                    &format!("device:{id}"),
                    json!({ "reason": "work_profile_likely_removed", "after_days": unenroll_days, "certificates_revoked": revoked }),
                )
                .await?;
                round.unenrolled += 1;
            }
        }
    }
    tx.commit().await?;
    Ok(round)
}

/// The sweep: a round every hour.
pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        let mut every = tokio::time::interval(ROUND);
        loop {
            every.tick().await;
            if let Err(e) = run_once(&st).await {
                tracing::warn!(error = ?e, "work profile sweep failed");
            }
        }
    });
}
