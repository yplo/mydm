// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! After a restore from a backup, every group's manifest is signed once more with a revision above
//! any the lost server gave out, so devices that hold newer ones take the restored state without
//! an admin acting (docs/design/backup-upgrade-and-rollback.md, "Numbers after a restore").
//! Security path: signing. Devices' own checks stay as they are: they still refuse everything
//! older than what they hold.

use crate::AppState;
use mdm_core::keys::KeyRole;
use mdm_db::{policies, restored, user_groups};
use uuid::Uuid;

const EVERY: std::time::Duration = std::time::Duration::from_secs(60);
const ACTOR: &str = "system:restore";

/// Notices a restore and signs the groups again. Returns how many groups were signed; without a
/// key-encryption key or an active policy key they wait for a later round.
pub async fn run(st: &AppState) -> anyhow::Result<usize> {
    let t = st.tenant_id;
    if restored::notice(&st.pool, t).await? {
        tracing::warn!(
            "this database came back from a backup: every group's policies are signed again. Make sure the server it replaces never starts again"
        );
    }
    let Some(at) = restored::pending(&st.pool, t).await? else {
        return Ok(0);
    };
    let groups = restored::groups_to_sign(&st.pool, t, at).await?;
    if !groups.is_empty()
        && (st.signer.is_none()
            || mdm_db::keys::active(&st.pool, t, KeyRole::Policy)
                .await?
                .is_none())
    {
        return Ok(0);
    }
    let mut signed = 0;
    for (group, kind) in groups {
        let mut tx = st.pool.begin().await?;
        if kind == "user" {
            user_groups::lock(&mut tx).await?;
        }
        // The group's row first, so an admin's change at the same moment isn't overwritten.
        policies::lock_group(&mut tx, t, group).await?;
        let items: Vec<(Uuid, i64, i32)> = policies::assignments(&mut tx, t, group)
            .await?
            .into_iter()
            .map(|a| (a.policy_id, a.version, a.priority))
            .collect();
        // No nudge: devices come at their next sync, not all at once.
        crate::policy::sign_assignments(st, &mut tx, group, &items, ACTOR)
            .await
            .map_err(|e| anyhow::anyhow!("group {group}: {e:?}"))?;
        tx.commit().await?;
        signed += 1;
    }
    let mut tx = st.pool.begin().await?;
    restored::raise_work_numbers(&mut tx, t).await?;
    restored::finish(&mut tx, t, at).await?;
    tx.commit().await?;
    tracing::info!(groups = signed, "restored server: groups signed again");
    Ok(signed)
}

/// Every minute: a restore whose groups couldn't be signed at the start, or one marked by hand
/// (`mdm-supervisor mark-restored`).
pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(EVERY).await;
            if let Err(e) = run(&st).await {
                tracing::warn!(error = %format!("{e:#}"), "restored server: groups not signed again yet");
            }
        }
    });
}
