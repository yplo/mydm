// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Nightly cleanup (PLAN.md, "One place for apps and updates": retention). Once a day at
//! `cleanup.hour_utc`, and on request:
//!
//! 1. **Replaced Windows updates:** an approval of an update that a newer update replaces is
//!    revoked once the newer one has been approved for install, for the same groups, for
//!    `cleanup.revoke_superseded_days` (0 = never).
//! 2. **Old app versions:** each app keeps its newest approved version plus
//!    `keep_previous_approved` earlier ones (the app's own value, else
//!    `updates.keep_previous_approved`; 0 = the current version only); older approved versions
//!    are retired and their app-version approvals revoked. Versions pinned for a group stay.
//! 3. **Driver files no group needs:** a driver kept for devices (PLAN.md, "Driver updates from
//!    Windows Update") that has no `install` or `optional` approval left, and was downloaded more
//!    than `cleanup.content_grace_days` ago, gives up its file (its catalog details stay, and
//!    approving it again downloads it again); the file is then an unused file below.
//! 4. **Unused files:** content-store files that nothing uses any more (no policy version that is
//!    current, assigned or recent, no active approval, no app version still in play, no catalog,
//!    agent release or other table naming them) and older than `cleanup.content_grace_days` are
//!    listed, and deleted only when `cleanup.delete_files` is on (Owner-only setting).
//! 5. **Past inventories:** full copies of inventory sections received more than
//!    `inventory.retention_days` ago are dropped, keeping the newest one of each section before
//!    the limit (the as-of view, `docs/contracts/v1.md` §44). The change log is append-only and kept.
//!
//! 5. **Script output:** the output kept for script runs is deleted after
//!    `scripts.output_retention_days` (the run records, with exit code and summary, stay).
//!
//! 6. **Device locations:** location reports received more than `location.retention_days` ago
//!    are deleted (docs/contracts/v1.md §42.4).
//!
//! 7. **Ransomware incidents:** resolved ones received more than `ransomware.retention_days` ago
//!    are deleted; open ones stay (docs/contracts/v1.md §47).
//!
//! 8. **History tables:** settings reports, compliance results, finished commands and script runs,
//!    Windows Update and sign-in events, closed requests and boot sessions, and (only when set)
//!    the inventory change log, past their `history.*` settings (0 = keep), in batches; what each
//!    table always keeps is in `mdm_db::cleanup::HISTORY` (docs/design/storage-limits-and-
//!    logging-controls.md, "Build spec: pruning of server history"). One audit entry
//!    `history.pruned` per table and run.
//!
//! 9. **Replaced agent packages:** with `agent_source.remove_old`, packages downloaded from the
//!    publisher's index that newer versions replaced more than `agent_source.keep_days` ago are
//!    deleted, whatever `cleanup.delete_files` says, since they can be fetched again; old
//!    versions that are only listed leave the list. What stays is in `mdm_db::agent_retention`.
//!    Audited as `agent_package.removed`.
//!
//! Revocations and retirements are reversible (approve again) and audited with the actor
//! `system` for the nightly run, or the admin who asked. Deletions are not reversible.

use crate::answers::Items;
use crate::AppState;
use axum::{extract::State, Json};
use chrono::{DateTime, Duration, Utc};
use mdm_db::{agent_retention as agents, audit, cleanup as db, update_approvals};
use mdm_http::{ApiError, ApiResult};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// Most items listed per kind in a run's summary (the counts are always complete).
const LIST_MAX: usize = 500;

#[derive(Debug, Serialize)]
pub struct Plan {
    pub revoke: Vec<Revoke>,
    pub retire: Vec<db::OldVersion>,
    pub drivers: Vec<mdm_db::drivers::Unneeded>,
    /// Firmware files no group has approved any more.
    pub firmware: Vec<mdm_db::firmware::Unneeded>,
    pub files: Vec<db::Blob>,
    pub file_bytes: i64,
    pub delete_files: bool,
    /// Replaced agent packages a run would delete.
    pub agent_packages: Vec<agents::Old>,
    pub agent_bytes: i64,
    /// History rows a run would delete per table (the preview only; a run counts as it deletes).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<History>,
}

/// One history table and what the cleanup deletes from it (docs/design/storage-limits-and-
/// logging-controls.md, "Build spec: pruning of server history").
#[derive(Debug, Serialize)]
pub struct History {
    pub table: &'static str,
    pub setting: &'static str,
    /// Days kept; 0 = everything is kept.
    pub days: i64,
    pub rows: i64,
}

/// The tables with a limit, each with its cutoff.
fn history_cutoffs(
    s: &mdm_db::settings::Values,
    now: DateTime<Utc>,
) -> Vec<(&'static db::HistoryRule, i64, DateTime<Utc>)> {
    db::HISTORY
        .iter()
        .map(|r| (r, s.int(r.setting)))
        .filter(|(_, days)| *days > 0)
        .map(|(r, days)| (r, days, now - Duration::days(days)))
        .collect()
}

/// What each history table would lose now (nothing is changed).
pub async fn history_preview(st: &AppState, now: DateTime<Utc>) -> ApiResult<Vec<History>> {
    let s = st.settings.get(&st.pool, st.tenant_id).await?;
    let mut out = vec![];
    for (r, days, cutoff) in history_cutoffs(&s, now) {
        out.push(History {
            table: r.table,
            setting: r.setting,
            days,
            rows: db::history_count(&st.pool, st.tenant_id, r, cutoff).await?,
        });
    }
    Ok(out)
}

/// Drop the months of a split history table that ended before every tenant's limit; the rows of
/// this server's own tenant among them (its audit entry is written with the rest of the pruning,
/// the other tenants' here). Only the nightly run does it: a run started by a person acts within
/// their tenant and deletes row by row. A failure is logged and the rows go one by one instead.
async fn drop_months(
    st: &AppState,
    actor: &str,
    rule: &db::HistoryRule,
    now: DateTime<Utc>,
    run_id: uuid::Uuid,
) -> ApiResult<i64> {
    if mdm_db::tenant_scope::current().is_some() {
        return Ok(0);
    }
    let mut longest = 0;
    for tenant in db::tenant_ids(&st.pool).await? {
        let days = st.settings.get(&st.pool, tenant).await?.int(rule.setting);
        if days <= 0 {
            return Ok(0); // one tenant keeps everything
        }
        longest = longest.max(days);
    }
    if longest == 0 {
        return Ok(0);
    }
    let cutoff = now - Duration::days(longest);
    let gone = match db::drop_history_months(&st.pool, rule.table, cutoff).await {
        Ok(g) => g,
        Err(e) => {
            tracing::warn!(table = rule.table, error = %e, "old months not dropped, deleting their rows instead");
            return Ok(0);
        }
    };
    let mut own = 0;
    for (tenant, rows) in gone {
        if tenant == st.tenant_id {
            own += rows;
            continue;
        }
        let mut tx = st.pool.begin().await?;
        audit::append(
            &mut tx,
            tenant,
            actor,
            "history.pruned",
            &format!("table:{}", rule.table),
            json!({"rows": rows, "cutoff": cutoff, "days": longest, "setting": rule.setting, "cleanup_run": run_id}),
        )
        .await?;
        tx.commit().await?;
    }
    Ok(own)
}

/// Prune every history table with a limit; one audit entry per table that lost rows.
async fn prune_history(
    st: &AppState,
    actor: &str,
    now: DateTime<Utc>,
    run_id: uuid::Uuid,
) -> ApiResult<Vec<History>> {
    let s = st.settings.get(&st.pool, st.tenant_id).await?;
    let mut out = vec![];
    for (r, days, cutoff) in history_cutoffs(&s, now) {
        let dropped = match r.split {
            Some(_) => drop_months(st, actor, r, now, run_id).await?,
            None => 0,
        };
        let rows = dropped + db::prune_history(&st.pool, st.tenant_id, r, cutoff).await?;
        if rows > 0 {
            let mut tx = st.pool.begin().await?;
            audit::append(
                &mut tx,
                st.tenant_id,
                actor,
                "history.pruned",
                &format!("table:{}", r.table),
                json!({"rows": rows, "cutoff": cutoff, "days": days, "setting": r.setting, "cleanup_run": run_id}),
            )
            .await?;
            tx.commit().await?;
        }
        out.push(History {
            table: r.table,
            setting: r.setting,
            days,
            rows,
        });
    }
    Ok(out)
}

/// Which of the publisher's agent packages to remove, hide and bring back.
async fn agent_plan(st: &AppState, now: DateTime<Utc>) -> ApiResult<agents::Decision> {
    let s = st.settings.get(&st.pool, st.tenant_id).await?;
    if !s.bool("agent_source.remove_old") {
        return Ok(agents::Decision::default());
    }
    let before = now - Duration::days(s.int("agent_source.keep_days").max(1));
    let mut named =
        db::referenced_blobs_except(&st.pool, st.tenant_id, db::NOT_USING_AGENTS).await?;
    named.extend(policy_hashes(st, before).await?);
    let facts = agents::facts(&st.pool, st.tenant_id, named).await?;
    Ok(agents::decide(
        &facts,
        s.int("agent_source.keep_previous"),
        before,
    ))
}

/// Remove replaced agent packages and tidy the list of those only listed; what was removed.
async fn remove_agent_packages(
    st: &AppState,
    actor: &str,
    now: DateTime<Utc>,
    run_id: uuid::Uuid,
) -> ApiResult<Vec<agents::Old>> {
    let Some(store) = st.content.as_ref() else {
        return Ok(vec![]);
    };
    let d = agent_plan(st, now).await?;
    let mut tx = st.pool.begin().await?;
    agents::relist(&mut tx, st.tenant_id, &d.hide, &d.restore).await?;
    tx.commit().await?;
    let mut removed = vec![];
    for p in d.remove {
        let mut tx = st.pool.begin().await?;
        if !agents::remove(&mut tx, st.tenant_id, &p.sha256).await? {
            tx.rollback().await?;
            continue;
        }
        // Something we didn't know about still points at the file: the package stays as it is.
        if let Err(e) = db::forget_blob(&mut tx, st.tenant_id, &p.sha256).await {
            tracing::warn!(sha256 = %p.sha256, error = %e, "agent package kept");
            tx.rollback().await?;
            continue;
        }
        audit::append(
            &mut tx,
            st.tenant_id,
            actor,
            "agent_package.removed",
            &format!("content:{}", p.sha256),
            json!({"flavour": p.flavour, "version": p.version, "size": p.size, "reason": "replaced", "cleanup_run": run_id}),
        )
        .await?;
        tx.commit().await?;
        if let Err(e) = store.remove(&p.sha256).await {
            tracing::warn!(sha256 = %p.sha256, error = %e, "file not removed");
        }
        removed.push(p);
    }
    Ok(removed)
}

#[derive(Debug, Serialize)]
pub struct Revoke {
    pub approval_id: uuid::Uuid,
    pub update_id: String,
    pub group_id: Option<uuid::Uuid>,
    pub replaced_by: String,
}

/// Every 64-hex string in a JSON value: content references inside policy settings.
fn hashes_in(v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::String(s) if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) => {
            out.insert(s.to_lowercase());
        }
        Value::Array(a) => a.iter().for_each(|x| hashes_in(x, out)),
        Value::Object(o) => o.values().for_each(|x| hashes_in(x, out)),
        _ => {}
    }
}

/// Hashes of content-store files something still uses: every table that names one, and the
/// payloads of policy versions that are current, assigned or published after `recent`. Also used
/// by the storage budget (`crate::storage`).
pub async fn in_use(st: &AppState, recent: DateTime<Utc>) -> ApiResult<BTreeSet<String>> {
    let mut used = policy_hashes(st, recent).await?;
    used.extend(db::referenced_blobs(&st.pool, st.tenant_id).await?);
    Ok(used)
}

/// Hashes inside the payloads of policy versions that are current, assigned or recent.
async fn policy_hashes(st: &AppState, recent: DateTime<Utc>) -> ApiResult<BTreeSet<String>> {
    let mut used = BTreeSet::new();
    for env in db::live_policy_envelopes(&st.pool, st.tenant_id, recent).await? {
        let payload = serde_json::from_value::<mdm_core::envelope::Envelope>(env)
            .ok()
            .and_then(|e| e.payload_bytes().ok())
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok());
        match payload {
            Some(p) => hashes_in(&p, &mut used),
            // A policy we can't read: keep everything rather than guess.
            None => {
                return Err(ApiError::Internal(anyhow::anyhow!(
                    "a policy version could not be read; no files are listed"
                )))
            }
        }
    }
    Ok(used)
}

/// Forget and delete one unused file, audited as `content.deleted` with `detail` added. `false`
/// when something we didn't know about still points at it (then nothing changes).
pub async fn delete_blob(
    st: &AppState,
    store: &mdm_content::ContentStore,
    b: &db::Blob,
    actor: &str,
    detail: Value,
) -> ApiResult<bool> {
    let mut tx = st.pool.begin().await?;
    if db::forget_blob(&mut tx, st.tenant_id, &b.sha256)
        .await
        .is_err()
    {
        return Ok(false);
    }
    let mut d = json!({"size": b.size, "filename": b.filename, "created_at": b.created_at});
    if let (Some(d), Value::Object(extra)) = (d.as_object_mut(), detail) {
        d.extend(extra);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        actor,
        "content.deleted",
        &format!("content:{}", b.sha256),
        d,
    )
    .await?;
    tx.commit().await?;
    if let Err(e) = store.remove(&b.sha256).await {
        tracing::warn!(sha256 = %b.sha256, error = %e, "file not removed");
    }
    Ok(true)
}

/// What a run would do now (nothing is changed).
pub async fn plan(st: &AppState, now: DateTime<Utc>) -> ApiResult<Plan> {
    let s = st.settings.get(&st.pool, st.tenant_id).await?;
    let revoke_days = s.int("cleanup.revoke_superseded_days");
    let revoke = if revoke_days > 0 {
        db::replaced_update_approvals(&st.pool, st.tenant_id, now - Duration::days(revoke_days))
            .await?
            .into_iter()
            .filter_map(|(a, by)| {
                Some(Revoke {
                    approval_id: a.id,
                    update_id: a.item_id,
                    group_id: a.group_id,
                    replaced_by: by?,
                })
            })
            .collect()
    } else {
        vec![]
    };
    let mut retire = db::old_app_versions(
        &st.pool,
        st.tenant_id,
        s.int("updates.keep_previous_approved"),
    )
    .await?;
    let grace = now - Duration::days(s.int("cleanup.content_grace_days").max(1));
    let used = in_use(st, grace).await?;
    // Apps no longer tracked keep only the versions a policy still installs.
    let in_policies = policy_hashes(st, grace).await?;
    for v in db::untracked_versions(&st.pool, st.tenant_id).await? {
        retire.retain(|r| (r.source_id, &r.version) != (v.source_id, &v.version));
        if !v.sha256.as_ref().is_some_and(|h| in_policies.contains(h)) {
            retire.push(v);
        }
    }
    let drivers = mdm_db::drivers::unneeded_files(&st.pool, st.tenant_id, grace).await?;
    let firmware = mdm_db::firmware::unneeded_files(&st.pool, st.tenant_id, grace).await?;
    // Versions about to be retired no longer keep their installer, nor unneeded drivers their file.
    let retiring: BTreeSet<&str> = retire
        .iter()
        .filter_map(|v| v.sha256.as_deref())
        .chain(drivers.iter().map(|d| d.file_sha256.as_str()))
        .chain(firmware.iter().map(|d| d.file_sha256.as_str()))
        .collect();
    let still_used: BTreeSet<String> = used
        .iter()
        .filter(|h| !retiring.contains(h.as_str()))
        .cloned()
        .collect();
    let files: Vec<db::Blob> = db::blobs_older_than(&st.pool, st.tenant_id, grace)
        .await?
        .into_iter()
        .filter(|b| !still_used.contains(&b.sha256))
        .collect();
    let agent_packages = agent_plan(st, now).await?.remove;
    Ok(Plan {
        agent_bytes: agent_packages.iter().map(|p| p.size).sum(),
        agent_packages,
        file_bytes: files.iter().map(|b| b.size).sum(),
        revoke,
        retire,
        drivers,
        firmware,
        files,
        delete_files: s.bool("cleanup.delete_files"),
        history: vec![],
    })
}

/// Carry out a run. `actor` is `system` for the nightly run.
pub async fn run(st: &AppState, actor: &str, now: DateTime<Utc>) -> ApiResult<Value> {
    let p = plan(st, now).await?;
    let run_id = db::start_run(&st.pool, st.tenant_id, actor, p.delete_files).await?;
    let mut revoked = 0usize;
    for r in &p.revoke {
        let mut tx = st.pool.begin().await?;
        if update_approvals::revoke(&mut tx, st.tenant_id, r.approval_id, actor)
            .await?
            .is_some()
        {
            audit::append(
                &mut tx,
                st.tenant_id,
                actor,
                "update_approval.revoke",
                &format!("os_update:{}", r.update_id),
                json!({"id": r.approval_id, "group_id": r.group_id, "reason": "replaced", "replaced_by": r.replaced_by, "cleanup_run": run_id}),
            )
            .await?;
            revoked += 1;
        }
        tx.commit().await?;
    }
    let mut retired = 0usize;
    for v in &p.retire {
        let mut tx = st.pool.begin().await?;
        if db::retire_version(&mut tx, st.tenant_id, v.source_id, &v.version, &v.reason).await? {
            let item = format!("{}/{}", v.source_id, v.version);
            for g in update_approvals::list(
                &st.pool,
                st.tenant_id,
                Some("app_version"),
                Some(&item),
                None,
                false,
                100,
            )
            .await?
            {
                update_approvals::revoke(&mut tx, st.tenant_id, g.id, actor).await?;
            }
            audit::append(
                &mut tx,
                st.tenant_id,
                actor,
                "app_update.retired",
                &format!("app_source:{}", v.source_id),
                json!({"version": v.version, "reason": v.reason, "cleanup_run": run_id}),
            )
            .await?;
            retired += 1;
        }
        tx.commit().await?;
    }
    let mut released = 0usize;
    for d in &p.drivers {
        let mut tx = st.pool.begin().await?;
        if mdm_db::drivers::release_file(&mut tx, st.tenant_id, &d.update_id).await? {
            audit::append(
                &mut tx,
                st.tenant_id,
                actor,
                "driver.file_released",
                &format!("driver:{}", d.update_id),
                json!({"title": d.title, "sha256": d.file_sha256, "size": d.file_size, "reason": "no longer approved for any group", "cleanup_run": run_id}),
            )
            .await?;
            released += 1;
        }
        tx.commit().await?;
    }
    for f in &p.firmware {
        let mut tx = st.pool.begin().await?;
        if mdm_db::firmware::release_file(&mut tx, st.tenant_id, &f.release_id).await? {
            audit::append(
                &mut tx,
                st.tenant_id,
                actor,
                "firmware.file_released",
                &format!("firmware:{}", f.release_id),
                json!({"name": f.name, "version": f.version, "sha256": f.file_sha256, "size": f.size, "reason": "no longer approved for any group", "cleanup_run": run_id}),
            )
            .await?;
            released += 1;
        }
        tx.commit().await?;
    }
    let agent_packages = remove_agent_packages(st, actor, now, run_id).await?;
    // Files: listed always, deleted only when the Owner turned deletion on.
    let mut deleted = 0usize;
    let mut kept_in_use = 0usize;
    let mut deleted_bytes = 0i64;
    if p.delete_files {
        let store = st
            .content
            .as_ref()
            .ok_or_else(|| ApiError::Unavailable("no content store".into()))?;
        for b in &p.files {
            // Something we didn't know about still points at it: leave it.
            if delete_blob(st, store, b, actor, json!({"cleanup_run": run_id})).await? {
                deleted += 1;
                deleted_bytes += b.size;
            } else {
                kept_in_use += 1;
            }
        }
    }
    // Script run output older than `scripts.output_retention_days` (the runs themselves stay).
    let retention = st
        .settings
        .get(&st.pool, st.tenant_id)
        .await?
        .int("scripts.output_retention_days");
    let script_output_pruned =
        mdm_db::scripts::prune_output(&st.pool, st.tenant_id, retention).await?;
    // Settings sync: deletion markers past their keep time (docs/design/user-settings-sync.md).
    let days = st
        .settings
        .get(&st.pool, st.tenant_id)
        .await?
        .int("user_sync.tombstone_days");
    let tombstones = mdm_db::user_sync::purge_tombstones(&st.pool, st.tenant_id, days).await?;
    // Past inventories (docs/contracts/v1.md §44.2): full section copies older than the limit.
    let inventory_days = st
        .settings
        .get(&st.pool, st.tenant_id)
        .await?
        .int("inventory.retention_days");
    let inventory_pruned = mdm_db::inventory::prune_versions(
        &st.pool,
        st.tenant_id,
        now - Duration::days(inventory_days),
    )
    .await?;
    // Device locations older than `location.retention_days` (contract §42.4).
    let days = st
        .settings
        .get(&st.pool, st.tenant_id)
        .await?
        .int("location.retention_days");
    let locations_pruned =
        mdm_db::locations::prune(&st.pool, st.tenant_id, now - chrono::Duration::days(days))
            .await?;
    // Resolved ransomware incidents older than `ransomware.retention_days` (contract §47).
    let days = st
        .settings
        .get(&st.pool, st.tenant_id)
        .await?
        .int("ransomware.retention_days");
    let incidents_pruned =
        mdm_db::ransomware::prune(&st.pool, st.tenant_id, now - Duration::days(days)).await?;
    // Icons of installed apps that no device has named for a month (crate::app_icons).
    let icons_pruned =
        mdm_db::reported_icons::prune(&st.pool, st.tenant_id, now, now - Duration::days(30))
            .await?;
    // Per-device history tables past their limits (`history.*`).
    let history = prune_history(st, actor, now, run_id).await?;
    let summary = json!({
        "history_pruned": history,
        "app_icons_pruned": icons_pruned,
        "ransomware_incidents_pruned": incidents_pruned,
        "locations_pruned": locations_pruned,
        "script_output_pruned": script_output_pruned,
        "inventory_versions_pruned": inventory_pruned,
        "revoked": revoked,
        "user_sync_tombstones": tombstones,
        "retired": retired,
        "driver_files_released": released,
        "agent_packages_removed": agent_packages.len(),
        "agent_package_bytes": agent_packages.iter().map(|p| p.size).sum::<i64>(),
        "agent_packages": agent_packages.iter().take(LIST_MAX).collect::<Vec<_>>(),
        "unused_files": p.files.len(),
        "unused_bytes": p.file_bytes,
        "deleted_files": deleted,
        "deleted_bytes": deleted_bytes,
        "kept_in_use": kept_in_use,
        "delete_files": p.delete_files,
        "revocations": p.revoke.iter().take(LIST_MAX).collect::<Vec<_>>(),
        "retirements": p.retire.iter().take(LIST_MAX).collect::<Vec<_>>(),
        "files": p.files.iter().take(LIST_MAX).collect::<Vec<_>>(),
    });
    db::finish_run(&st.pool, run_id, &summary).await?;
    Ok(json!({"id": run_id, "summary": summary}))
}

/// `GET /api/v1/cleanup`: recent runs.
pub async fn runs(State(st): State<AppState>) -> ApiResult<Json<Items<db::Run>>> {
    Ok(Json(Items {
        items: db::runs(&st.pool, st.tenant_id, 30).await?,
    }))
}

/// `GET /api/v1/cleanup/preview`: what a run would do now.
pub async fn preview(State(st): State<AppState>) -> ApiResult<Json<Plan>> {
    let now = Utc::now();
    let mut p = plan(&st, now).await?;
    p.history = history_preview(&st, now).await?;
    Ok(Json(p))
}

/// `POST /api/v1/cleanup/run`: run now, as the caller.
pub async fn run_now(State(st): State<AppState>) -> ApiResult<Json<Value>> {
    let actor = crate::rbac::actor();
    Ok(Json(run(&st, &actor, Utc::now()).await?))
}

/// Background loop in `mdm-api`: once a day at `cleanup.hour_utc`, as `system`.
pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        make_months(&st).await;
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(600));
        loop {
            interval.tick().await;
            if let Err(e) = tick(&st, Utc::now()).await {
                tracing::warn!(error = ?e, "nightly cleanup failed");
            }
        }
    });
}

/// The months ahead of the split history tables. Not having them is no error for a device: its
/// rows wait in the default partition until the next try.
async fn make_months(st: &AppState) {
    match db::make_history_months(&st.pool).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(months = n, "history tables: months made"),
        Err(e) => {
            tracing::warn!(error = %e, "history tables: months not made, trying again tonight")
        }
    }
}

async fn tick(st: &AppState, now: DateTime<Utc>) -> ApiResult<()> {
    let s = st.settings.get(&st.pool, st.tenant_id).await?;
    use chrono::Timelike;
    if i64::from(now.hour()) != s.int("cleanup.hour_utc")
        || db::ran_on(&st.pool, st.tenant_id, now.date_naive()).await?
    {
        return Ok(());
    }
    make_months(st).await;
    let r = run(st, "system", now).await?;
    tracing::info!(summary = %r["summary"], "nightly cleanup");
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn finds_content_hashes_in_settings() {
        let h = "a".repeat(64);
        let v = serde_json::json!({"settings": [{"value": {"mdm": {"sha256": h}, "files": [{"sha256": "B".repeat(64)}], "name": "x"}}]});
        let mut out = std::collections::BTreeSet::new();
        super::hashes_in(&v, &mut out);
        assert_eq!(out.len(), 2);
        assert!(out.contains(&"b".repeat(64)));
    }
}
