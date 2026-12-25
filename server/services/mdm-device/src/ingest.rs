// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Ingest queue (docs/design/scalability-device-side-decisions-queues-and-server-pools.md, "Build
//! spec: ingest queue"): while the process is more than three quarters busy ([`crate::busy`]),
//! inventory, reports and compliance results are checked, written down in one insert and applied
//! later by the worker here ([`spawn`]).
//!
//! The answer to the device stays `200` with the same fields. Entries of one device are applied
//! in the order they arrived: worker and request both hold the device's row lock, and a report
//! that comes while older ones wait either joins them or applies them first ([`admit`]). An entry
//! is deleted in the transaction that applies it.
//!
//! Command results that came over MQTT always go this way ([`Kind::Acks`], written by
//! `mdm-broker`): what follows from one, such as retiring an unenrolled device, is this service's
//! work, and the broker's login has no rights for it.

use crate::{busy, AppState};
use mdm_core::{
    api::{AckRequest, ComplianceReport, InventoryReport},
    compliance::setting::ResultsRequest,
};
use mdm_db::{
    devices::{self, DeviceIdentity},
    ingest::{self as queue, Entry, Kind},
};
use mdm_http::{ApiError, ApiResult};
use serde::Serialize;
use sqlx::{Connection, PgConnection, PgPool, Postgres, Transaction};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Entries of one device applied per transaction.
const BATCH: i64 = 50;
/// How long a tenant's count of waiting entries is used before it is read again.
const COUNT_TTL: Duration = Duration::from_secs(1);
/// The worker's pause when entries are due but others are working on them, and when none are.
const PAUSE_BUSY: Duration = Duration::from_secs(1);
const PAUSE_IDLE: Duration = Duration::from_secs(15);
const PURGE_EVERY: Duration = Duration::from_secs(3600);

/// The process's view of the queue ([`AppState::ingest`]).
#[derive(Default)]
pub struct IngestState {
    waiting: Mutex<HashMap<Uuid, (i64, Instant)>>,
    wake: tokio::sync::Notify,
}

impl IngestState {
    /// Whether the tenant has `max` entries waiting (the count is up to a second old).
    async fn full(&self, pool: &PgPool, tenant: Uuid, max: i64) -> sqlx::Result<bool> {
        let cached = {
            let map = self.waiting.lock().expect("ingest count lock");
            map.get(&tenant)
                .filter(|(_, at)| at.elapsed() < COUNT_TTL)
                .map(|(n, _)| *n)
        };
        let n = match cached {
            Some(n) => n,
            None => {
                let n = queue::waiting(pool, tenant).await?;
                self.waiting
                    .lock()
                    .expect("ingest count lock")
                    .insert(tenant, (n, Instant::now()));
                n
            }
        };
        Ok(n >= max)
    }

    fn added(&self, tenant: Uuid) {
        if let Some((n, _)) = self
            .waiting
            .lock()
            .expect("ingest count lock")
            .get_mut(&tenant)
        {
            *n += 1;
        }
        self.wake.notify_one();
    }
}

/// What to do with a checked report. A full queue is [`ApiError::Busy`].
pub enum Admit {
    /// Apply it now in this transaction, which holds the device's row lock and has applied every
    /// report that waited before it. The caller commits.
    Now(Transaction<'static, Postgres>),
    /// Written down as this entry; answer the device.
    Queued(i64),
}

/// Decide whether a report is applied now or queued. `urgent`: it must not wait. Everything that
/// can refuse the report has run before, and `body` holds nothing that may not be stored.
/// `setting_id`: which compliance setting the results are for.
pub async fn admit<T: Serialize + Sync>(
    st: &AppState,
    dev: &DeviceIdentity,
    kind: Kind,
    setting_id: Option<&str>,
    body: &T,
    urgent: bool,
) -> ApiResult<Admit> {
    let tenant = dev.tenant_id;
    let values = st.settings.get(&st.pool, tenant).await?;
    let max_waiting = values.int("ingest.max_waiting").max(0);
    let may_queue = !urgent && max_waiting > 0;
    let crowded = busy::crowded(values.int("devices.max_concurrent").max(0) as u64);
    // Asked before a transaction is open: counting takes a connection of its own.
    let full = may_queue && st.ingest.full(&st.pool, tenant, max_waiting).await?;
    let payload = || serde_json::to_value(body).map_err(|e| ApiError::Internal(e.into()));

    if may_queue && crowded {
        if full {
            let retry = values.int("devices.busy_retry_secs").max(1) as u64;
            return Err(ApiError::Busy(busy::spread(retry, rand::random::<f64>())));
        }
        let payload = payload()?;
        let mut tx = st.pool.begin().await?;
        let id = queue::push(&mut tx, tenant, dev.id, kind, &payload).await?;
        devices::touch_if_free(&mut tx, dev.id).await?;
        tx.commit().await?;
        st.ingest.added(tenant);
        return Ok(Admit::Queued(id));
    }

    let mut tx = st.pool.begin().await?;
    devices::lock(&mut tx, dev.id).await?;
    let (untried, all) = queue::of_device(&mut tx, dev.id).await?;
    if untried > 0 {
        if may_queue && !full {
            let id = queue::push(&mut tx, tenant, dev.id, kind, &payload()?).await?;
            devices::touch(&mut tx, dev.id).await?;
            tx.commit().await?;
            st.ingest.added(tenant);
            return Ok(Admit::Queued(id));
        }
        // Every pass applies its entries or marks them as tried, so this ends.
        while apply_next(&mut tx, tenant, dev.id, true).await? > 0 {}
    }
    if all > 0 {
        queue::overtake(&mut tx, dev.id, kind, None, setting_id).await?;
    }
    Ok(Admit::Now(tx))
}

/// Apply a locked device's next entries in order; an entry that fails is put back (or given up)
/// and the next one goes on. Returns how many were looked at.
async fn apply_next(
    conn: &mut PgConnection,
    tenant: Uuid,
    device: Uuid,
    untried: bool,
) -> ApiResult<usize> {
    let entries = queue::next(conn, device, untried, BATCH).await?;
    for e in &entries {
        // A savepoint per entry, so one that can't be applied leaves the others alone.
        let mut sp = conn.begin().await?;
        match apply_entry(&mut sp, tenant, device, e).await {
            Ok(()) => sp.commit().await?,
            Err(err) => {
                sp.rollback().await?;
                let gave_up = queue::failed(conn, e.id, e.attempts, &err.to_string()).await?;
                tracing::warn!(device_id = %device, entry = e.id, kind = %e.kind, gave_up,
                    error = %err, "applying a queued report failed");
            }
        }
    }
    Ok(entries.len())
}

async fn apply_entry(
    conn: &mut PgConnection,
    tenant: Uuid,
    device: Uuid,
    e: &Entry,
) -> ApiResult<()> {
    fn read<T: serde::de::DeserializeOwned>(e: &Entry) -> ApiResult<T> {
        serde_json::from_value(e.payload.clone()).map_err(|err| ApiError::Internal(err.into()))
    }
    let kind = Kind::parse(&e.kind)
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("unknown kind {}", e.kind)))?;
    let mut setting_id = None;
    match kind {
        Kind::Inventory => {
            let mut r: InventoryReport = read(e)?;
            r.observed_at.get_or_insert(e.received_at);
            crate::apply_inventory(conn, tenant, device, &r).await?;
        }
        Kind::Report => {
            let r: ComplianceReport = read(e)?;
            crate::sync::apply_report(conn, tenant, device, &r, e.received_at, !e.overtaken)
                .await?;
        }
        Kind::Acks => {
            // From `mdm-broker`, which may not carry out what follows from a result. Each one
            // closes its own command, so a later one never replaces it: nothing to overtake.
            let r: AckRequest = read(e)?;
            let dev = DeviceIdentity {
                id: device,
                tenant_id: tenant,
                status: mdm_core::DeviceStatus::Active.as_str().into(),
            };
            let via = Some("mqtt");
            crate::sync::apply_acks(conn, &dev, &r.results, e.received_at, via).await?;
            queue::done(conn, e.id).await?;
            return Ok(());
        }
        Kind::ComplianceResults => {
            let r: ResultsRequest = read(e)?;
            crate::compliance::apply_results(conn, tenant, device, &r).await?;
            setting_id = Some(r.setting_id);
        }
    }
    queue::done(conn, e.id).await?;
    queue::overtake(conn, device, kind, Some(e.id), setting_id.as_deref()).await?;
    Ok(())
}

/// Work off one device of a tenant: up to [`BATCH`] of its entries in one transaction. `false`
/// when nothing is due or others are working on all of it.
pub async fn work_one(pool: &PgPool, tenant: Uuid) -> ApiResult<bool> {
    mdm_db::tenant_scope::scope(tenant, async {
        let mut tx = pool.begin().await?;
        let Some((device, status)) = queue::claim(&mut tx, tenant).await? else {
            return Ok(false);
        };
        if status == mdm_core::DeviceStatus::Retired.as_str() {
            let dropped = queue::drop_device(&mut tx, device).await?;
            tracing::info!(device_id = %device, dropped, "dropped a retired device's reports");
        } else {
            apply_next(&mut tx, tenant, device, false).await?;
        }
        tx.commit().await?;
        Ok(true)
    })
    .await
}

/// One pass over the tenants with entries due, one device each, so a long queue of one tenant
/// doesn't hold up the others. `None`: nothing is due; `Some(false)`: others are on it.
pub async fn round(pool: &PgPool) -> ApiResult<Option<bool>> {
    let tenants = queue::tenants_due(pool).await?;
    if tenants.is_empty() {
        return Ok(None);
    }
    let mut worked = false;
    for t in tenants {
        worked |= work_one(pool, t).await?;
    }
    Ok(Some(worked))
}

/// Start `workers` tasks that work off the queue, each with at most one connection at a time.
/// They run whatever `ingest.max_waiting` says, so turning the queue off empties it.
pub fn spawn(st: &AppState, workers: u32) {
    for n in 0..workers.max(1) {
        let st = st.clone();
        tokio::spawn(async move {
            let mut purged: Option<Instant> = None;
            loop {
                if n == 0 && purged.is_none_or(|t| t.elapsed() >= PURGE_EVERY) {
                    if let Err(e) = queue::purge(&st.pool).await {
                        tracing::warn!(error = %e, "deleting old failed reports failed");
                    }
                    purged = Some(Instant::now());
                }
                // Its own task, so a panic while applying an entry doesn't end the worker.
                let pool = st.pool.clone();
                let pause = match tokio::spawn(async move { round(&pool).await }).await {
                    Ok(Ok(Some(true))) => continue,
                    Ok(Ok(Some(false))) => PAUSE_BUSY,
                    Ok(Ok(None)) => PAUSE_IDLE,
                    Ok(Err(e)) => {
                        tracing::warn!(error = %e, "working off queued reports failed");
                        PAUSE_IDLE
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "the ingest worker stopped; starting it again");
                        PAUSE_IDLE
                    }
                };
                tokio::select! {
                    _ = tokio::time::sleep(pause) => {}
                    _ = st.ingest.wake.notified() => {}
                }
            }
        });
    }
}
