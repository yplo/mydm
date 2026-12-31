// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Built-in WSUS endpoint: Windows Update clients and their reports (PLAN.md, "Distribution
//! through the WSUS channel"; build plan phase 14). Approvals live in policies, not here.

use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

/// The enrolled device a Windows Update client belongs to.
#[derive(Debug, Clone, FromRow)]
pub struct ClientDevice {
    pub tenant_id: Uuid,
    pub device_id: Uuid,
    /// The device's group, or for a device without one the group kept for those
    /// (`root_policy::policy_group`): the group whose policies and approvals it gets.
    pub device_group_id: Option<Uuid>,
}

/// Find the active Windows device whose agent reported this Windows Update client ID
/// (`windows_update_client_id` in the `os` inventory section). Older agents don't report it:
/// their PCs get nothing from the endpoint and keep using the agent path. So does a client whose
/// ID devices of two tenants report: the ID is all that names the client, so one of them could
/// otherwise put its approvals on the other's PC.
pub async fn device_for_client(
    pool: &PgPool,
    client_id: &str,
) -> sqlx::Result<Option<ClientDevice>> {
    sqlx::query_as(
        "SELECT d.tenant_id, d.id AS device_id,
                COALESCE(d.device_group_id,
                         (SELECT r.ungrouped_group_id FROM root_policies r
                            JOIN device_groups g ON g.id = r.ungrouped_group_id AND g.deleted_at IS NULL
                           WHERE r.tenant_id = d.tenant_id)) AS device_group_id
           FROM device_inventory i JOIN devices d ON d.id = i.device_id
          WHERE i.section = 'os' AND lower(i.data ->> 'windows_update_client_id') = lower($1)
            AND d.platform = 'windows' AND d.status = 'active'
          ORDER BY i.updated_at DESC",
    )
    .bind(client_id)
    .fetch_all(pool)
    .await
    .map(one_tenants)
}

/// The newest report, unless the devices that sent them belong to several tenants.
fn one_tenants(found: Vec<ClientDevice>) -> Option<ClientDevice> {
    let first = found.first()?;
    if found.iter().any(|d| d.tenant_id != first.tenant_id) {
        return None;
    }
    found.into_iter().next()
}

pub struct Registration<'a> {
    pub client_id: &'a str,
    pub dns_name: Option<&'a str>,
    pub os_build: Option<&'a str>,
    pub client_version: Option<&'a str>,
}

pub async fn register(
    pool: &PgPool,
    dev: &ClientDevice,
    r: &Registration<'_>,
    now: DateTime<Utc>,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO wsus_clients (client_id, tenant_id, device_id, dns_name, os_build, client_version, registered_at)
         VALUES (lower($1), $2, $3, $4, $5, $6, $7)
         ON CONFLICT (client_id) DO UPDATE SET tenant_id = EXCLUDED.tenant_id, device_id = EXCLUDED.device_id,
             dns_name = EXCLUDED.dns_name, os_build = EXCLUDED.os_build,
             client_version = EXCLUDED.client_version, registered_at = EXCLUDED.registered_at",
    )
    .bind(r.client_id)
    .bind(dev.tenant_id)
    .bind(dev.device_id)
    .bind(r.dns_name)
    .bind(r.os_build)
    .bind(r.client_version)
    .bind(now)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn touch_sync(pool: &PgPool, dev: &ClientDevice, client_id: &str) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO wsus_clients (client_id, tenant_id, device_id, last_sync_at) VALUES (lower($1), $2, $3, now())
         ON CONFLICT (client_id) DO UPDATE SET tenant_id = EXCLUDED.tenant_id,
             device_id = EXCLUDED.device_id, last_sync_at = now()",
    )
    .bind(client_id)
    .bind(dev.tenant_id)
    .bind(dev.device_id)
    .execute(pool)
    .await?;
    Ok(())
}

pub struct Event<'a> {
    pub event_id: i32,
    pub update_id: Option<&'a str>,
    pub hresult: i64,
    pub at_target: Option<&'a str>,
}

/// Store reported events (insert-only) and note the report time.
pub async fn add_events(
    pool: &PgPool,
    dev: &ClientDevice,
    client_id: &str,
    events: &[Event<'_>],
) -> sqlx::Result<()> {
    let mut tx = pool.begin().await?;
    for e in events {
        sqlx::query(
            "INSERT INTO wsus_events (tenant_id, device_id, client_id, event_id, update_id, hresult, at_target)
             VALUES ($1, $2, lower($3), $4, $5, $6, $7)",
        )
        .bind(dev.tenant_id)
        .bind(dev.device_id)
        .bind(client_id)
        .bind(e.event_id)
        .bind(e.update_id)
        .bind(e.hresult)
        .bind(e.at_target)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query("UPDATE wsus_clients SET last_report_at = now() WHERE client_id = lower($1)")
        .bind(client_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

/// A device's Windows Update client and its latest events, for the console.
#[derive(Debug, Clone, FromRow, serde::Serialize)]
pub struct ClientRow {
    pub client_id: String,
    pub dns_name: Option<String>,
    pub os_build: Option<String>,
    pub client_version: Option<String>,
    pub registered_at: Option<DateTime<Utc>>,
    pub last_sync_at: Option<DateTime<Utc>>,
    pub last_report_at: Option<DateTime<Utc>>,
}

pub async fn clients(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<Vec<ClientRow>> {
    sqlx::query_as(
        "SELECT client_id, dns_name, os_build, client_version, registered_at, last_sync_at, last_report_at
           FROM wsus_clients WHERE tenant_id = $1 AND device_id = $2 ORDER BY last_sync_at DESC NULLS LAST",
    )
    .bind(tenant_id)
    .bind(device_id)
    .fetch_all(pool)
    .await
}

#[derive(Debug, Clone, FromRow, serde::Serialize)]
pub struct EventRow {
    pub event_id: i32,
    pub update_id: Option<String>,
    pub hresult: i64,
    pub at_target: Option<String>,
    pub received_at: DateTime<Utc>,
}

pub async fn events(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
    limit: i64,
) -> sqlx::Result<Vec<EventRow>> {
    sqlx::query_as(
        "SELECT event_id, update_id, hresult, at_target, received_at FROM wsus_events
          WHERE tenant_id = $1 AND device_id = $2 ORDER BY id DESC LIMIT $3",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(limit)
    .fetch_all(pool)
    .await
}
