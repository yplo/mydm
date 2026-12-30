// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Listening ports across the fleet (docs/design/listening-ports.md): `device_ports` follows the
//! inventory section `listening_ports`, `port_observations` holds the incoming connections
//! devices counted. A device without the section doesn't report ports; it is never counted as
//! having none.

use chrono::{DateTime, NaiveDate, Utc};
use mdm_core::ports::{Observation, Port, Ports, MAX_NETWORKS};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// Makes `device_ports` match a new section. `first`: the device never reported ports before, so
/// what it lists now is its baseline and none of it is new.
pub async fn sync(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    new: &Ports,
    first: bool,
    at: DateTime<Utc>,
) -> sqlx::Result<()> {
    let mut keys = vec![];
    for p in &new.ports {
        let key = p.key();
        sqlx::query(
            "INSERT INTO device_ports AS o
                (tenant_id, device_id, port_key, protocol, port, dynamic, addresses, program, path,
                 service, state, exception, first_seen, baseline)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
             ON CONFLICT (device_id, port_key) DO UPDATE
                SET addresses = EXCLUDED.addresses, program = EXCLUDED.program,
                    path = coalesce(EXCLUDED.path, o.path), service = EXCLUDED.service, state = EXCLUDED.state,
                    exception = EXCLUDED.exception, gone_at = NULL,
                    -- The same name from another file is another program: it is new again.
                    reviewed_at = CASE WHEN coalesce(o.path = EXCLUDED.path, true) THEN o.reviewed_at END,
                    reviewed_by = CASE WHEN coalesce(o.path = EXCLUDED.path, true) THEN o.reviewed_by END,
                    baseline = o.baseline AND coalesce(o.path = EXCLUDED.path, true),
                    first_seen = CASE WHEN coalesce(o.path = EXCLUDED.path, true)
                                      THEN o.first_seen ELSE EXCLUDED.first_seen END",
        )
        .bind(tenant_id)
        .bind(device_id)
        .bind(&key)
        .bind(&p.protocol)
        .bind(i32::from(p.port))
        .bind(p.dynamic)
        .bind(&p.addresses)
        .bind(&p.program)
        .bind(&p.path)
        .bind(&p.service)
        .bind(&p.state)
        .bind(&p.exception)
        .bind(at)
        .bind(first)
        .execute(&mut *conn)
        .await?;
        keys.push(key);
    }
    // A list cut short doesn't say that the rest is gone.
    if !new.truncated {
        sqlx::query(
            "UPDATE device_ports SET gone_at = $3
              WHERE device_id = $1 AND gone_at IS NULL AND NOT port_key = ANY($2)",
        )
        .bind(device_id)
        .bind(&keys)
        .bind(at)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// Stores a day's totals; a line sent again replaces the older one, and totals never go down.
pub async fn observe(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    items: &[Observation],
    now: DateTime<Utc>,
) -> sqlx::Result<usize> {
    let mut n = 0;
    for o in items {
        let key = Port {
            protocol: o.protocol.clone(),
            port: o.port,
            dynamic: o.dynamic,
            program: o.program.clone(),
            service: o.service.clone(),
            ..Default::default()
        }
        .key();
        let networks: Vec<&String> = o.networks.iter().take(MAX_NETWORKS).collect();
        let r = sqlx::query(
            "INSERT INTO port_observations AS p
                (tenant_id, device_id, day, port_key, protocol, port, program, path, service,
                 connections, blocked, networks, last_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
             ON CONFLICT (device_id, day, port_key) DO UPDATE
                SET connections = greatest(p.connections, EXCLUDED.connections),
                    blocked = greatest(p.blocked, EXCLUDED.blocked),
                    path = coalesce(EXCLUDED.path, p.path), networks = EXCLUDED.networks,
                    last_at = greatest(p.last_at, EXCLUDED.last_at), received_at = now()",
        )
        .bind(tenant_id)
        .bind(device_id)
        .bind(o.day)
        .bind(key)
        .bind(&o.protocol)
        .bind(i32::from(o.port))
        .bind(&o.program)
        .bind(&o.path)
        .bind(&o.service)
        .bind(i64::try_from(o.connections).unwrap_or(i64::MAX))
        .bind(i64::try_from(o.blocked).unwrap_or(i64::MAX))
        .bind(networks)
        .bind(o.last_at.min(now))
        .execute(&mut *conn)
        .await?;
        n += r.rows_affected() as usize;
    }
    Ok(n)
}

#[derive(Debug, Clone, Default)]
pub struct Filter<'a> {
    /// Device groups the caller may see; `None` = all.
    pub scope: Option<&'a [Uuid]>,
    pub group: Option<Uuid>,
    pub platform: Option<&'a str>,
    /// Part of a program, service or path, or a port number.
    pub q: Option<&'a str>,
    /// `new`, `open`, `closed` or `exception`.
    pub state: Option<&'a str>,
}

/// A port nobody has looked at since it appeared.
const NEW: &str = "(NOT p.baseline AND p.reviewed_at IS NULL AND p.exception IS NULL)";

/// One port and program with how many devices listen there.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct PortRow {
    pub platform: String,
    pub protocol: String,
    pub port: i32,
    pub dynamic: bool,
    pub program: Option<String>,
    pub service: Option<String>,
    pub path: Option<String>,
    pub devices: i64,
    /// Devices where it appeared after the first report and nobody has looked at it yet.
    pub new_devices: i64,
    pub closed: i64,
    /// Devices where an exception covers it.
    pub excepted: i64,
    pub first_seen: DateTime<Utc>,
    #[serde(skip)]
    pub total: i64,
}

/// The ports of the fleet: new ones first, then the most common.
pub async fn list(
    pool: &PgPool,
    tenant_id: Uuid,
    f: &Filter<'_>,
    limit: i64,
    offset: i64,
) -> sqlx::Result<Vec<PortRow>> {
    sqlx::query_as(&format!(
        "SELECT d.platform, p.protocol, p.port, p.dynamic, max(p.program) AS program, p.service,
                max(p.path) AS path, count(*) AS devices,
                count(*) FILTER (WHERE {NEW}) AS new_devices,
                count(*) FILTER (WHERE p.state = 'closed') AS closed,
                count(*) FILTER (WHERE p.exception IS NOT NULL) AS excepted,
                max(p.first_seen) AS first_seen, count(*) OVER () AS total
           FROM device_ports p JOIN devices d ON d.id = p.device_id
          WHERE p.tenant_id = $1 AND p.gone_at IS NULL AND d.status <> 'retired'
            AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
            AND ($3::uuid IS NULL OR d.device_group_id = $3)
            AND ($4::text IS NULL OR d.platform = $4)
            AND ($5::text IS NULL OR p.program ILIKE '%' || $5 || '%' OR p.service ILIKE '%' || $5 || '%'
                 OR p.path ILIKE '%' || $5 || '%' OR p.port::text = $5)
            AND ($6::text IS NULL
                 OR ($6 = 'new' AND {NEW}) OR ($6 = 'closed' AND p.state = 'closed')
                 OR ($6 = 'open' AND p.state IS DISTINCT FROM 'closed')
                 OR ($6 = 'exception' AND p.exception IS NOT NULL))
          GROUP BY d.platform, p.port_key, p.protocol, p.port, p.dynamic, p.service
          ORDER BY (count(*) FILTER (WHERE {NEW}) > 0) DESC, devices DESC, p.port, p.protocol, p.port_key, d.platform
          LIMIT $7 OFFSET $8"
    ))
    .bind(tenant_id)
    .bind(f.scope)
    .bind(f.group)
    .bind(f.platform)
    .bind(f.q)
    .bind(f.state)
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await
}

/// Devices per group: how many report ports, and what they do about them.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct GroupRow {
    /// `None`: devices in no group.
    pub device_group_id: Option<Uuid>,
    pub name: Option<String>,
    /// Windows, Linux and FreeBSD devices; phones can't report ports.
    pub devices: i64,
    pub reporting: i64,
    pub training: i64,
    pub enforcing: i64,
    /// Devices that can't record or close ports as told.
    pub problems: i64,
    pub new_ports: i64,
    /// The device that began training last, so a group is done when this one is.
    pub training_since: Option<DateTime<Utc>>,
}

pub async fn groups(
    pool: &PgPool,
    tenant_id: Uuid,
    scope: Option<&[Uuid]>,
) -> sqlx::Result<Vec<GroupRow>> {
    sqlx::query_as(&format!(
        "SELECT d.device_group_id, max(g.name) AS name, count(*) AS devices,
                count(i.data) AS reporting,
                count(*) FILTER (WHERE i.data->>'mode' = 'train' AND i.data->>'problem' IS NULL) AS training,
                count(*) FILTER (WHERE i.data->>'mode' = 'enforce' AND i.data->>'problem' IS NULL) AS enforcing,
                count(*) FILTER (WHERE i.data->>'problem' IS NOT NULL) AS problems,
                coalesce(sum((SELECT count(*) FROM device_ports p
                               WHERE p.device_id = d.id AND p.gone_at IS NULL AND {NEW})), 0)::bigint AS new_ports,
                max((i.data->>'training_since')::timestamptz) AS training_since
           FROM devices d
           LEFT JOIN device_groups g ON g.id = d.device_group_id
           LEFT JOIN device_inventory i ON i.device_id = d.id AND i.section = 'listening_ports'
          WHERE d.tenant_id = $1 AND d.status <> 'retired' AND d.platform <> 'android'
            AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
          GROUP BY d.device_group_id ORDER BY max(g.name) NULLS LAST"
    ))
    .bind(tenant_id)
    .bind(scope)
    .fetch_all(pool)
    .await
}

/// One port on one device.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct DevicePort {
    pub device_id: Uuid,
    pub hostname: Option<String>,
    pub protocol: String,
    pub port: i32,
    pub dynamic: bool,
    pub addresses: Vec<String>,
    pub program: Option<String>,
    pub path: Option<String>,
    pub service: Option<String>,
    pub state: Option<String>,
    pub exception: Option<String>,
    pub first_seen: DateTime<Utc>,
    pub is_new: bool,
    pub connections: i64,
    pub blocked: i64,
    pub networks: Vec<String>,
    pub last_at: Option<DateTime<Utc>>,
}

/// One port as `list` groups it, to find its devices or mark it as known.
#[derive(Debug, Clone)]
pub struct Which<'a> {
    pub platform: &'a str,
    pub protocol: &'a str,
    pub port: i32,
    pub program: Option<&'a str>,
    pub service: Option<&'a str>,
}

/// The ports of one device, or the devices with one port, with the use counted since `since`.
pub async fn on_devices(
    pool: &PgPool,
    tenant_id: Uuid,
    scope: Option<&[Uuid]>,
    device: Option<Uuid>,
    which: Option<&Which<'_>>,
    since: NaiveDate,
) -> sqlx::Result<Vec<DevicePort>> {
    sqlx::query_as(&format!(
        "SELECT p.device_id, d.hostname, p.protocol, p.port, p.dynamic, p.addresses, p.program,
                p.path, p.service, p.state, p.exception, p.first_seen, {NEW} AS is_new,
                coalesce(o.connections, 0) AS connections, coalesce(o.blocked, 0) AS blocked,
                coalesce(o.networks, '{{}}') AS networks, o.last_at
           FROM device_ports p JOIN devices d ON d.id = p.device_id
           LEFT JOIN LATERAL (
                SELECT sum(x.connections)::bigint AS connections, sum(x.blocked)::bigint AS blocked,
                       max(x.last_at) AS last_at,
                       (SELECT array_agg(DISTINCT n) FROM port_observations y, unnest(y.networks) n
                         WHERE y.device_id = p.device_id AND y.port_key = p.port_key AND y.day >= $7) AS networks
                  FROM port_observations x
                 WHERE x.device_id = p.device_id AND x.port_key = p.port_key AND x.day >= $7) o ON true
          WHERE p.tenant_id = $1 AND p.gone_at IS NULL AND d.status <> 'retired'
            AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
            AND ($3::uuid IS NULL OR p.device_id = $3)
            AND ($4::text IS NULL OR (d.platform = $4 AND p.protocol = $5 AND p.port = $6
                 AND p.service IS NOT DISTINCT FROM $8 AND ($8::text IS NOT NULL OR p.program IS NOT DISTINCT FROM $9)))
          ORDER BY is_new DESC, d.hostname, p.dynamic, p.port, p.protocol, p.port_key LIMIT 1000"
    ))
    .bind(tenant_id)
    .bind(scope)
    .bind(device)
    .bind(which.map(|w| w.platform))
    .bind(which.map(|w| w.protocol))
    .bind(which.map(|w| w.port))
    .bind(since)
    .bind(which.and_then(|w| w.service))
    .bind(which.and_then(|w| w.program))
    .fetch_all(pool)
    .await
}

/// An admin has looked at a port: it is no longer new on the devices that have it now.
pub async fn review(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    scope: Option<&[Uuid]>,
    w: &Which<'_>,
    actor: &str,
) -> sqlx::Result<u64> {
    let r = sqlx::query(&format!(
        "UPDATE device_ports p SET reviewed_at = now(), reviewed_by = $8
           FROM devices d
          WHERE d.id = p.device_id AND p.tenant_id = $1 AND p.gone_at IS NULL AND {NEW}
            AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
            AND d.platform = $3 AND p.protocol = $4 AND p.port = $5
            AND p.service IS NOT DISTINCT FROM $6 AND ($6::text IS NOT NULL OR p.program IS NOT DISTINCT FROM $7)"
    ))
    .bind(tenant_id)
    .bind(scope)
    .bind(w.platform)
    .bind(w.protocol)
    .bind(w.port)
    .bind(w.service)
    .bind(w.program)
    .bind(actor)
    .execute(conn)
    .await?;
    Ok(r.rows_affected())
}

/// What a group's devices recorded for one port and program: what an exception is proposed from.
#[derive(Debug, Clone, FromRow)]
pub struct UsedRow {
    pub platform: String,
    pub protocol: String,
    pub port: i32,
    pub program: Option<String>,
    pub path: Option<String>,
    pub service: Option<String>,
    pub devices: i64,
    /// Of them, devices where an exception covers it already.
    pub excepted: i64,
    pub connections: i64,
    pub blocked: i64,
    pub networks: Vec<String>,
    pub first_day: NaiveDate,
    pub last_at: DateTime<Utc>,
}

pub async fn used(
    pool: &PgPool,
    tenant_id: Uuid,
    scope: Option<&[Uuid]>,
    group: Option<Uuid>,
    since: NaiveDate,
) -> sqlx::Result<Vec<UsedRow>> {
    sqlx::query_as(
        "WITH o AS (
            SELECT d.platform, x.*, p.exception
              FROM port_observations x JOIN devices d ON d.id = x.device_id
              LEFT JOIN device_ports p ON p.device_id = x.device_id AND p.port_key = x.port_key
                                      AND p.gone_at IS NULL
             WHERE x.tenant_id = $1 AND x.day >= $4 AND d.status <> 'retired'
               AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))
               AND ($3::uuid IS NULL OR d.device_group_id = $3)
         )
         SELECT platform, protocol, port, max(program) AS program, max(path) AS path, service,
                count(DISTINCT device_id) AS devices,
                count(DISTINCT device_id) FILTER (WHERE exception IS NOT NULL) AS excepted,
                sum(connections)::bigint AS connections, sum(blocked)::bigint AS blocked,
                coalesce((SELECT array_agg(DISTINCT n) FROM o y, unnest(y.networks) n
                  WHERE y.platform = o.platform AND y.port_key = o.port_key), '{}') AS networks,
                min(day) AS first_day, max(last_at) AS last_at
           FROM o GROUP BY platform, port_key, protocol, port, service
          ORDER BY devices DESC, connections DESC, port, protocol, port_key LIMIT 1000",
    )
    .bind(tenant_id)
    .bind(scope)
    .bind(group)
    .bind(since)
    .fetch_all(pool)
    .await
}
