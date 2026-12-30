// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! App store requests and the unapproved catalogue devices may search (PLAN.md, "App lifecycle
//! and internal app store": full-screen store, unapproved apps; `mdm_core::store`).
//!
//! The catalogue is the feed packages staging already cached (`feed_packages`: apt, rpm and
//! F-Droid indexes, the Chocolatey and winget catalogues) of the feeds for the device's platform;
//! nothing here reaches a feed. Requests are one row each, decided once.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// One catalogue row for a device: a package and, when there is one, the device's latest request.
#[derive(Debug, Clone, FromRow)]
pub struct CatalogRow {
    pub feed_id: Uuid,
    pub feed_name: String,
    pub feed_kind: String,
    pub feed_url: String,
    pub package_id: String,
    pub name: Option<String>,
    pub version: Option<String>,
    pub publisher: Option<String>,
    pub description: Option<String>,
    pub app_id: Option<Uuid>,
    pub request_id: Option<Uuid>,
    pub request_state: Option<String>,
    pub requested_at: Option<DateTime<Utc>>,
    pub decided_at: Option<DateTime<Utc>>,
    pub note: Option<String>,
}

/// Packages of the enabled feeds of `kinds` matching `query` (every word in the id, name,
/// keywords or description; a near miss of the whole query when it has 3 or more characters),
/// best matches first; without a query, by name. With the total, for paging.
pub async fn catalog(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
    kinds: &[&str],
    query: &str,
    skip: i64,
    limit: i64,
) -> sqlx::Result<(i64, Vec<CatalogRow>)> {
    let kinds: Vec<String> = kinds.iter().map(|k| k.to_string()).collect();
    let feeds: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM app_feeds WHERE tenant_id = $1 AND enabled AND kind = ANY($2)",
    )
    .bind(tenant_id)
    .bind(&kinds)
    .fetch_all(pool)
    .await?;
    if feeds.is_empty() {
        return Ok((0, vec![]));
    }
    // With a query the lists' own search picks the page (it can use the trigram index); without
    // one the catalogue is listed by name.
    let (total, keys): (i64, Vec<(Uuid, String)>) = if query.trim().is_empty() {
        let total = sqlx::query_scalar(
            "SELECT count(*) FROM feed_packages WHERE tenant_id = $1 AND feed_id = ANY($2)",
        )
        .bind(tenant_id)
        .bind(&feeds)
        .fetch_one(pool)
        .await?;
        let keys = sqlx::query_as(
            "SELECT feed_id, package_id FROM feed_packages WHERE tenant_id = $1 AND feed_id = ANY($2)
              ORDER BY lower(coalesce(name, package_id)), package_id OFFSET $3 LIMIT $4",
        )
        .bind(tenant_id)
        .bind(&feeds)
        .bind(skip)
        .bind(limit)
        .fetch_all(pool)
        .await?;
        (total, keys)
    } else {
        let (total, rows) = crate::feed_packages::search_feeds(
            pool,
            tenant_id,
            Some(&feeds),
            query,
            None,
            skip,
            limit,
        )
        .await?;
        let keys = rows
            .into_iter()
            .map(|p| (p.feed_id, p.package_id))
            .collect();
        (total, keys)
    };
    let (feed_ids, package_ids): (Vec<Uuid>, Vec<String>) = keys.into_iter().unzip();
    let rows = sqlx::query_as(
        "SELECT p.feed_id, f.name AS feed_name, f.kind AS feed_kind, f.url AS feed_url, p.package_id, p.name, p.version, p.publisher,
                p.description, s.app_id, r.id AS request_id, r.state AS request_state,
                r.requested_at, r.decided_at, r.note
           FROM UNNEST($3::uuid[], $4::text[]) WITH ORDINALITY k(f, id, n)
           JOIN feed_packages p ON p.tenant_id = $1 AND p.feed_id = k.f AND p.package_id = k.id
           JOIN app_feeds f ON f.tenant_id = p.tenant_id AND f.id = p.feed_id
           LEFT JOIN app_sources s ON s.tenant_id = p.tenant_id AND s.feed_id = p.feed_id
                                  AND lower(s.package_id) = lower(p.package_id) AND s.untracked_at IS NULL AND s.variant = ''
           LEFT JOIN LATERAL (
             SELECT id, state, requested_at, decided_at, note FROM store_requests r
              WHERE r.tenant_id = p.tenant_id AND r.device_id = $2 AND r.feed_id = p.feed_id
                AND lower(r.package_id) = lower(p.package_id)
              ORDER BY requested_at DESC LIMIT 1) r ON true
          ORDER BY k.n",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(&feed_ids)
    .bind(&package_ids)
    .fetch_all(pool)
    .await?;
    Ok((total, rows))
}

/// How the apps `ids` are described to people, before any cleaning: their own description, else
/// the one borrowed for them, and the website their feed's list gives.
pub async fn app_details(
    pool: &PgPool,
    tenant_id: Uuid,
    ids: &[Uuid],
) -> sqlx::Result<Vec<AppText>> {
    sqlx::query_as(
        "SELECT a.id, NULLIF(a.name, a.identifier) AS name, a.publisher, a.category,
                coalesce(NULLIF(btrim(a.description), ''), a.borrowed_description) AS description,
                (SELECT p.homepage FROM app_sources s
                   JOIN feed_packages p ON p.tenant_id = s.tenant_id AND p.feed_id = s.feed_id
                                       AND p.package_id = s.package_id
                  WHERE s.tenant_id = a.tenant_id AND s.app_id = a.id
                    AND p.homepage LIKE 'https://%' LIMIT 1) AS website
           FROM apps a WHERE a.tenant_id = $1 AND a.id = ANY($2) ORDER BY a.id",
    )
    .bind(tenant_id)
    .bind(ids)
    .fetch_all(pool)
    .await
}

#[derive(Debug, Clone, FromRow)]
pub struct AppText {
    pub id: Uuid,
    pub name: Option<String>,
    pub publisher: Option<String>,
    pub category: Option<String>,
    pub description: Option<String>,
    pub website: Option<String>,
}

/// A feed package as the catalogue holds it: (name, feed kind), or None when there is no such
/// package on an enabled feed.
pub async fn package(
    pool: &PgPool,
    tenant_id: Uuid,
    feed_id: Uuid,
    package_id: &str,
) -> sqlx::Result<Option<(String, String, String)>> {
    sqlx::query_as(
        "SELECT p.package_id, coalesce(p.name, p.package_id), f.kind FROM feed_packages p
           JOIN app_feeds f ON f.tenant_id = p.tenant_id AND f.id = p.feed_id
          WHERE p.tenant_id = $1 AND p.feed_id = $2 AND p.package_id = mdm_feed_package_named($1, $2, $3) AND f.enabled",
    )
    .bind(tenant_id)
    .bind(feed_id)
    .bind(package_id)
    .fetch_optional(pool)
    .await
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Request {
    pub id: Uuid,
    pub device_id: Uuid,
    pub hostname: Option<String>,
    pub feed_id: Uuid,
    pub feed_name: Option<String>,
    pub package_id: String,
    pub name: String,
    pub reason: Option<String>,
    pub user_name: Option<String>,
    pub state: String,
    pub requested_at: DateTime<Utc>,
    pub decided_at: Option<DateTime<Utc>>,
    pub decided_by: Option<String>,
    pub note: Option<String>,
    pub app_id: Option<Uuid>,
    /// The package's category in the feed's offline catalogue (`feed_packages.category`);
    /// `None` when the catalogue has no copy or no category.
    pub category: Option<String>,
}

const REQUEST_COLS: &str = "r.id, r.device_id, d.hostname, r.feed_id, f.name AS feed_name,
    r.package_id, r.name, r.reason, r.user_name, r.state, r.requested_at, r.decided_at,
    r.decided_by, r.note, r.app_id,
    (SELECT NULLIF(p.category, '') FROM feed_packages p WHERE p.tenant_id = r.tenant_id
       AND p.feed_id = r.feed_id AND p.package_id = mdm_feed_package_named(r.tenant_id, r.feed_id, r.package_id)) AS category";

pub struct NewRequest<'a> {
    pub device_id: Uuid,
    pub feed_id: Uuid,
    pub package_id: &'a str,
    pub name: &'a str,
    pub reason: Option<&'a str>,
    pub user_name: Option<&'a str>,
}

/// Record a request, or return the open one for the same device and package (`false`: not new).
pub async fn insert(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    r: &NewRequest<'_>,
) -> sqlx::Result<(Request, bool)> {
    let id = Uuid::new_v4();
    let inserted = sqlx::query(
        "INSERT INTO store_requests (id, tenant_id, device_id, feed_id, package_id, name, reason, user_name)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (tenant_id, device_id, feed_id, lower(package_id)) WHERE state = 'pending' DO NOTHING",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(r.device_id)
    .bind(r.feed_id)
    .bind(r.package_id)
    .bind(r.name)
    .bind(r.reason)
    .bind(r.user_name)
    .execute(&mut *conn)
    .await?
    .rows_affected()
        == 1;
    let row = sqlx::query_as(&format!(
        "SELECT {REQUEST_COLS} FROM store_requests r
           LEFT JOIN devices d ON d.id = r.device_id
           LEFT JOIN app_feeds f ON f.tenant_id = r.tenant_id AND f.id = r.feed_id
          WHERE r.tenant_id = $1 AND r.device_id = $2 AND r.feed_id = $3
            AND lower(r.package_id) = lower($4)
          ORDER BY r.requested_at DESC LIMIT 1"
    ))
    .bind(tenant_id)
    .bind(r.device_id)
    .bind(r.feed_id)
    .bind(r.package_id)
    .fetch_one(&mut *conn)
    .await?;
    Ok((row, inserted))
}

/// Pending requests of a device (a cap against floods).
pub async fn pending_count(pool: &PgPool, tenant_id: Uuid, device_id: Uuid) -> sqlx::Result<i64> {
    sqlx::query_scalar(
        "SELECT count(*) FROM store_requests WHERE tenant_id = $1 AND device_id = $2 AND state = 'pending'",
    )
    .bind(tenant_id)
    .bind(device_id)
    .fetch_one(pool)
    .await
}

/// Requests, newest first; `state` limits them to one state.
pub async fn list(
    pool: &PgPool,
    tenant_id: Uuid,
    state: Option<&str>,
    device_id: Option<Uuid>,
    groups: Option<&[Uuid]>,
    limit: i64,
) -> sqlx::Result<Vec<Request>> {
    sqlx::query_as(&format!(
        "SELECT {REQUEST_COLS} FROM store_requests r
           LEFT JOIN devices d ON d.id = r.device_id
           LEFT JOIN app_feeds f ON f.tenant_id = r.tenant_id AND f.id = r.feed_id
          WHERE r.tenant_id = $1 AND ($2::text IS NULL OR r.state = $2)
            AND ($3::uuid IS NULL OR r.device_id = $3)
            AND ($5::uuid[] IS NULL OR d.device_group_id = ANY($5))
          ORDER BY r.requested_at DESC LIMIT $4"
    ))
    .bind(tenant_id)
    .bind(state)
    .bind(device_id)
    .bind(limit)
    .bind(groups)
    .fetch_all(pool)
    .await
}

pub async fn get(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<Request>> {
    sqlx::query_as(&format!(
        "SELECT {REQUEST_COLS} FROM store_requests r
           LEFT JOIN devices d ON d.id = r.device_id
           LEFT JOIN app_feeds f ON f.tenant_id = r.tenant_id AND f.id = r.feed_id
          WHERE r.tenant_id = $1 AND r.id = $2 FOR UPDATE OF r"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(conn)
    .await
}

/// Decide a pending request. Every other pending request for the same package (other devices)
/// gets the same decision, so an admin decides each app once. Returns the ids decided.
pub async fn decide(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    state: &str,
    by: &str,
    note: Option<&str>,
    app_id: Option<Uuid>,
) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar(
        "UPDATE store_requests r SET state = $3, decided_at = now(), decided_by = $4, note = $5, app_id = $6
          FROM store_requests o
         WHERE o.tenant_id = $1 AND o.id = $2
           AND r.tenant_id = o.tenant_id AND r.feed_id = o.feed_id
           AND lower(r.package_id) = lower(o.package_id) AND r.state = 'pending'
         RETURNING r.id",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(state)
    .bind(by)
    .bind(note)
    .bind(app_id)
    .fetch_all(conn)
    .await
}

/// Whether an `mdm.agent_ui@1` setting in a policy assigned to the device's group lets the store
/// list unapproved apps. The agent applies the merged policy itself; this is the server's own
/// check that some admin turned it on for the device (the envelopes' payloads are the signed
/// policy versions).
pub async fn unapproved_allowed(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<bool> {
    let envelopes: Vec<serde_json::Value> = sqlx::query_scalar(&format!(
        "SELECT v.envelope FROM devices d
           JOIN group_policy_assignments a ON a.tenant_id = d.tenant_id AND (a.group_id = d.device_group_id
                OR a.group_id IN (SELECT x.group_id FROM ({}) x WHERE x.device_id = $2))
           JOIN policy_versions v ON v.tenant_id = a.tenant_id AND v.policy_id = a.policy_id AND v.version = a.version
          WHERE d.tenant_id = $1 AND d.id = $2",
        crate::user_groups::device_groups_sql()
    ))
    .bind(tenant_id)
    .bind(device_id)
    .fetch_all(pool)
    .await?;
    Ok(envelopes.iter().any(|e| {
        serde_json::from_value::<mdm_core::envelope::Envelope>(e.clone())
            .ok()
            .and_then(|env| env.payload_bytes().ok())
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .is_some_and(|p| {
                p["settings"].as_array().into_iter().flatten().any(|s| {
                    s["type"]
                        .as_str()
                        .is_some_and(|t| t.starts_with("mdm.agent_ui@"))
                        && s["value"]["store_show_unapproved"] == true
                })
            })
    }))
}
