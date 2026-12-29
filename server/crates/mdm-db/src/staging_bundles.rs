// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Rows of the staging bundles, server side (docs/design/network-edge-and-staging-sites.md,
//! "Remote staging: design (phase 2)", step c): what a **work** bundle carries to a remote staging
//! machine, and how a **results** bundle from it is taken in, table by table.
//!
//! The server owns every input row; staging owns the rows it produces and the result columns of
//! shared tables. [`work_rows`] reads the inputs ([`WORK`]): the tables staging reads today, minus
//! everything about devices (driver lookups go out as hardware IDs only, filled from the fleet
//! first) and minus server secrets. [`import_results`] writes only what staging owns, with the
//! same guards staging's own code uses, so a results bundle can never overturn a server decision
//! (an approval, a rejection, a retirement, a halt an admin cleared). Rows for something the
//! server deleted meanwhile are dropped; tables and columns it doesn't know are ignored (rule 1).
//! Every row is written under the caller's tenant whatever the row says.

use crate::{audit, drivers};
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{json, Map, Value};
use sqlx::{PgConnection, PgPool};
use std::collections::{BTreeMap, HashSet};
use uuid::Uuid;

/// An input table of the work bundle: which rows go, and which columns stay home.
pub struct WorkTable {
    pub name: &'static str,
    /// Extra `WHERE` condition on the table's rows (`x` is the row).
    pub filter: &'static str,
    /// Columns never sent (admin names, server-only secrets).
    pub drop: &'static [&'static str],
}

/// What a work bundle carries (the design's "Work" row). Not sent: devices, their inventory,
/// groups and policies (staging gets hardware IDs only), and settings sealed under the KEK.
pub const WORK: &[WorkTable] = &[
    WorkTable {
        name: "server_settings",
        filter: "x.secret_sealed IS NULL",
        drop: &["updated_by"],
    },
    WorkTable {
        name: "staging_secrets",
        filter: "true",
        drop: &[],
    },
    WorkTable {
        name: "app_feeds",
        filter: "true",
        // The order of feeds is only for choices on the server.
        drop: &["created_by", "position"],
    },
    WorkTable {
        name: "apps",
        filter: "true",
        // The server finds these itself.
        drop: &["created_by", "borrowed_description", "borrowed_from"],
    },
    WorkTable {
        name: "app_sources",
        filter: "true",
        drop: &["created_by"],
    },
    WorkTable {
        name: "app_upstream_versions",
        filter: "true",
        drop: &["approved_by"],
    },
    WorkTable {
        name: "package_blocklist",
        filter: "true",
        drop: &["created_by"],
    },
    WorkTable {
        name: "feed_lookups",
        filter: "x.finished_at IS NULL",
        drop: &["requested_by"],
    },
    WorkTable {
        name: "feed_indexes",
        filter: "true",
        drop: &[],
    },
    WorkTable {
        name: "driver_lookups",
        filter: "true",
        drop: &[],
    },
    WorkTable {
        name: "driver_updates",
        filter: "true",
        drop: &[],
    },
    WorkTable {
        name: "firmware_lookups",
        filter: "true",
        drop: &[],
    },
    WorkTable {
        name: "firmware_releases",
        filter: "true",
        drop: &[],
    },
    WorkTable {
        name: "update_approvals",
        // One approval per driver: without their groups two would be the same row on staging. An
        // uninstall only stands for the driver when nothing else approves it.
        filter: "x.item_kind IN ('driver', 'firmware') AND x.revoked_at IS NULL AND NOT EXISTS (
            SELECT 1 FROM update_approvals o WHERE o.tenant_id = x.tenant_id
               AND o.item_kind = x.item_kind AND o.item_id = x.item_id AND o.revoked_at IS NULL
               AND (o.action = 'uninstall', o.id) < (x.action = 'uninstall', x.id))",
        // Staging only needs to know a driver is approved, not for which group.
        drop: &["approved_by", "revoked_by", "group_id"],
    },
    WorkTable {
        name: "package_scan_requests",
        filter: "true",
        drop: &["requested_by"],
    },
];

/// Statuses of an upstream version nobody has decided yet: staging may still convert it, note a
/// review, withdraw or reject it (the guard of `app_updates::withdraw_feed`, `scans::reject_detected`).
const UNDECIDED: &str = "('quarantined', 'ready', 'needs_review')";

/// Results tables in the order they are taken (parents before children).
pub const RESULTS: &[&str] = &[
    "content_blobs",
    "apps",
    "app_sources",
    "app_upstream_versions",
    "feed_indexes",
    "feed_packages",
    // The hardware driver packages declare (docs/design/driver-updates-on-every-platform.md),
    // after feed_packages: read with the same feed's index.
    "driver_package_hardware",
    // Product codes and makers of the winget index, read with feed_packages too.
    "feed_package_ids",
    "feed_lookups",
    "driver_lookups",
    "driver_updates",
    "driver_catalog_status",
    "firmware_releases",
    "firmware_catalog_status",
    "package_scans",
    "audit_log",
];

/// How a results bundle was taken in: rows written and dropped per table, tables ignored.
#[derive(Debug, Default, Clone, Serialize)]
pub struct ImportSummary {
    pub taken: BTreeMap<String, u64>,
    pub dropped: BTreeMap<String, u64>,
    pub ignored: Vec<String>,
}

impl ImportSummary {
    fn add(&mut self, table: &str, rows: usize, taken: u64) {
        *self.taken.entry(table.into()).or_default() += taken;
        let dropped = (rows as u64).saturating_sub(taken);
        if dropped > 0 {
            *self.dropped.entry(table.into()).or_default() += dropped;
        }
    }
}

/// Fill `firmware_lookups` from the fleet, for the same reason as [`refresh_driver_lookups`].
pub async fn refresh_firmware_lookups(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<u64> {
    let guids = crate::firmware::guids(&crate::firmware::fleet(pool, tenant_id, None).await?);
    if guids.is_empty() {
        return Ok(0);
    }
    let mut conn = pool.acquire().await?;
    crate::firmware::add_lookups(&mut conn, tenant_id, &guids).await
}

/// Fill `driver_lookups` from the fleet (what staging does itself when it shares the database),
/// so the work bundle carries every hardware ID to search and nothing else about the devices.
pub async fn refresh_driver_lookups(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<u64> {
    let fleet = drivers::fleet_hardware(pool, tenant_id, None).await?;
    let ids: Vec<String> = drivers::lookup_ids(&fleet).into_keys().collect();
    if ids.is_empty() {
        return Ok(0);
    }
    let mut conn = pool.acquire().await?;
    drivers::add_lookups(&mut conn, tenant_id, &ids).await
}

/// The input rows of a work bundle for the tenant, per table ([`WORK`]).
pub async fn work_rows(
    conn: &mut PgConnection,
    tenant_id: Uuid,
) -> sqlx::Result<BTreeMap<String, Vec<Value>>> {
    let mut out = BTreeMap::new();
    for t in WORK {
        let rows: Vec<(Value,)> = sqlx::query_as(&format!(
            "SELECT to_jsonb(x) FROM {} x WHERE x.tenant_id = $1 AND ({}) ORDER BY 1",
            t.name, t.filter
        ))
        .bind(tenant_id)
        .fetch_all(&mut *conn)
        .await?;
        let rows = rows
            .into_iter()
            .map(|(mut v,)| {
                if let Some(o) = v.as_object_mut() {
                    for c in t.drop {
                        o.remove(*c);
                    }
                }
                v
            })
            .collect();
        out.insert(t.name.to_string(), rows);
    }
    Ok(out)
}

/// The next work bundle's number for an active staging machine, and the last results number the
/// server imported from it (the bundle's `acknowledged`). `None` when it isn't active.
pub async fn next_work_number(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    staging_id: Uuid,
) -> sqlx::Result<Option<(i64, i64)>> {
    sqlx::query_as(
        "UPDATE staging_machines SET last_work_number = last_work_number + 1
          WHERE tenant_id = $1 AND id = $2 AND status = 'active'
          RETURNING last_work_number, last_results_number",
    )
    .bind(tenant_id)
    .bind(staging_id)
    .fetch_optional(conn)
    .await
}

/// The last results number imported from an active staging machine (`None`: not active), locked
/// for the import's transaction so two imports of the same machine run one after the other.
pub async fn lock_results_number(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    staging_id: Uuid,
) -> sqlx::Result<Option<i64>> {
    Ok(sqlx::query_as::<_, (i64,)>(
        "SELECT last_results_number FROM staging_machines
          WHERE tenant_id = $1 AND id = $2 AND status = 'active' FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(staging_id)
    .fetch_optional(conn)
    .await?
    .map(|r| r.0))
}

/// A bundle in the log.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Bundle {
    pub staging_id: Uuid,
    pub kind: String,
    pub number: i64,
    pub acknowledged: i64,
    pub created: DateTime<Utc>,
    pub manifest_sha256: String,
    pub summary: Value,
    pub kid: String,
    pub by_actor: String,
    pub at: DateTime<Utc>,
}

/// Write a made or imported bundle into the log.
#[allow(clippy::too_many_arguments)]
pub async fn record(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    staging_id: Uuid,
    kind: &str,
    number: i64,
    acknowledged: i64,
    created: DateTime<Utc>,
    manifest_sha256: &str,
    summary: &Value,
    kid: &str,
    actor: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO staging_bundles (tenant_id, staging_id, kind, number, acknowledged, created,
                manifest_sha256, summary, kid, by_actor)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(tenant_id)
    .bind(staging_id)
    .bind(kind)
    .bind(number)
    .bind(acknowledged)
    .bind(created)
    .bind(manifest_sha256)
    .bind(summary)
    .bind(kid)
    .bind(actor)
    .execute(conn)
    .await?;
    Ok(())
}

/// When the server made work bundle `number` for the machine (`None`: never, or 0).
pub async fn work_created(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    staging_id: Uuid,
    number: i64,
) -> sqlx::Result<Option<DateTime<Utc>>> {
    Ok(sqlx::query_as::<_, (DateTime<Utc>,)>(
        "SELECT created FROM staging_bundles
          WHERE tenant_id = $1 AND staging_id = $2 AND kind = 'work' AND number = $3",
    )
    .bind(tenant_id)
    .bind(staging_id)
    .bind(number)
    .fetch_optional(conn)
    .await?
    .map(|r| r.0))
}

/// When results bundle `number` from the machine was made (`None`: never taken in, or 0).
pub async fn results_created(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    staging_id: Uuid,
    number: i64,
) -> sqlx::Result<Option<DateTime<Utc>>> {
    sqlx::query_scalar(
        "SELECT created FROM staging_bundles
          WHERE tenant_id = $1 AND staging_id = $2 AND kind = 'results' AND number = $3",
    )
    .bind(tenant_id)
    .bind(staging_id)
    .bind(number)
    .fetch_optional(conn)
    .await
}

/// Drop log entries of work bundles older than `days` (a machine syncing by itself fetches one
/// whenever something changed), keeping each machine's newest; what its results acknowledge.
pub async fn prune_work_log(pool: &PgPool, days: i32) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "DELETE FROM staging_bundles b WHERE b.kind = 'work'
            AND b.created < now() - make_interval(days => $1)
            AND b.number < (SELECT last_work_number FROM staging_machines m WHERE m.id = b.staging_id)
            AND b.number <> COALESCE((SELECT max(r.acknowledged) FROM staging_bundles r
                  WHERE r.staging_id = b.staging_id AND r.kind = 'results'), -1)",
    )
    .bind(days)
    .execute(pool)
    .await?
    .rows_affected())
}

/// After a results bundle is taken in: its number is the last imported, and the machine was seen.
pub async fn set_results_number(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    staging_id: Uuid,
    number: i64,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE staging_machines SET last_results_number = $3, last_seen_at = now()
          WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(staging_id)
    .bind(number)
    .execute(conn)
    .await?;
    Ok(())
}

/// The bundles exchanged with a staging machine, newest first.
pub async fn list(
    pool: &PgPool,
    tenant_id: Uuid,
    staging_id: Uuid,
    limit: i64,
) -> sqlx::Result<Vec<Bundle>> {
    sqlx::query_as(
        "SELECT staging_id, kind, number, acknowledged, created, manifest_sha256, summary, kid,
                by_actor, at
           FROM staging_bundles WHERE tenant_id = $1 AND staging_id = $2
          ORDER BY at DESC, number DESC LIMIT $3",
    )
    .bind(tenant_id)
    .bind(staging_id)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// An unfinished results upload in fixed-size parts.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Upload {
    pub id: Uuid,
    pub staging_id: Uuid,
    pub size: i64,
    pub sha256: Option<String>,
    pub filename: Option<String>,
    pub part_size: i64,
    pub parts: i32,
    pub received: Vec<i32>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

const UPLOAD_COLS: &str = "id, staging_id, size, sha256, filename, part_size, parts, received, \
     created_by, created_at, expires_at";

/// Start an upload: its part size is fixed from here on.
#[allow(clippy::too_many_arguments)]
pub async fn create_upload(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    staging_id: Uuid,
    size: i64,
    sha256: Option<&str>,
    filename: Option<&str>,
    part_size: i64,
    parts: i32,
    actor: &str,
    expires_at: DateTime<Utc>,
) -> sqlx::Result<Upload> {
    sqlx::query_as(&format!(
        "INSERT INTO staging_uploads (id, tenant_id, staging_id, size, sha256, filename, part_size,
                parts, created_by, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING {UPLOAD_COLS}"
    ))
    .bind(Uuid::new_v4())
    .bind(tenant_id)
    .bind(staging_id)
    .bind(size)
    .bind(sha256)
    .bind(filename)
    .bind(part_size)
    .bind(parts)
    .bind(actor)
    .bind(expires_at)
    .fetch_one(conn)
    .await
}

/// The machine's unfinished uploads that haven't expired, newest first.
pub async fn uploads(
    pool: &PgPool,
    tenant_id: Uuid,
    staging_id: Uuid,
) -> sqlx::Result<Vec<Upload>> {
    sqlx::query_as(&format!(
        "SELECT {UPLOAD_COLS} FROM staging_uploads
          WHERE tenant_id = $1 AND staging_id = $2 AND expires_at > now()
          ORDER BY created_at DESC"
    ))
    .bind(tenant_id)
    .bind(staging_id)
    .fetch_all(pool)
    .await
}

/// One unfinished upload of the machine (not expired).
pub async fn upload(
    pool: &PgPool,
    tenant_id: Uuid,
    staging_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<Upload>> {
    sqlx::query_as(&format!(
        "SELECT {UPLOAD_COLS} FROM staging_uploads
          WHERE tenant_id = $1 AND staging_id = $2 AND id = $3 AND expires_at > now()"
    ))
    .bind(tenant_id)
    .bind(staging_id)
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// Note part `n` as received (again is fine).
pub async fn mark_part(pool: &PgPool, tenant_id: Uuid, id: Uuid, n: i32) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE staging_uploads SET received = ARRAY(SELECT DISTINCT x FROM unnest(received || $3) x ORDER BY x)
          WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(n)
    .execute(pool)
    .await?;
    Ok(())
}

/// Forget an upload (completed, discarded or expired). `false` when it wasn't there.
pub async fn delete_upload(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<bool> {
    Ok(
        sqlx::query("DELETE FROM staging_uploads WHERE tenant_id = $1 AND id = $2")
            .bind(tenant_id)
            .bind(id)
            .execute(conn)
            .await?
            .rows_affected()
            > 0,
    )
}

/// Remove expired uploads of every tenant (background task); returns their ids so the caller
/// deletes their parts.
pub async fn take_expired_uploads(pool: &PgPool) -> sqlx::Result<Vec<Uuid>> {
    let rows: Vec<(Uuid,)> =
        sqlx::query_as("DELETE FROM staging_uploads WHERE expires_at <= now() RETURNING id")
            .fetch_all(pool)
            .await?;
    Ok(rows.into_iter().map(|r| r.0).collect())
}

// ---------- the staging side (its own database; docs/design/network-edge-and-staging-sites.md,
// "Remote staging: design (phase 2)", step d) ----------

/// Columns of shared tables that staging owns: a work bundle never overwrites them on staging
/// (the mirror of what [`import_results`] takes on the server).
const STAGING_OWNED: &[(&str, &[&str])] = &[
    (
        "apps",
        &[
            "description",
            "icon_sha256",
            "icon_type",
            "icon_url",
            "icon_checked_at",
            "details_synced_at",
        ],
    ),
    (
        "app_sources",
        &["last_poll_at", "last_error", "baseline_done"],
    ),
    (
        "app_upstream_versions",
        &[
            "published_at",
            "first_seen_at",
            "baseline",
            "listed",
            "moderated_ok",
            "prerelease",
            "last_checked_at",
            "converted_at",
            "convert_error",
            "review",
            "resolved",
            "setting",
            "sha256",
            "size",
            "status",
            "status_reason",
        ],
    ),
    (
        "feed_indexes",
        &[
            "release_sha256",
            "release_date",
            "signed",
            "packages",
            "refreshed_at",
            "error",
        ],
    ),
    (
        "feed_lookups",
        &["status", "results", "error", "finished_at"],
    ),
    (
        "driver_lookups",
        &["first_seen", "checked_at", "found", "error"],
    ),
    (
        "firmware_releases",
        &[
            "listed",
            "updated_at",
            "file_sha256",
            "fetched_at",
            "fetch_error",
        ],
    ),
];

/// The table's primary key columns.
async fn primary_key(conn: &mut PgConnection, table: &str) -> sqlx::Result<Vec<String>> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT a.attname::text FROM pg_index i
           JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
          WHERE i.indrelid = to_regclass($1) AND i.indisprimary",
    )
    .bind(table)
    .fetch_all(conn)
    .await?;
    Ok(rows.into_iter().map(|r| r.0).collect())
}

/// Required text columns without a default: filled with `server` when a work row leaves them
/// out (the server keeps admin names at home).
async fn required_text(conn: &mut PgConnection, table: &str) -> sqlx::Result<Vec<String>> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT column_name::text FROM information_schema.columns
          WHERE table_schema = current_schema() AND table_name = $1 AND is_nullable = 'NO'
            AND column_default IS NULL AND data_type = 'text'",
    )
    .bind(table)
    .fetch_all(conn)
    .await?;
    Ok(rows.into_iter().map(|r| r.0).collect())
}

/// Take in a work bundle's rows on the staging machine's own database, in the caller's
/// transaction (the bundle checked by `mdm_bundle::read` against the key manifest first). The
/// server is the authority for every input row; columns staging owns ([`STAGING_OWNED`]) keep
/// staging's values on rows it has, and an upstream version's status only follows the server's
/// decisions (approved, retired, rejected) or replaces one staging hasn't moved itself. A content
/// reference to a file staging doesn't hold is left out (staging has the files it fetched).
pub async fn import_work(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    tables: &BTreeMap<String, Vec<Value>>,
) -> sqlx::Result<ImportSummary> {
    let mut sum = ImportSummary {
        ignored: tables
            .keys()
            .filter(|t| !WORK.iter().any(|w| w.name == t.as_str()))
            .cloned()
            .collect(),
        ..Default::default()
    };
    let held: HashSet<String> =
        sqlx::query_as::<_, (String,)>("SELECT sha256 FROM content_blobs WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_all(&mut *conn)
            .await?
            .into_iter()
            .map(|r| r.0)
            .collect();
    remove_gone(conn, tenant_id, tables).await?;
    for w in WORK {
        let Some(rows) = tables.get(w.name) else {
            continue;
        };
        let real = columns(conn, w.name).await?;
        let key = primary_key(conn, w.name).await?;
        let fill = required_text(conn, w.name).await?;
        let rows: Vec<Value> = prepare(rows, tenant_id, &[])
            .into_iter()
            .map(|mut r| {
                let o = r.as_object_mut().expect("prepared rows are objects");
                for c in &fill {
                    if !o.contains_key(c) && c != "tenant_id" {
                        o.insert(c.clone(), json!("server"));
                    }
                }
                for c in ["sha256", "icon_sha256"] {
                    if o.get(c)
                        .and_then(Value::as_str)
                        .is_some_and(|h| !held.contains(h))
                    {
                        o.insert(c.into(), Value::Null);
                    }
                }
                r
            })
            .collect();
        let owned: &[&str] = STAGING_OWNED
            .iter()
            .find(|(t, _)| *t == w.name)
            .map(|(_, c)| *c)
            .unwrap_or(&[]);
        let cols = present(&rows, &real);
        let mut set: Vec<(String, String)> = cols
            .iter()
            .filter(|c| !key.contains(c) && !owned.contains(&c.as_str()))
            .map(|c| (c.clone(), format!("EXCLUDED.{}", q(c))))
            .collect();
        if w.name == "app_upstream_versions" {
            let follow = format!(
                "EXCLUDED.status IN ('approved', 'retired', 'rejected') OR t.status IN {UNDECIDED}"
            );
            set.push((
                "status".into(),
                format!("CASE WHEN {follow} THEN EXCLUDED.status ELSE t.status END"),
            ));
            set.push((
                "status_reason".into(),
                format!("CASE WHEN {follow} THEN EXCLUDED.status_reason ELSE t.status_reason END"),
            ));
        }
        let keys: Vec<&str> = key.iter().map(String::as_str).collect();
        let n = upsert(conn, tenant_id, w.name, &rows, &keys, "true", &set, &real).await?;
        sum.add(w.name, rows.len(), n);
    }
    Ok(sum)
}

/// Tables a work bundle carries whole, so a row it no longer names is gone on the server: a
/// setting back to its default, a secret cleared, a package unblocked.
const WHOLE: &[&str] = &["server_settings", "staging_secrets", "package_blocklist"];

/// Remove what the server no longer has, before its rows are written: rows of [`WHOLE`] tables,
/// feeds nothing is tracked from any more, and driver approvals taken back (revoked: approvals
/// are never deleted). A table the bundle doesn't carry is left alone.
async fn remove_gone(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    tables: &BTreeMap<String, Vec<Value>>,
) -> sqlx::Result<()> {
    for (name, rows) in tables {
        let statement = match name.as_str() {
            t if WHOLE.contains(&t) => {
                let key = primary_key(conn, t).await?;
                let on = key
                    .iter()
                    .map(|k| format!("r.{0} = t.{0}", q(k)))
                    .collect::<Vec<_>>()
                    .join(" AND ");
                format!(
                    "DELETE FROM {t} t WHERE t.tenant_id = $1 AND NOT EXISTS (
                        SELECT 1 FROM jsonb_populate_recordset(NULL::{t}, $2) r WHERE {on})"
                )
            }
            "app_feeds" => "DELETE FROM app_feeds t WHERE t.tenant_id = $1
                AND NOT EXISTS (SELECT 1 FROM app_sources s WHERE s.feed_id = t.id)
                AND NOT EXISTS (
                    SELECT 1 FROM jsonb_populate_recordset(NULL::app_feeds, $2) r WHERE r.id = t.id)"
                .to_string(),
            "update_approvals" => "UPDATE update_approvals t SET revoked_at = now(), revoked_by = 'server'
              WHERE t.tenant_id = $1 AND t.revoked_at IS NULL AND NOT EXISTS (
                    SELECT 1 FROM jsonb_populate_recordset(NULL::update_approvals, $2) r WHERE r.id = t.id)"
                .to_string(),
            _ => continue,
        };
        sqlx::query(&statement)
            .bind(tenant_id)
            .bind(Value::Array(prepare(rows, tenant_id, &[])))
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

/// What a staging machine sends back: its rows of every results table ([`RESULTS`]), with
/// audit entries only after `since` (when the last results bundle the server acknowledged was
/// made; `None`: all) and without the index and packages of `same_feeds`. Use
/// [`referenced_files`] for the files that belong with them; the sender
/// leaves out those the server has taken already, with their `content_blobs` rows.
pub async fn results_rows(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    since: Option<DateTime<Utc>>,
    same_feeds: &[Uuid],
) -> sqlx::Result<BTreeMap<String, Vec<Value>>> {
    let since = since.unwrap_or(DateTime::UNIX_EPOCH);
    let mut out = BTreeMap::new();
    for t in RESULTS {
        let filter = match *t {
            "audit_log" => "x.at > $2 AND $3::uuid[] IS NOT NULL",
            "feed_indexes" | "feed_packages" | "driver_package_hardware" | "feed_package_ids" => {
                "$2::timestamptz IS NOT NULL AND NOT (x.feed_id = ANY($3))"
            }
            _ => "$2::timestamptz IS NOT NULL AND $3::uuid[] IS NOT NULL",
        };
        let rows: Vec<(Value,)> = sqlx::query_as(&format!(
            "SELECT to_jsonb(x) FROM {t} x WHERE x.tenant_id = $1 AND {filter} ORDER BY 1"
        ))
        .bind(tenant_id)
        .bind(since)
        .bind(same_feeds)
        .fetch_all(&mut *conn)
        .await?;
        out.insert(t.to_string(), rows.into_iter().map(|r| r.0).collect());
    }
    Ok(out)
}

/// When each feed's index was last read here (or why it couldn't be): a feed whose mark is the
/// same as in the last bundle the server took has nothing new to send.
pub async fn feeds_read(
    conn: &mut PgConnection,
    tenant_id: Uuid,
) -> sqlx::Result<BTreeMap<Uuid, String>> {
    let rows: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT feed_id, concat_ws(' ', refreshed_at, error) FROM feed_indexes WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_all(conn)
    .await?;
    Ok(rows.into_iter().collect())
}

/// Every file a set of rows refers to (`sha256`, `icon_sha256`, `file_sha256` columns), so a
/// results bundle carries the installers, icons and driver files with the rows that name them.
pub fn referenced_files(
    tables: &BTreeMap<String, Vec<Value>>,
) -> std::collections::BTreeSet<String> {
    tables
        .values()
        .flatten()
        .filter_map(Value::as_object)
        .flat_map(|o| ["sha256", "icon_sha256", "file_sha256"].map(|c| o.get(c).cloned()))
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .collect()
}

/// The table's real columns, so a bundle's column names only ever pick among them.
async fn columns(conn: &mut PgConnection, table: &str) -> sqlx::Result<HashSet<String>> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT column_name::text FROM information_schema.columns
          WHERE table_schema = current_schema() AND table_name = $1",
    )
    .bind(table)
    .fetch_all(conn)
    .await?;
    Ok(rows.into_iter().map(|r| r.0).collect())
}

/// The rows as objects under the tenant, without the columns in `strip`.
fn prepare(rows: &[Value], tenant_id: Uuid, strip: &[&str]) -> Vec<Value> {
    rows.iter()
        .filter_map(Value::as_object)
        .map(|o| {
            let mut o: Map<String, Value> = o.clone();
            for c in strip {
                o.remove(*c);
            }
            o.insert("tenant_id".into(), json!(tenant_id));
            Value::Object(o)
        })
        .collect()
}

/// The columns the rows name that the table has, besides the tenant (quoted, sorted).
fn present(rows: &[Value], real: &HashSet<String>) -> Vec<String> {
    let mut cols: Vec<String> = rows
        .iter()
        .filter_map(Value::as_object)
        .flat_map(|o| o.keys().cloned())
        .filter(|k| k != "tenant_id" && real.contains(k))
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    cols.sort();
    cols
}

fn q(c: &str) -> String {
    format!("\"{}\"", c.replace('"', ""))
}

/// Insert rows (parents checked by `parent`, a condition on `r`), updating `update` columns of
/// rows already there through the `set` expressions; the columns inserted are those the rows
/// name. Returns the rows written.
#[allow(clippy::too_many_arguments)]
async fn upsert_shape(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    table: &str,
    rows: &[Value],
    key: &[&str],
    parent: &str,
    set: &[(String, String)],
    real: &HashSet<String>,
) -> sqlx::Result<u64> {
    if rows.is_empty() {
        return Ok(0);
    }
    let mut cols = present(rows, real);
    for k in key {
        if *k != "tenant_id" && !cols.iter().any(|c| c == k) {
            return Ok(0); // a row without its key can't be matched
        }
    }
    cols.insert(0, "tenant_id".into());
    let list = cols.iter().map(|c| q(c)).collect::<Vec<_>>().join(", ");
    let sel = cols
        .iter()
        .map(|c| format!("r.{}", q(c)))
        .collect::<Vec<_>>()
        .join(", ");
    let sets: Vec<String> = set
        .iter()
        .filter(|(c, _)| cols.contains(c))
        .map(|(c, e)| format!("{} = {e}", q(c)))
        .collect();
    let conflict = if sets.is_empty() {
        "DO NOTHING".to_string()
    } else {
        format!("DO UPDATE SET {}", sets.join(", "))
    };
    let sql = format!(
        "INSERT INTO {table} AS t ({list})
         SELECT {sel} FROM jsonb_populate_recordset(NULL::{table}, $1) r
          WHERE r.tenant_id = $2 AND ({parent})
         ON CONFLICT ({}) {conflict}",
        key.iter().map(|k| q(k)).collect::<Vec<_>>().join(", ")
    );
    Ok(sqlx::query(&sql)
        .bind(Value::Array(rows.to_vec()))
        .bind(tenant_id)
        .execute(conn)
        .await?
        .rows_affected())
}

/// Update rows already on the server (never insert): `set` expressions over `t` (the row there)
/// and `r` (the bundle's), where `guard` holds.
#[allow(clippy::too_many_arguments)]
async fn update_shape(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    table: &str,
    rows: &[Value],
    key: &[&str],
    set: &[(String, String)],
    guard: &str,
    real: &HashSet<String>,
) -> sqlx::Result<u64> {
    if rows.is_empty() {
        return Ok(0);
    }
    let cols = present(rows, real);
    if key.iter().any(|k| !cols.iter().any(|c| c == k)) {
        return Ok(0);
    }
    let sets: Vec<String> = set
        .iter()
        .filter(|(c, _)| cols.contains(c))
        .map(|(c, e)| format!("{} = {e}", q(c)))
        .collect();
    if sets.is_empty() {
        return Ok(0);
    }
    let on = key
        .iter()
        .map(|k| format!("t.{0} = r.{0}", q(k)))
        .collect::<Vec<_>>()
        .join(" AND ");
    let sql = format!(
        "UPDATE {table} AS t SET {}
           FROM jsonb_populate_recordset(NULL::{table}, $1) r
          WHERE t.tenant_id = $2 AND {on} AND ({guard})",
        sets.join(", ")
    );
    Ok(sqlx::query(&sql)
        .bind(Value::Array(rows.to_vec()))
        .bind(tenant_id)
        .execute(conn)
        .await?
        .rows_affected())
}

/// Rows grouped by the exact columns they carry (among the table's), so each statement inserts
/// and updates only columns its rows name: a column a row leaves out keeps its default on insert
/// and the server's value on update (a sender of another version may send fewer or more).
fn shapes(rows: &[Value], real: &HashSet<String>) -> Vec<Vec<Value>> {
    let mut groups: BTreeMap<Vec<String>, Vec<Value>> = BTreeMap::new();
    for r in rows {
        let Some(o) = r.as_object() else { continue };
        let mut cols: Vec<String> = o.keys().filter(|k| real.contains(*k)).cloned().collect();
        cols.sort();
        groups.entry(cols).or_default().push(r.clone());
    }
    groups.into_values().collect()
}

#[allow(clippy::too_many_arguments)]
async fn upsert(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    table: &str,
    rows: &[Value],
    key: &[&str],
    parent: &str,
    set: &[(String, String)],
    real: &HashSet<String>,
) -> sqlx::Result<u64> {
    let mut n = 0;
    for g in shapes(rows, real) {
        n += upsert_shape(conn, tenant_id, table, &g, key, parent, set, real).await?;
    }
    Ok(n)
}

#[allow(clippy::too_many_arguments)]
async fn update(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    table: &str,
    rows: &[Value],
    key: &[&str],
    set: &[(String, String)],
    guard: &str,
    real: &HashSet<String>,
) -> sqlx::Result<u64> {
    let mut n = 0;
    for g in shapes(rows, real) {
        n += update_shape(conn, tenant_id, table, &g, key, set, guard, real).await?;
    }
    Ok(n)
}

/// `c = r.c` for each column.
fn take(cols: &[&str]) -> Vec<(String, String)> {
    cols.iter()
        .map(|c| (c.to_string(), format!("r.{}", q(c))))
        .collect()
}

/// `c = EXCLUDED.c` for each column, or only while the version is undecided.
fn excluded(cols: &[&str], undecided_only: bool) -> Vec<(String, String)> {
    cols.iter()
        .map(|c| {
            let e = format!("EXCLUDED.{}", q(c));
            let e = if undecided_only {
                format!(
                    "CASE WHEN t.status IN {UNDECIDED} THEN {e} ELSE t.{} END",
                    q(c)
                )
            } else {
                e
            };
            (c.to_string(), e)
        })
        .collect()
}

/// What staging's conversion of an upstream version fills in.
const CONVERSION: [&str; 7] = [
    "converted_at",
    "convert_error",
    "review",
    "resolved",
    "setting",
    "sha256",
    "size",
];

/// The rows without column `c` where it names a file the server doesn't hold.
fn without_missing(
    mut rows: Vec<Value>,
    c: &str,
    missing: &dyn Fn(&Value, &str) -> bool,
) -> Vec<Value> {
    for r in &mut rows {
        if missing(r, c) {
            if let Some(o) = r.as_object_mut() {
                o.remove(c);
            }
        }
    }
    rows
}

/// Take in a results bundle's rows (already checked by `mdm_bundle::read`) for the staging
/// machine, in the caller's transaction. `stored`: the bundle's files, already in the content
/// store (only those get `content_blobs` rows). `seen_work_created`: when the work bundle the
/// results acknowledge was made (a halt staging set before it had seen the server's state is
/// not taken). Staging's audit entries go into the server's chain under `staging:<id>`, those
/// after `audit_after` (when the last bundle taken in was made: a bundle made before staging
/// knew that one had arrived carries its entries again). A row naming a file the server doesn't
/// hold is taken without it: of an upstream version then only what the feed says, and only for
/// one the server knows.
pub async fn import_results(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    staging_id: Uuid,
    tables: &BTreeMap<String, Vec<Value>>,
    stored: &HashSet<String>,
    seen_work_created: Option<DateTime<Utc>>,
    audit_after: Option<DateTime<Utc>>,
) -> sqlx::Result<ImportSummary> {
    let mut sum = ImportSummary {
        ignored: tables
            .keys()
            .filter(|t| !RESULTS.contains(&t.as_str()))
            .cloned()
            .collect(),
        ..Default::default()
    };
    let empty = vec![];
    let rows = |t: &str| tables.get(t).unwrap_or(&empty);

    // Files staging stored: only those whose bytes came with the bundle.
    let t = "content_blobs";
    let real = columns(conn, t).await?;
    let blobs: Vec<Value> = prepare(
        rows(t),
        tenant_id,
        &[
            "location",
            "upstream_kind",
            "upstream_url",
            "upstream_feed_id",
            "upstream_status",
            "upstream_error",
            "upstream_checked_at",
            "store_requested",
        ],
    )
    .into_iter()
    .filter(|r| r["sha256"].as_str().is_some_and(|s| stored.contains(s)))
    .collect();
    let n = upsert(
        conn,
        tenant_id,
        t,
        &blobs,
        &["tenant_id", "sha256"],
        "true",
        &[],
        &real,
    )
    .await?;
    sum.add(t, rows(t).len(), n);

    let held: HashSet<String> =
        sqlx::query_as::<_, (String,)>("SELECT sha256 FROM content_blobs WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_all(&mut *conn)
            .await?
            .into_iter()
            .map(|r| r.0)
            .collect();
    let missing = |r: &Value, c: &str| r[c].as_str().is_some_and(|h| !held.contains(h));

    // Apps: the details staging syncs; the name only while it is still the package's id.
    let t = "apps";
    let real = columns(conn, t).await?;
    let mut set = take(&[
        "description",
        "icon_sha256",
        "icon_type",
        "icon_url",
        "details_synced_at",
    ]);
    set.push((
        "name".into(),
        "CASE WHEN EXISTS (SELECT 1 FROM app_sources s WHERE s.tenant_id = t.tenant_id
                  AND s.app_id = t.id AND lower(s.package_id) = lower(t.name))
              THEN r.name ELSE t.name END"
            .into(),
    ));
    let n = update(
        conn,
        tenant_id,
        t,
        &without_missing(prepare(rows(t), tenant_id, &[]), "icon_sha256", &missing),
        &["id"],
        &set,
        "true",
        &real,
    )
    .await?;
    sum.add(t, rows(t).len(), n);

    // Sources: poll state; a halt only when no admin cleared one since staging last heard.
    let t = "app_sources";
    let real = columns(conn, t).await?;
    let mut set = take(&["last_poll_at", "last_error", "baseline_done"]);
    // `seen` is a timestamp chrono wrote, never text from the bundle.
    let seen = seen_work_created
        .map(|d| format!("'{}'::timestamptz", d.to_rfc3339()))
        .unwrap_or_else(|| "'-infinity'::timestamptz".into());
    let halt =
        format!("t.halted_reason IS NULL AND r.halted_reason IS NOT NULL AND r.halted_at > {seen}");
    set.push((
        "halted_reason".into(),
        format!("CASE WHEN {halt} THEN r.halted_reason ELSE t.halted_reason END"),
    ));
    set.push((
        "halted_at".into(),
        format!("CASE WHEN {halt} THEN r.halted_at ELSE t.halted_at END"),
    ));
    let n = update(
        conn,
        tenant_id,
        t,
        &prepare(rows(t), tenant_id, &[]),
        &["id"],
        &set,
        "true",
        &real,
    )
    .await?;
    sum.add(t, rows(t).len(), n);

    // Upstream versions: new ones as staging found them (never decided by staging); on existing
    // ones what staging sees always, its conversion only while undecided, and a status only to
    // `withdrawn` or `rejected` from undecided. The server's quarantine, approval and retirement
    // stay as they are.
    let t = "app_upstream_versions";
    let real = columns(conn, t).await?;
    // With a file the server doesn't hold: what the feed says about a version it knows still
    // counts (pulled by the feed halts a rollout), the conversion doesn't.
    let (mut unconverted, vs): (Vec<Value>, Vec<Value>) = prepare(
        rows(t),
        tenant_id,
        &["approved_by", "approved_at", "approval_rule", "ready_at"],
    )
    .into_iter()
    .partition(|r| missing(r, "sha256"));
    for r in unconverted.iter_mut().filter_map(Value::as_object_mut) {
        r.retain(|c, _| !CONVERSION.contains(&c.as_str()));
    }
    let mut set = vec![(
        "published_at".into(),
        "COALESCE(EXCLUDED.published_at, t.published_at)".to_string(),
    )];
    set.extend(excluded(
        &["listed", "moderated_ok", "prerelease", "last_checked_at"],
        false,
    ));
    set.extend(excluded(&CONVERSION, true));
    let moves = format!("t.status IN {UNDECIDED} AND EXCLUDED.status IN ('withdrawn', 'rejected')");
    set.push((
        "status".into(),
        format!("CASE WHEN {moves} THEN EXCLUDED.status ELSE t.status END"),
    ));
    set.push((
        "status_reason".into(),
        format!("CASE WHEN {moves} THEN EXCLUDED.status_reason ELSE t.status_reason END"),
    ));
    let n = upsert(
        conn,
        tenant_id,
        t,
        &vs,
        &["tenant_id", "source_id", "version"],
        // New versions only in a status staging may give; existing ones by the rules above.
        "EXISTS (SELECT 1 FROM app_sources s WHERE s.tenant_id = $2 AND s.id = r.source_id)
           AND (r.status IN ('quarantined', 'needs_review', 'withdrawn', 'rejected')
                OR EXISTS (SELECT 1 FROM app_upstream_versions v WHERE v.tenant_id = $2
                             AND v.source_id = r.source_id AND v.version = r.version))",
        &set,
        &real,
    )
    .await?;
    let known = upsert(
        conn,
        tenant_id,
        t,
        &unconverted,
        &["tenant_id", "source_id", "version"],
        "EXISTS (SELECT 1 FROM app_upstream_versions v WHERE v.tenant_id = $2
                   AND v.source_id = r.source_id AND v.version = r.version)",
        &set,
        &real,
    )
    .await?;
    sum.add(t, rows(t).len(), n + known);

    // Feed indexes: staging's read of each feed (the request time stays the server's).
    let t = "feed_indexes";
    let real = columns(conn, t).await?;
    let idx = prepare(rows(t), tenant_id, &["requested_at"]);
    let n = upsert(
        conn,
        tenant_id,
        t,
        &idx,
        &["tenant_id", "feed_id"],
        "EXISTS (SELECT 1 FROM app_feeds f WHERE f.tenant_id = $2 AND f.id = r.feed_id)",
        &excluded(
            &[
                "release_sha256",
                "release_date",
                "signed",
                "packages",
                "refreshed_at",
                "error",
            ],
            false,
        ),
        &real,
    )
    .await?;
    sum.add(t, rows(t).len(), n);

    // Feed packages: each feed the bundle has an index row for is replaced as a whole.
    let t = "feed_packages";
    let real = columns(conn, t).await?;
    let feeds: Vec<Uuid> = idx
        .iter()
        .filter_map(|r| r["feed_id"].as_str()?.parse().ok())
        .collect();
    let pkgs: Vec<Value> = prepare(rows(t), tenant_id, &[])
        .into_iter()
        .filter(|r| {
            r["feed_id"]
                .as_str()
                .and_then(|s| s.parse::<Uuid>().ok())
                .is_some_and(|f| feeds.contains(&f))
        })
        .collect();
    let mut n = 0;
    if !feeds.is_empty() {
        sqlx::query(
            "DELETE FROM feed_packages p WHERE p.tenant_id = $1 AND p.feed_id = ANY($2)
               AND EXISTS (SELECT 1 FROM app_feeds f WHERE f.tenant_id = $1 AND f.id = p.feed_id)",
        )
        .bind(tenant_id)
        .bind(&feeds)
        .execute(&mut *conn)
        .await?;
        for chunk in pkgs.chunks(5000) {
            n += upsert(
                conn,
                tenant_id,
                t,
                chunk,
                &["tenant_id", "feed_id", "package_id"],
                "EXISTS (SELECT 1 FROM app_feeds f WHERE f.tenant_id = $2 AND f.id = r.feed_id)",
                &[],
                &real,
            )
            .await?;
        }
    }
    sum.add(t, rows(t).len(), n);

    // Driver package hardware: replaced as a whole with each feed's index, as staging does when
    // it reads one (`driver_packages::replace_hardware`).
    let t = "driver_package_hardware";
    let real = columns(conn, t).await?;
    let hw: Vec<Value> = prepare(rows(t), tenant_id, &[])
        .into_iter()
        .filter(|r| {
            r["feed_id"]
                .as_str()
                .and_then(|s| s.parse::<Uuid>().ok())
                .is_some_and(|f| feeds.contains(&f))
        })
        .collect();
    let mut n = 0;
    if !feeds.is_empty() {
        sqlx::query(
            "DELETE FROM driver_package_hardware h WHERE h.tenant_id = $1 AND h.feed_id = ANY($2)
               AND EXISTS (SELECT 1 FROM app_feeds f WHERE f.tenant_id = $1 AND f.id = h.feed_id)",
        )
        .bind(tenant_id)
        .bind(&feeds)
        .execute(&mut *conn)
        .await?;
        for chunk in hw.chunks(5000) {
            n += upsert(
                conn,
                tenant_id,
                t,
                chunk,
                &["tenant_id", "feed_id", "package_id"],
                "EXISTS (SELECT 1 FROM app_feeds f WHERE f.tenant_id = $2 AND f.id = r.feed_id)",
                &[],
                &real,
            )
            .await?;
        }
    }
    sum.add(t, rows(t).len(), n);

    // What an index says about its packages: replaced as a whole with the feed's packages, as
    // staging does (`feed_packages::replace_ids`).
    let t = "feed_package_ids";
    let real = columns(conn, t).await?;
    let ids: Vec<Value> = prepare(rows(t), tenant_id, &[])
        .into_iter()
        .filter(|r| {
            r["feed_id"]
                .as_str()
                .and_then(|s| s.parse::<Uuid>().ok())
                .is_some_and(|f| feeds.contains(&f))
        })
        .collect();
    let mut n = 0;
    if !feeds.is_empty() {
        sqlx::query("DELETE FROM feed_package_ids WHERE tenant_id = $1 AND feed_id = ANY($2)")
            .bind(tenant_id)
            .bind(&feeds)
            .execute(&mut *conn)
            .await?;
        for chunk in ids.chunks(5000) {
            n += upsert(
                conn,
                tenant_id,
                t,
                chunk,
                &["tenant_id", "feed_id", "package_id", "kind", "value"],
                "EXISTS (SELECT 1 FROM app_feeds f WHERE f.tenant_id = $2 AND f.id = r.feed_id)",
                &[],
                &real,
            )
            .await?;
        }
    }
    sum.add(t, rows(t).len(), n);

    // Lookups the server asked for: their answers, once.
    let t = "feed_lookups";
    let real = columns(conn, t).await?;
    let n = update(
        conn,
        tenant_id,
        t,
        &prepare(rows(t), tenant_id, &[]),
        &["id"],
        &take(&["status", "results", "error", "finished_at"]),
        "t.finished_at IS NULL AND r.finished_at IS NOT NULL",
        &real,
    )
    .await?;
    sum.add(t, rows(t).len(), n);

    let t = "driver_lookups";
    let real = columns(conn, t).await?;
    let n = update(
        conn,
        tenant_id,
        t,
        &prepare(rows(t), tenant_id, &[]),
        &["hardware_id"],
        &take(&["checked_at", "found", "error"]),
        "true",
        &real,
    )
    .await?;
    sum.add(t, rows(t).len(), n);

    // Drivers staging found and fetched: its rows, every column.
    let t = "driver_updates";
    let real = columns(conn, t).await?;
    let du = without_missing(prepare(rows(t), tenant_id, &[]), "file_sha256", &missing);
    let set: Vec<(String, String)> = present(&du, &real)
        .into_iter()
        .filter(|c| c != "update_id")
        .map(|c| {
            let e = format!("EXCLUDED.{}", q(&c));
            (c, e)
        })
        .collect();
    let n = upsert(
        conn,
        tenant_id,
        t,
        &du,
        &["tenant_id", "update_id"],
        "true",
        &set,
        &real,
    )
    .await?;
    sum.add(t, rows(t).len(), n);

    let t = "driver_catalog_status";
    let real = columns(conn, t).await?;
    let n = upsert(
        conn,
        tenant_id,
        t,
        &prepare(rows(t), tenant_id, &[]),
        &["tenant_id"],
        "true",
        &excluded(&["ok_at", "changed_at", "changed_error"], false),
        &real,
    )
    .await?;
    sum.add(t, rows(t).len(), n);

    // Firmware releases, as drivers. One an admin uploaded here stays as it is.
    let t = "firmware_releases";
    let real = columns(conn, t).await?;
    let fr = without_missing(prepare(rows(t), tenant_id, &[]), "file_sha256", &missing);
    let set: Vec<(String, String)> = present(&fr, &real)
        .into_iter()
        .filter(|c| c != "release_id" && c != "source" && c != "cab_digest")
        .map(|c| {
            let e = format!("EXCLUDED.{}", q(&c));
            (c, e)
        })
        .collect();
    let n = upsert(
        conn,
        tenant_id,
        t,
        &fr,
        &["tenant_id", "release_id"],
        "r.source = 'lvfs' AND NOT EXISTS (SELECT 1 FROM firmware_releases o
           WHERE o.tenant_id = $2 AND o.release_id = r.release_id AND o.source = 'upload')",
        &set,
        &real,
    )
    .await?;
    sum.add(t, rows(t).len(), n);

    let t = "firmware_catalog_status";
    let real = columns(conn, t).await?;
    let n = upsert(
        conn,
        tenant_id,
        t,
        &prepare(rows(t), tenant_id, &[]),
        &["tenant_id"],
        "true",
        &excluded(
            &[
                "checked_at",
                "ok_at",
                "newest_release_at",
                "components",
                "signer",
                "error",
            ],
            false,
        ),
        &real,
    )
    .await?;
    sum.add(t, rows(t).len(), n);

    // Scans: insert-only; a request is done once a scan of that version came after it.
    let t = "package_scans";
    let real = columns(conn, t).await?;
    let n = upsert(
        conn,
        tenant_id,
        t,
        &prepare(rows(t), tenant_id, &[]),
        &["id"],
        "EXISTS (SELECT 1 FROM app_upstream_versions v WHERE v.tenant_id = $2
                   AND v.source_id = r.source_id AND v.version = r.version)",
        &[],
        &real,
    )
    .await?;
    sum.add(t, rows(t).len(), n);
    if n > 0 {
        sqlx::query(
            "DELETE FROM package_scan_requests q WHERE q.tenant_id = $1 AND EXISTS (
                SELECT 1 FROM package_scans s WHERE s.tenant_id = $1 AND s.source_id = q.source_id
                   AND s.version = q.version AND s.scanned_at >= q.requested_at)",
        )
        .bind(tenant_id)
        .execute(&mut *conn)
        .await?;
    }

    // Staging's audit entries, into the server's own chain.
    let t = "audit_log";
    let actor = format!("staging:{staging_id}");
    let mut n = 0;
    for r in rows(t) {
        let Some(action) = r["action"].as_str().filter(|a| !a.is_empty()) else {
            continue;
        };
        let at = r["at"]
            .as_str()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok());
        if at.zip(audit_after).is_some_and(|(at, after)| at <= after) {
            continue;
        }
        let target = r["target"].as_str().unwrap_or_default();
        audit::append(
            conn,
            tenant_id,
            &actor,
            &action.chars().take(100).collect::<String>(),
            &target.chars().take(300).collect::<String>(),
            json!({"staging_actor": r["actor"], "at": r["at"], "detail": r["detail"]}),
        )
        .await?;
        n += 1;
    }
    sum.add(t, rows(t).len(), n);
    Ok(sum)
}
