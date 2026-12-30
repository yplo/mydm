// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! "From policy to program" on an app's page with one entry per way instead of one per device
//! (docs/design/app-provenance-tracing.md, "One entry per path").
//!
//! Devices are one entry when the installer, the policy version, the versions and the programs are
//! the same; feed, catalog app and package follow from those. The database groups them and pages
//! both the entries and the devices of one, so nothing here grows with the number of devices. An
//! entry's key is a hash of its path: it stays the same while devices come and go. Account folders
//! in program paths count as one folder and are shown as `*`.

use crate::provenance::{app_known, build, AppStep, Chain, FeedStep, PackageStep, PolicyStep, Row};
use crate::rbac::scope;
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::Json;
use chrono::{DateTime, Utc};
use mdm_core::provenance::{Program, Trace, SECTION};
use mdm_http::{check_len, page_limit, page_offset, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::FromRow;
use std::collections::BTreeMap;
use uuid::Uuid;

/// The most programs named in one difference.
const NAMED_MAX: usize = 5;

/// Every install of the app ($2) MyDM made on the devices ($1, $3) the caller may see, with the
/// hash of its path. An install without a trace (older agent) has only its version. What only some
/// agents report (signer, installer file) is no part of the path, or each agent version would have
/// its own entry.
fn installs() -> String {
    format!(
        "WITH traced AS MATERIALIZED (
            SELECT d.id AS device_id, d.hostname, x AS trace
              FROM devices d
              JOIN device_inventory i ON i.device_id = d.id AND i.section = '{SECTION}'
             CROSS JOIN LATERAL (
                   SELECT x FROM jsonb_path_query(i.data,
                       '$.apps[*] ? (@.app_id == $a || @.first.app_id == $a)',
                       jsonb_build_object('a', $2::text)) x LIMIT 20) t
             WHERE d.tenant_id = $1 AND d.status <> 'retired'
               AND ($3::uuid[] IS NULL OR d.device_group_id = ANY($3))
         ), installs AS (
            SELECT device_id, hostname, trace, trace->>'app_key' AS app_key,
                   trace->>'name' AS name, trace->>'version' AS version,
                   COALESCE(trace->'first', '{{}}') AS first, trace ? 'first' AS updated
              FROM traced
            UNION ALL
            SELECT d.id, d.hostname, NULL, a.app_key, a.name, a.version, '{{}}', false
              FROM device_apps a
              JOIN devices d ON d.id = a.device_id
             WHERE d.tenant_id = $1 AND d.status <> 'retired' AND a.catalog_app_id = $2
               AND a.origin = 'mdm' AND ($3::uuid[] IS NULL OR d.device_group_id = ANY($3))
               AND NOT EXISTS (SELECT 1 FROM traced t
                                WHERE t.device_id = d.id AND t.trace->>'app_key' = a.app_key)
         ), described AS MATERIALIZED (
            SELECT n.*,
                   CASE WHEN updated THEN first->>'sha256'
                        ELSE trace #>> '{{installer,sha256}}' END AS sha256,
                   CASE WHEN updated THEN first->'policy' ELSE trace->'policy' END AS policy,
                   (CASE WHEN updated THEN first->>'at'
                         ELSE trace->>'installed_at' END)::timestamptz AS installed_at,
                   (SELECT max((u->>'at')::timestamptz)
                      FROM jsonb_path_query(trace, '$.updates[*]') u) AS updated_at,
                   (SELECT jsonb_agg(jsonb_build_object('path', f.path, 'sha256', f.sha256)
                                     ORDER BY f.path COLLATE \"C\", f.sha256 COLLATE \"C\")
                      FROM (SELECT CASE WHEN p->>'path' ~~* ANY ('{{_:\\\\\\\\Users%,/home/%}}')
                                   THEN regexp_replace(p->>'path',
                                       '^([A-Za-z]:\\\\Users\\\\(?!Public\\\\)|/home/)[^\\\\/]+',
                                       '\\1*', 'i')
                                   ELSE p->>'path' END AS path, p->>'sha256' AS sha256
                              FROM jsonb_path_query(trace, '$.programs[*]') p) f) AS programs
              FROM installs n
         ), paths AS MATERIALIZED (
            SELECT *,
                   trace IS NOT NULL AND sha256 IS NOT NULL AND policy IS NOT NULL
                     AND programs IS NOT NULL AS complete,
                   md5(jsonb_build_object(
                       'traced', trace IS NOT NULL, 'version', version, 'sha256', sha256,
                       'policy', policy->'policy_id', 'policy_version', policy->'version',
                       'updated', updated, 'first_version', first->'version',
                       'other_signer',
                       COALESCE(trace->'updates' @> '[{{\"same_signer\": false}}]', false),
                       'programs', programs, 'programs_total', trace->'programs_total'
                   )::text) AS key
              FROM described
         )"
    )
}

/// A transaction for one of these queries. PostgreSQL can't know how few rows come out of the reports,
/// so it would compile the query first, which takes longer than running it.
async fn reading(st: &AppState) -> ApiResult<sqlx::Transaction<'static, sqlx::Postgres>> {
    let mut tx = st.pool.begin().await?;
    sqlx::query("SET LOCAL jit = off").execute(&mut *tx).await?;
    Ok(tx)
}

/// A program that isn't like in the most common path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProgramDifference {
    pub path: String,
    /// `changed` (another hash), `added` or `missing`.
    pub change: &'static str,
}

/// One thing in which a path isn't like the most common one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PathDifference {
    /// `feed`, `policy`, `policy_version`, `installer`, `version`, `updated` or `programs`.
    pub kind: &'static str,
    /// For `programs`: the first of them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub programs: Vec<ProgramDifference>,
    /// For `programs`: how many there are.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub programs_total: Option<usize>,
}

/// The device of a path only one device has.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OnlyDevice {
    pub device_id: Uuid,
    pub hostname: Option<String>,
}

/// One way of the app onto devices, and how many came that way.
#[derive(Debug, Serialize)]
pub struct AppPath {
    /// Names the entry in `GET /api/v1/apps/{id}/provenance/paths/{key}/devices`.
    pub key: String,
    pub devices: i64,
    /// The device, where it is the only one.
    pub only_device: Option<OnlyDevice>,
    /// The first and the last of its installs, where devices report when.
    pub first_installed_at: Option<DateTime<Utc>>,
    pub last_installed_at: Option<DateTime<Utc>>,
    /// The largest entry with every step; the others are compared with it.
    pub most_common: bool,
    /// Steps that aren't known: `feed`, `policy`, `installer`, `programs`.
    pub missing: Vec<&'static str>,
    /// How it isn't like the most common path. What isn't known is never a difference.
    pub differs: Vec<PathDifference>,
    /// False: the devices' agents report no trace, so only the app list is known.
    pub traced: bool,
    pub feed: Option<FeedStep>,
    pub app: Option<AppStep>,
    pub policy: Option<PolicyStep>,
    pub package: Option<PackageStep>,
    /// What the devices share, without accounts and times. `updates` has one entry at most: from
    /// the version MyDM installed to today's, with the time one of the devices saw it.
    pub trace: Trace,
}

/// Answer of `GET /api/v1/apps/{id}/provenance/paths`.
#[derive(Debug, Serialize)]
pub struct AppPaths {
    pub items: Vec<AppPath>,
    /// Every path.
    pub total: i64,
    /// Every device; one with the app installed twice can be in two paths and counts once.
    pub devices: i64,
}

#[derive(FromRow)]
struct PathRow {
    key: String,
    devices: i64,
    first_installed_at: Option<DateTime<Utc>>,
    last_installed_at: Option<DateTime<Utc>>,
    most_common: bool,
    on_page: bool,
    total: i64,
    all_devices: i64,
    device_id: Uuid,
    hostname: Option<String>,
    app_key: Option<String>,
    name: Option<String>,
    version: Option<String>,
    trace: Option<Value>,
    programs: Option<Value>,
}

#[derive(Deserialize)]
pub struct PathsQuery {
    limit: Option<i64>,
    offset: Option<i64>,
}

/// `GET /api/v1/apps/{id}/provenance/paths`: the ways a catalog app got onto the devices MyDM
/// installed it on (those the caller may see), one entry for all devices with the same way, the
/// one with the most devices first.
pub async fn list(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Query(q): Query<PathsQuery>,
) -> ApiResult<Json<AppPaths>> {
    app_known(&st, id).await?;
    // The most common path comes with every page, to compare the page's with it, and the first one
    // for the totals of a page past the end.
    let sql = format!(
        "{}, counted AS (
            SELECT key, count(DISTINCT device_id) AS devices, bool_and(complete) AS complete,
                   min(installed_at) AS first_installed_at, max(installed_at) AS last_installed_at
              FROM paths GROUP BY key
         ), ranked AS (
            SELECT *, count(*) OVER () AS total,
                   row_number() OVER (ORDER BY devices DESC, key) AS n,
                   complete AND row_number() OVER (PARTITION BY complete
                                                   ORDER BY devices DESC, key) = 1 AS most_common
              FROM counted
         )
         SELECT r.key, r.devices, r.first_installed_at, r.last_installed_at, r.most_common,
                r.n > $4 AND r.n <= $4 + $5 AS on_page, r.total,
                (SELECT count(DISTINCT device_id) FROM paths) AS all_devices,
                e.device_id, e.hostname, e.app_key, e.name, e.version, e.trace, e.programs
           FROM ranked r
          CROSS JOIN LATERAL (
                SELECT * FROM paths p WHERE p.key = r.key
                 ORDER BY p.trace->'app_signer' IS NULL, p.installed_at DESC NULLS LAST,
                          p.device_id, p.app_key LIMIT 1) e
          WHERE r.n = 1 OR r.most_common OR (r.n > $4 AND r.n <= $4 + $5)
          ORDER BY r.n",
        installs()
    );
    let mut tx = reading(&st).await?;
    let rows: Vec<PathRow> = sqlx::query_as(&sql)
        .bind(st.tenant_id)
        .bind(id)
        .bind(scope())
        .bind(page_offset(q.offset))
        .bind(page_limit(q.limit))
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    let (total, devices) = rows.first().map_or((0, 0), |r| (r.total, r.all_devices));

    let mut about = Vec::with_capacity(rows.len());
    let mut examples = Vec::with_capacity(rows.len());
    for mut r in rows {
        examples.push(Row {
            device_id: r.device_id,
            hostname: None,
            trace: r.trace.take(),
            app_key: r.app_key.take(),
            name: r.name.take(),
            version: r.version.take(),
            catalog_app_id: Some(id),
        });
        about.push(r);
    }
    let mut chains = build(&st, examples).await?;
    for (c, r) in chains.iter_mut().zip(&about) {
        shared(
            &mut c.trace,
            r.programs
                .clone()
                .and_then(|p| serde_json::from_value(p).ok()),
        );
    }
    let usual = about
        .iter()
        .position(|r| r.most_common)
        .map(|i| chains[i].clone());
    let items = about
        .into_iter()
        .zip(chains)
        .filter(|(r, _)| r.on_page)
        .map(|(r, c)| AppPath {
            key: r.key,
            devices: r.devices,
            only_device: (r.devices == 1).then_some(OnlyDevice {
                device_id: r.device_id,
                hostname: r.hostname,
            }),
            first_installed_at: r.first_installed_at,
            last_installed_at: r.last_installed_at,
            most_common: r.most_common,
            missing: missing(&c),
            differs: match &usual {
                Some(u) if !r.most_common => differs(&c, u),
                _ => vec![],
            },
            traced: c.traced,
            feed: c.feed,
            app: c.app,
            policy: c.policy,
            package: c.package,
            trace: c.trace,
        })
        .collect();
    Ok(Json(AppPaths {
        items,
        total,
        devices,
    }))
}

/// Leaves in one device's trace what every device of its path has.
fn shared(t: &mut Trace, programs: Option<Vec<Program>>) {
    t.programs = programs;
    t.app_key = String::new();
    t.by = None;
    t.installed_at = None;
    t.touched = None;
    t.places = None;
    t.origin = None;
    if let Some(i) = &mut t.installer {
        i.parents = vec![];
    }
    if let Some(f) = &mut t.first {
        f.at = None;
    }
    // Devices see the updates in between or not; whether another signer was among them is shared.
    let other = t.updates.iter().any(|u| u.same_signer == Some(false));
    if let Some(mut last) = t.updates.pop() {
        last.from = t.first.as_ref().and_then(|f| f.version.clone());
        last.same_signer = if other { Some(false) } else { last.same_signer };
        t.updates = vec![last];
    }
}

/// The package MyDM installed and the version it had then.
fn installed(t: &Trace) -> (Option<&str>, Option<&str>) {
    match &t.first {
        Some(f) => (f.sha256.as_deref(), f.version.as_deref()),
        None => (
            t.installer.as_ref().and_then(|i| i.sha256.as_deref()),
            t.version.as_deref(),
        ),
    }
}

fn missing(c: &Chain) -> Vec<&'static str> {
    let installer = installed(&c.trace).0.is_some();
    [
        // A package without a feed was uploaded: that is known.
        ("feed", c.feed.is_some() || c.package.is_some()),
        ("policy", c.policy.is_some()),
        ("installer", installer),
        ("programs", c.trace.programs.is_some()),
    ]
    .into_iter()
    .filter_map(|(step, known)| (!known).then_some(step))
    .collect()
}

/// In what a path isn't like the most common one. Another version has another installer and other
/// programs anyway, so those are named only where the versions are the same.
fn differs(c: &Chain, usual: &Chain) -> Vec<PathDifference> {
    let mut out = vec![];
    let mut add = |kind| {
        out.push(PathDifference {
            kind,
            programs: vec![],
            programs_total: None,
        })
    };
    let feed = |c: &Chain| c.feed.as_ref().map(|f| (f.feed_id, f.package_id.clone()));
    // Uploaded by hand counts as another source than a feed.
    if c.package.is_some() && usual.package.is_some() && feed(c) != feed(usual) {
        add("feed");
    }
    if let (Some(a), Some(b)) = (&c.policy, &usual.policy) {
        if a.id != b.id {
            add("policy");
        } else if a.version != b.version {
            add("policy_version");
        }
    }
    let ((sha, version), (usual_sha, usual_version)) =
        (installed(&c.trace), installed(&usual.trace));
    let known_other = |a: Option<&str>, b: Option<&str>| a.is_some() && b.is_some() && a != b;
    let other_install = known_other(version, usual_version);
    let other_now = known_other(c.trace.version.as_deref(), usual.trace.version.as_deref());
    if other_install || other_now {
        add("version");
    }
    if !other_install && known_other(sha, usual_sha) {
        add("installer");
    }
    if c.traced && c.trace.first.is_some() != usual.trace.first.is_some() {
        add("updated");
    }
    if !other_now {
        if let (Some(a), Some(b)) = (&c.trace.programs, &usual.trace.programs) {
            let mut programs = compare_programs(a, b);
            if !programs.is_empty() {
                let total = programs.len();
                programs.truncate(NAMED_MAX);
                out.push(PathDifference {
                    kind: "programs",
                    programs,
                    programs_total: Some(total),
                });
            }
        }
    }
    out
}

fn compare_programs(a: &[Program], usual: &[Program]) -> Vec<ProgramDifference> {
    let by_path = |l: &[Program]| -> BTreeMap<String, Option<String>> {
        l.iter()
            .map(|p| (p.path.clone(), p.sha256.clone()))
            .collect()
    };
    let (a, usual) = (by_path(a), by_path(usual));
    let mut out = vec![];
    let mut add = |path: &String, change| {
        out.push(ProgramDifference {
            path: path.clone(),
            change,
        })
    };
    for (path, sha) in &a {
        match usual.get(path) {
            None => add(path, "added"),
            Some(u) if sha.is_some() && u.is_some() && sha != u => add(path, "changed"),
            Some(_) => {}
        }
    }
    for path in usual.keys().filter(|p| !a.contains_key(*p)) {
        add(path, "missing");
    }
    // Another program under the same name says the most.
    out.sort_by_key(|d| match d.change {
        "changed" => 0,
        "added" => 1,
        _ => 2,
    });
    out
}

/// A device of one path.
#[derive(Debug, Serialize, FromRow)]
pub struct PathDevice {
    pub device_id: Uuid,
    pub hostname: Option<String>,
    /// When MyDM installed the app, where the device reports it.
    pub installed_at: Option<DateTime<Utc>>,
    /// When something else last updated it.
    pub updated_at: Option<DateTime<Utc>>,
}

/// Answer of `GET /api/v1/apps/{id}/provenance/paths/{key}/devices`.
#[derive(Debug, Serialize)]
pub struct PathDevices {
    pub items: Vec<PathDevice>,
    /// Every device of the path that matches the search.
    pub total: i64,
}

#[derive(Deserialize)]
pub struct DevicesQuery {
    /// Part of a device's name, serial number or asset tag.
    q: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

/// `GET /api/v1/apps/{id}/provenance/paths/{key}/devices`: the devices an app got onto in one way,
/// by name. Empty when no device has that way any more.
pub async fn devices(
    State(st): State<AppState>,
    Path((id, key)): Path<(Uuid, String)>,
    Query(q): Query<DevicesQuery>,
) -> ApiResult<Json<PathDevices>> {
    if key.len() != 32 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::NotFound);
    }
    check_len("q", q.q.as_deref(), 200)?;
    app_known(&st, id).await?;
    let like =
        q.q.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("%{}%", mdm_db::feed_packages::like_escape(s)));
    let found = format!(
        "{}, found AS (
            SELECT p.device_id, p.hostname, max(p.installed_at) AS installed_at,
                   max(p.updated_at) AS updated_at
              FROM paths p JOIN devices d ON d.id = p.device_id AND d.tenant_id = $1
             WHERE p.key = $4
               AND ($5::text IS NULL OR d.hostname ILIKE $5 OR d.reported_hostname ILIKE $5
                    OR d.serial ILIKE $5 OR d.asset_tag ILIKE $5)
             GROUP BY p.device_id, p.hostname
         )",
        installs()
    );
    let mut tx = reading(&st).await?;
    let items = sqlx::query_as(&format!(
        "{found} SELECT * FROM found ORDER BY lower(hostname) NULLS LAST, device_id
          LIMIT $6 OFFSET $7"
    ))
    .bind(st.tenant_id)
    .bind(id)
    .bind(scope())
    .bind(&key)
    .bind(&like)
    .bind(page_limit(q.limit))
    .bind(page_offset(q.offset))
    .fetch_all(&mut *tx)
    .await?;
    let total = sqlx::query_scalar(&format!("{found} SELECT count(*) FROM found"))
        .bind(st.tenant_id)
        .bind(id)
        .bind(scope())
        .bind(&key)
        .bind(&like)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(PathDevices { items, total }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mdm_core::provenance::{FirstInstall, Installer, Update};

    fn chain(version: &str, sha: &str, programs: &[(&str, &str)]) -> Chain {
        Chain {
            device_id: Uuid::nil(),
            hostname: None,
            traced: true,
            feed: None,
            app: None,
            policy: None,
            package: None,
            trace: Trace {
                version: Some(version.into()),
                installer: Some(Installer {
                    sha256: Some(sha.into()),
                    ..Default::default()
                }),
                programs: Some(
                    programs
                        .iter()
                        .map(|(path, sha)| Program {
                            path: (*path).into(),
                            sha256: Some((*sha).into()),
                            later: false,
                            scan: None,
                            signed: None,
                        })
                        .collect(),
                ),
                ..Default::default()
            },
        }
    }

    fn kinds(c: &Chain, usual: &Chain) -> Vec<&'static str> {
        differs(c, usual).iter().map(|d| d.kind).collect()
    }

    #[test]
    fn names_what_differs_once() {
        let usual = chain("2", "a", &[("7z.exe", "1"), ("7zG.exe", "2")]);
        assert!(kinds(&usual, &usual).is_empty());
        // Another version explains its installer and programs.
        assert_eq!(
            kinds(&chain("1", "b", &[("7z.exe", "0")]), &usual),
            ["version"]
        );
        // The same version from another installer doesn't.
        let odd = chain("2", "b", &[("7z.exe", "9"), ("x.exe", "3")]);
        let d = differs(&odd, &usual);
        assert_eq!(kinds(&odd, &usual), ["installer", "programs"]);
        let named: Vec<_> = d[1]
            .programs
            .iter()
            .map(|p| (p.path.as_str(), p.change))
            .collect();
        assert_eq!(
            named,
            [
                ("7z.exe", "changed"),
                ("x.exe", "added"),
                ("7zG.exe", "missing")
            ]
        );
        assert_eq!(d[1].programs_total, Some(3));
    }

    #[test]
    fn what_was_not_reported_is_missing_and_never_a_difference() {
        let usual = chain("2", "a", &[("7z.exe", "1")]);
        let mut old = chain("2", "a", &[]);
        old.traced = false;
        old.trace.installer = None;
        old.trace.programs = None;
        assert!(kinds(&old, &usual).is_empty());
        assert_eq!(missing(&old), ["feed", "policy", "installer", "programs"]);
        assert_eq!(missing(&usual), ["feed", "policy"]);
    }

    #[test]
    fn an_entry_shows_nothing_of_one_device() {
        let at = Utc::now();
        let update = |from: &str, to: &str, same| Update {
            from: Some(from.into()),
            to: to.into(),
            at,
            same_signer: Some(same),
            signers: vec![],
        };
        let mut t = chain("4", "a", &[]).trace;
        t.by = Some("lab".into());
        t.installed_at = Some(at);
        t.app_key = "win:S-1-5-21".into();
        t.first = Some(FirstInstall {
            app_id: Uuid::nil(),
            version: Some("1".into()),
            at: Some(at),
            sha256: None,
            policy: None,
        });
        t.updates = vec![update("1", "2", false), update("2", "4", true)];
        shared(&mut t, None);
        assert_eq!((t.by, t.installed_at, t.app_key.as_str()), (None, None, ""));
        assert_eq!(t.first.unwrap().at, None);
        assert_eq!(t.updates.len(), 1);
        let u = &t.updates[0];
        assert_eq!((u.from.as_deref(), u.to.as_str()), (Some("1"), "4"));
        assert_eq!(u.same_signer, Some(false), "a warning is never hidden");
    }
}
