// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Application allow and block lists (PLAN.md, "Application allow and block lists (app control)").
//!
//! - `app_lists` with their editable draft (`app_list_entries`), immutable published versions
//!   (`app_list_versions`), auto-approve rules (`app_list_rules`) and the approval state of each
//!   program (`app_list_decisions`, insert-only, newest row wins);
//! - what devices report: runs per program and day (`app_control_observations`), events
//!   (`app_control_events`), per-device training runs (`app_control_training`) and users' approval
//!   requests (`app_control_requests`).
//!
//! Every query filters by tenant; callers write the audit entry in the same transaction.

use chrono::{DateTime, Duration, NaiveDate, Utc};
use mdm_core::app_control::{
    Entry, Event, Observation, ProgramIdentity, RequestDecision, RequestState, Rule,
};
use serde::Serialize;
use serde_json::Value;
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

// ---------------------------------------------------------------------------------------------
// Lists
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct AppList {
    pub id: Uuid,
    pub name: String,
    pub platform: String,
    pub kind: String,
    pub description: Option<String>,
    pub publish_mode: String,
    pub auto_link: bool,
    pub created_at: DateTime<Utc>,
    pub created_by: String,
    pub updated_at: DateTime<Utc>,
    /// Entries in the draft.
    #[sqlx(default)]
    pub entries: i64,
    /// Newest published version.
    #[sqlx(default)]
    pub version: Option<i32>,
    /// The draft differs from the newest version (or nothing is published yet).
    #[sqlx(default)]
    pub unpublished: bool,
}

const LIST_COLS: &str = "l.id, l.name, l.platform, l.kind, l.description, l.publish_mode, l.auto_link, \
    l.created_at, l.created_by, l.updated_at, \
    (SELECT count(*) FROM app_list_entries e WHERE e.list_id = l.id) AS entries, \
    (SELECT max(version) FROM app_list_versions v WHERE v.list_id = l.id) AS version, \
    l.updated_at > COALESCE((SELECT max(created_at) FROM app_list_versions v WHERE v.list_id = l.id), \
                            '-infinity'::timestamptz) AS unpublished";

#[allow(clippy::too_many_arguments)]
pub async fn create_list(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    name: &str,
    platform: &str,
    kind: &str,
    description: Option<&str>,
    actor: &str,
) -> sqlx::Result<AppList> {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO app_lists (id, tenant_id, name, platform, kind, description, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(name)
    .bind(platform)
    .bind(kind)
    .bind(description)
    .bind(actor)
    .execute(&mut *conn)
    .await?;
    Ok(get_list(conn, tenant_id, id).await?.expect("just inserted"))
}

pub async fn get_list(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<AppList>> {
    sqlx::query_as(&format!(
        "SELECT {LIST_COLS} FROM app_lists l
          WHERE l.tenant_id = $1 AND l.id = $2 AND l.deleted_at IS NULL"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(conn)
    .await
}

pub async fn lists(
    ex: impl sqlx::PgExecutor<'_>,
    tenant_id: Uuid,
    platform: Option<&str>,
) -> sqlx::Result<Vec<AppList>> {
    sqlx::query_as(&format!(
        "SELECT {LIST_COLS} FROM app_lists l
          WHERE l.tenant_id = $1 AND l.deleted_at IS NULL AND ($2::text IS NULL OR l.platform = $2)
          ORDER BY lower(l.name)"
    ))
    .bind(tenant_id)
    .bind(platform)
    .fetch_all(ex)
    .await
}

pub async fn update_list(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    name: Option<&str>,
    description: Option<Option<&str>>,
    publish_mode: Option<&str>,
    auto_link: Option<bool>,
) -> sqlx::Result<bool> {
    let set_desc = description.is_some();
    let desc = description.flatten();
    let r = sqlx::query(
        "UPDATE app_lists SET
            name = COALESCE($3, name),
            description = CASE WHEN $4 THEN $5 ELSE description END,
            publish_mode = COALESCE($6, publish_mode),
            auto_link = COALESCE($7, auto_link)
          WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(name)
    .bind(set_desc)
    .bind(desc)
    .bind(publish_mode)
    .bind(auto_link)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Soft delete: published versions stay, since signed policies name them.
pub async fn delete_list(conn: &mut PgConnection, tenant_id: Uuid, id: Uuid) -> sqlx::Result<bool> {
    let r = sqlx::query(
        "UPDATE app_lists SET deleted_at = now(), name = name || ' (deleted ' || id || ')'
          WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL",
    )
    .bind(tenant_id)
    .bind(id)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

async fn touch(conn: &mut PgConnection, list_id: Uuid) -> sqlx::Result<()> {
    // clock_timestamp: later than a version published earlier in the same transaction.
    sqlx::query("UPDATE app_lists SET updated_at = clock_timestamp() WHERE id = $1")
        .bind(list_id)
        .execute(conn)
        .await?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Draft entries
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct EntryRow {
    pub id: String,
    pub name: String,
    pub action: String,
    pub rule: Json<Rule>,
    pub app_key: Option<String>,
    pub notify_on_use: bool,
    pub notify_on_block: bool,
    pub source: String,
    pub links: Json<Vec<Rule>>,
    pub app_source_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub created_by: String,
    /// The catalog category of the tracked app the entry came from (`app_source_id`), if any;
    /// for the console's category filter, never in policies.
    #[sqlx(default)]
    pub category: Option<String>,
}

impl EntryRow {
    /// The entries that go into policies: the entry itself, then one per linked identity
    /// (`<id>~<n>`), all with the same name and flags.
    pub fn to_entries(&self) -> Vec<Entry> {
        let action = if self.action == "block" {
            mdm_core::app_control::Action::Block
        } else {
            mdm_core::app_control::Action::Allow
        };
        let mk = |id: String, rule: &Rule| Entry {
            id,
            name: self.name.clone(),
            action,
            rule: rule.clone(),
            app_key: self.app_key.clone(),
            notify_on_use: self.notify_on_use,
            notify_on_block: self.notify_on_block,
        };
        let mut out = vec![mk(self.id.clone(), &self.rule.0)];
        for (i, r) in self.links.0.iter().enumerate() {
            out.push(mk(format!("{}~{}", self.id, i + 1), r));
        }
        out
    }
}

pub async fn entries(conn: &mut PgConnection, list_id: Uuid) -> sqlx::Result<Vec<EntryRow>> {
    sqlx::query_as(
        "SELECT e.id, e.name, e.action, e.rule, e.app_key, e.notify_on_use, e.notify_on_block,
                e.source, e.links, e.app_source_id, e.created_at, e.created_by, a.category
           FROM app_list_entries e
           LEFT JOIN app_sources s ON s.id = e.app_source_id
           LEFT JOIN apps a ON a.tenant_id = s.tenant_id AND a.id = s.app_id
          WHERE e.list_id = $1 ORDER BY lower(e.name), e.id",
    )
    .bind(list_id)
    .fetch_all(conn)
    .await
}

pub struct NewEntry<'a> {
    pub name: &'a str,
    pub action: &'a str,
    pub rule: &'a Rule,
    pub app_key: Option<&'a str>,
    pub notify_on_use: bool,
    pub notify_on_block: bool,
    pub source: &'a str,
    pub app_source_id: Option<Uuid>,
}

/// Adds an entry unless the same rule is already on the list (returns the existing id then).
pub async fn add_entry(
    conn: &mut PgConnection,
    list_id: Uuid,
    e: NewEntry<'_>,
    actor: &str,
) -> sqlx::Result<(String, bool)> {
    let rule = serde_json::to_value(e.rule).unwrap_or(Value::Null);
    if let Some((id,)) = sqlx::query_as::<_, (String,)>(
        "SELECT id FROM app_list_entries
          WHERE list_id = $1 AND (rule = $2 OR links @> jsonb_build_array($2::jsonb)) LIMIT 1",
    )
    .bind(list_id)
    .bind(&rule)
    .fetch_optional(&mut *conn)
    .await?
    {
        return Ok((id, false));
    }
    let id = short_id();
    sqlx::query(
        "INSERT INTO app_list_entries
            (list_id, id, name, action, rule, app_key, notify_on_use, notify_on_block, source,
             app_source_id, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
    )
    .bind(list_id)
    .bind(&id)
    .bind(e.name)
    .bind(e.action)
    .bind(&rule)
    .bind(e.app_key)
    .bind(e.notify_on_use)
    .bind(e.notify_on_block)
    .bind(e.source)
    .bind(e.app_source_id)
    .bind(actor)
    .execute(&mut *conn)
    .await?;
    touch(conn, list_id).await?;
    Ok((id, true))
}

/// Adds an allow entry with several identities, whatever else is on the list; its ID.
pub async fn add_with_links(
    conn: &mut PgConnection,
    list_id: Uuid,
    name: &str,
    rule: &Rule,
    links: &[Rule],
    source: &str,
    actor: &str,
) -> sqlx::Result<String> {
    let id = short_id();
    sqlx::query(
        "INSERT INTO app_list_entries (list_id, id, name, action, rule, links, source, created_by)
         VALUES ($1, $2, $3, 'allow', $4, $5, $6, $7)",
    )
    .bind(list_id)
    .bind(&id)
    .bind(name)
    .bind(Json(rule))
    .bind(Json(links))
    .bind(source)
    .bind(actor)
    .execute(&mut *conn)
    .await?;
    touch(conn, list_id).await?;
    Ok(id)
}

/// Replaces an entry's linked identities, keeping its ID.
pub async fn set_links(
    conn: &mut PgConnection,
    list_id: Uuid,
    id: &str,
    links: &[Rule],
) -> sqlx::Result<()> {
    sqlx::query("UPDATE app_list_entries SET links = $3 WHERE list_id = $1 AND id = $2")
        .bind(list_id)
        .bind(id)
        .bind(Json(links))
        .execute(&mut *conn)
        .await?;
    touch(conn, list_id).await
}

fn short_id() -> String {
    Uuid::new_v4().simple().to_string()[..12].to_string()
}

#[allow(clippy::too_many_arguments)]
pub async fn update_entry(
    conn: &mut PgConnection,
    list_id: Uuid,
    id: &str,
    name: Option<&str>,
    rule: Option<&Rule>,
    notify_on_use: Option<bool>,
    notify_on_block: Option<bool>,
    app_source_id: Option<Option<Uuid>>,
) -> sqlx::Result<bool> {
    let rule = rule.map(|r| serde_json::to_value(r).unwrap_or(Value::Null));
    let r = sqlx::query(
        "UPDATE app_list_entries SET
            name = COALESCE($3, name), rule = COALESCE($4, rule),
            notify_on_use = COALESCE($5, notify_on_use),
            notify_on_block = COALESCE($6, notify_on_block),
            app_source_id = CASE WHEN $7 THEN $8 ELSE app_source_id END
          WHERE list_id = $1 AND id = $2",
    )
    .bind(list_id)
    .bind(id)
    .bind(name)
    .bind(rule)
    .bind(notify_on_use)
    .bind(notify_on_block)
    .bind(app_source_id.is_some())
    .bind(app_source_id.flatten())
    .execute(&mut *conn)
    .await?;
    if r.rows_affected() == 1 {
        touch(conn, list_id).await?;
    }
    Ok(r.rows_affected() == 1)
}

/// Links another identity to an entry; false when the entry doesn't exist.
pub async fn link_rule(
    conn: &mut PgConnection,
    list_id: Uuid,
    id: &str,
    rule: &Rule,
) -> sqlx::Result<bool> {
    let rule = serde_json::to_value(rule).unwrap_or(Value::Null);
    let r = sqlx::query(
        "UPDATE app_list_entries SET links = links || jsonb_build_array($3::jsonb)
          WHERE list_id = $1 AND id = $2 AND rule <> $3 AND NOT links @> jsonb_build_array($3::jsonb)",
    )
    .bind(list_id)
    .bind(id)
    .bind(&rule)
    .execute(&mut *conn)
    .await?;
    if r.rows_affected() == 1 {
        touch(conn, list_id).await?;
        return Ok(true);
    }
    Ok(sqlx::query_as::<_, (i64,)>(
        "SELECT count(*) FROM app_list_entries WHERE list_id = $1 AND id = $2",
    )
    .bind(list_id)
    .bind(id)
    .fetch_one(conn)
    .await?
    .0 == 1)
}

pub async fn remove_entry(conn: &mut PgConnection, list_id: Uuid, id: &str) -> sqlx::Result<bool> {
    let r = sqlx::query("DELETE FROM app_list_entries WHERE list_id = $1 AND id = $2")
        .bind(list_id)
        .bind(id)
        .execute(&mut *conn)
        .await?;
    if r.rows_affected() == 1 {
        touch(conn, list_id).await?;
    }
    Ok(r.rows_affected() == 1)
}

// ---------------------------------------------------------------------------------------------
// Versions
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Version {
    pub list_id: Uuid,
    pub version: i32,
    pub entries: Json<Vec<Entry>>,
    pub note: Option<String>,
    pub created_at: DateTime<Utc>,
    pub created_by: String,
}

/// Snapshots the draft as the next version.
pub async fn publish(
    conn: &mut PgConnection,
    list_id: Uuid,
    note: Option<&str>,
    actor: &str,
) -> sqlx::Result<Version> {
    // Serialise publishes of one list.
    sqlx::query("SELECT id FROM app_lists WHERE id = $1 FOR UPDATE")
        .bind(list_id)
        .execute(&mut *conn)
        .await?;
    let rows = entries(conn, list_id).await?;
    let all: Vec<Entry> = rows.iter().flat_map(EntryRow::to_entries).collect();
    sqlx::query_as(
        "INSERT INTO app_list_versions (list_id, version, entries, note, created_by)
         VALUES ($1, COALESCE((SELECT max(version) FROM app_list_versions WHERE list_id = $1), 0) + 1,
                 $2, $3, $4)
         RETURNING list_id, version, entries, note, created_at, created_by",
    )
    .bind(list_id)
    .bind(Json(&all))
    .bind(note)
    .bind(actor)
    .fetch_one(conn)
    .await
}

/// A version, or the newest when `version` is `None`. Only lists of this tenant.
pub async fn version(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    list_id: Uuid,
    version: Option<i32>,
) -> sqlx::Result<Option<(AppList, Version)>> {
    let Some(list) = get_list(&mut *conn, tenant_id, list_id).await? else {
        return Ok(None);
    };
    let v: Option<Version> = sqlx::query_as(
        "SELECT list_id, version, entries, note, created_at, created_by FROM app_list_versions
          WHERE list_id = $1 AND ($2::int IS NULL OR version = $2)
          ORDER BY version DESC LIMIT 1",
    )
    .bind(list_id)
    .bind(version)
    .fetch_optional(conn)
    .await?;
    Ok(v.map(|v| (list, v)))
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct VersionSummary {
    pub version: i32,
    pub entries: i32,
    pub note: Option<String>,
    pub created_at: DateTime<Utc>,
    pub created_by: String,
}

pub async fn versions(
    ex: impl sqlx::PgExecutor<'_>,
    list_id: Uuid,
) -> sqlx::Result<Vec<VersionSummary>> {
    sqlx::query_as(
        "SELECT version, jsonb_array_length(entries) AS entries, note, created_at, created_by
           FROM app_list_versions WHERE list_id = $1 ORDER BY version DESC",
    )
    .bind(list_id)
    .fetch_all(ex)
    .await
}

/// Every block entry of every list of the tenant (newest version), for "blocked elsewhere".
pub async fn all_block_rules(pool: &PgPool, tenant_id: Uuid) -> sqlx::Result<Vec<Rule>> {
    let rows: Vec<(Json<Vec<Entry>>,)> = sqlx::query_as(
        "SELECT DISTINCT ON (v.list_id) v.entries FROM app_list_versions v
           JOIN app_lists l ON l.id = v.list_id
          WHERE l.tenant_id = $1 AND l.deleted_at IS NULL
          ORDER BY v.list_id, v.version DESC",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .flat_map(|(e,)| e.0)
        .filter(|e| e.action == mdm_core::app_control::Action::Block)
        .map(|e| e.rule)
        .collect())
}

// ---------------------------------------------------------------------------------------------
// Auto-approve rules and decisions
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct RuleRow {
    pub id: Uuid,
    pub rule: Json<mdm_core::app_control::AutoRule>,
    pub created_at: DateTime<Utc>,
    pub created_by: String,
}

pub async fn auto_rules(conn: &mut PgConnection, list_id: Uuid) -> sqlx::Result<Vec<RuleRow>> {
    sqlx::query_as(
        "SELECT id, rule, created_at, created_by FROM app_list_rules WHERE list_id = $1 ORDER BY created_at",
    )
    .bind(list_id)
    .fetch_all(conn)
    .await
}

pub async fn add_auto_rule(
    conn: &mut PgConnection,
    list_id: Uuid,
    rule: &mdm_core::app_control::AutoRule,
    actor: &str,
) -> sqlx::Result<Uuid> {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO app_list_rules (id, list_id, rule, created_by) VALUES ($1, $2, $3, $4)",
    )
    .bind(id)
    .bind(list_id)
    .bind(Json(rule))
    .bind(actor)
    .execute(conn)
    .await?;
    Ok(id)
}

pub async fn remove_auto_rule(
    conn: &mut PgConnection,
    list_id: Uuid,
    id: Uuid,
) -> sqlx::Result<bool> {
    let r = sqlx::query("DELETE FROM app_list_rules WHERE list_id = $1 AND id = $2")
        .bind(list_id)
        .bind(id)
        .execute(conn)
        .await?;
    Ok(r.rows_affected() == 1)
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Decision {
    pub identity_key: String,
    pub state: String,
    pub rule: Option<Json<Rule>>,
    pub via: String,
    pub decided_by: String,
    pub at: DateTime<Utc>,
}

#[allow(clippy::too_many_arguments)]
pub async fn decide(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    list_id: Uuid,
    identity_key: &str,
    state: &str,
    rule: Option<&Rule>,
    via: &str,
    actor: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO app_list_decisions (tenant_id, list_id, identity_key, state, rule, via, decided_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(tenant_id)
    .bind(list_id)
    .bind(identity_key)
    .bind(state)
    .bind(rule.map(Json))
    .bind(via)
    .bind(actor)
    .execute(conn)
    .await?;
    Ok(())
}

/// The current decision per program for a list.
pub async fn decisions(conn: &mut PgConnection, list_id: Uuid) -> sqlx::Result<Vec<Decision>> {
    sqlx::query_as(
        "SELECT DISTINCT ON (identity_key) identity_key, state, rule, via, decided_by, at
           FROM app_list_decisions WHERE list_id = $1 ORDER BY identity_key, id DESC",
    )
    .bind(list_id)
    .fetch_all(conn)
    .await
}

// ---------------------------------------------------------------------------------------------
// Observations
// ---------------------------------------------------------------------------------------------

/// Adds a device's observations (counts add up; first/last widen). Returns how many were stored.
/// The identity key an observation is stored under: its quiet group's (`quiet:<group>`, one row
/// per group and day however many builds it covers), or the program's own.
pub fn observation_key(o: &Observation) -> String {
    match &o.quiet {
        Some(q) if q.why != mdm_core::quiet::Why::LeftLocation => format!("quiet:{}", q.group),
        _ => o.program.group_key(),
    }
}

/// Store a device's observations. `max_new_per_day` caps the new rows a device adds per day (the
/// server's own budget, a backstop for older agents and misbehaving devices): rows beyond it are
/// not stored but counted in the day's summary under the rule `server_budget`. Rows already
/// there still take their counts.
pub async fn add_observations(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    obs: &[Observation],
    now: DateTime<Utc>,
    max_new_per_day: i64,
) -> sqlx::Result<usize> {
    let mut n = 0;
    let mut rows_today: std::collections::HashMap<NaiveDate, i64> = Default::default();
    for o in obs {
        // A day more than two days ahead or older than the retention is a wrong clock: dropped.
        let today = now.date_naive();
        if o.day > today + Duration::days(2) || o.day < today - Duration::days(400) {
            continue;
        }
        let key = observation_key(o);
        if let std::collections::hash_map::Entry::Vacant(e) = rows_today.entry(o.day) {
            let c: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM app_control_observations WHERE device_id = $1 AND day = $2",
            )
            .bind(device_id)
            .bind(o.day)
            .fetch_one(&mut *conn)
            .await?;
            e.insert(c);
        }
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM app_control_observations
                             WHERE device_id = $1 AND day = $2 AND identity_key = $3)",
        )
        .bind(device_id)
        .bind(o.day)
        .bind(&key)
        .fetch_one(&mut *conn)
        .await?;
        let count = rows_today.get_mut(&o.day).expect("filled above");
        if !exists && *count >= max_new_per_day {
            add_summary(
                conn,
                tenant_id,
                device_id,
                &mdm_core::quiet::QuietSummary {
                    day: o.day,
                    rule: "server_budget".into(),
                    groups: 1,
                    files: 1,
                    runs: o.runs,
                },
            )
            .await?;
            continue;
        }
        if !exists {
            *count += 1;
        }
        let first = o.first_seen.unwrap_or(now).min(now);
        let last = o.last_seen.unwrap_or(now).min(now);
        sqlx::query(
            "INSERT INTO app_control_observations
                (tenant_id, device_id, day, identity_key, program, runs, blocked, installed_only,
                 first_seen, last_seen, quiet)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
             ON CONFLICT (device_id, day, identity_key) DO UPDATE SET
                program = EXCLUDED.program,
                runs = app_control_observations.runs + EXCLUDED.runs,
                blocked = app_control_observations.blocked + EXCLUDED.blocked,
                installed_only = app_control_observations.installed_only AND EXCLUDED.installed_only,
                first_seen = LEAST(app_control_observations.first_seen, EXCLUDED.first_seen),
                last_seen = GREATEST(app_control_observations.last_seen, EXCLUDED.last_seen),
                quiet = COALESCE(EXCLUDED.quiet, app_control_observations.quiet)",
        )
        .bind(tenant_id)
        .bind(device_id)
        .bind(o.day)
        .bind(&key)
        .bind(Json(&o.program))
        .bind(o.runs as i64)
        .bind(o.blocked as i64)
        .bind(o.installed_only)
        .bind(first)
        .bind(last)
        .bind(o.quiet.as_ref().map(Json))
        .execute(&mut *conn)
        .await?;
        n += 1;
    }
    Ok(n)
}

/// Add a device's daily summary of what quiet reporting counted without reporting.
pub async fn add_summary(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    s: &mdm_core::quiet::QuietSummary,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO app_control_quiet_summary (tenant_id, device_id, day, rule, groups, files, runs)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (device_id, day, rule) DO UPDATE SET
            groups = GREATEST(app_control_quiet_summary.groups, EXCLUDED.groups),
            files = app_control_quiet_summary.files + EXCLUDED.files,
            runs = app_control_quiet_summary.runs + EXCLUDED.runs",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(s.day)
    .bind(s.rule.chars().take(60).collect::<String>())
    .bind(s.groups as i64)
    .bind(s.files as i64)
    .bind(s.runs as i64)
    .execute(conn)
    .await?;
    Ok(())
}

/// Quiet reporting across the fleet since a day: per rule, the devices, groups reported, and what
/// was counted without reporting.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct QuietRuleRow {
    pub rule: String,
    pub devices: i64,
    pub groups_reported: i64,
    pub runs_reported: i64,
    pub groups_counted: i64,
    pub files_counted: i64,
    pub runs_counted: i64,
}

pub async fn quiet_by_rule(
    pool: &PgPool,
    tenant_id: Uuid,
    since: NaiveDate,
) -> sqlx::Result<Vec<QuietRuleRow>> {
    sqlx::query_as(
        "WITH r AS (
            SELECT o.quiet->>'rule' AS rule, o.device_id, o.identity_key, o.runs
              FROM app_control_observations o
             WHERE o.tenant_id = $1 AND o.day >= $2 AND o.quiet IS NOT NULL
         ), s AS (
            SELECT rule, device_id, groups, files, runs FROM app_control_quiet_summary
             WHERE tenant_id = $1 AND day >= $2
         ), rules AS (SELECT rule FROM r UNION SELECT rule FROM s)
         SELECT rules.rule,
                (SELECT count(DISTINCT d) FROM (SELECT device_id AS d FROM r WHERE r.rule = rules.rule
                                                 UNION SELECT device_id FROM s WHERE s.rule = rules.rule) x)::bigint AS devices,
                (SELECT count(DISTINCT identity_key) FROM r WHERE r.rule = rules.rule)::bigint AS groups_reported,
                COALESCE((SELECT sum(runs) FROM r WHERE r.rule = rules.rule), 0)::bigint AS runs_reported,
                COALESCE((SELECT sum(groups) FROM s WHERE s.rule = rules.rule), 0)::bigint AS groups_counted,
                COALESCE((SELECT sum(files) FROM s WHERE s.rule = rules.rule), 0)::bigint AS files_counted,
                COALESCE((SELECT sum(runs) FROM s WHERE s.rule = rules.rule), 0)::bigint AS runs_counted
           FROM rules ORDER BY rules.rule",
    )
    .bind(tenant_id)
    .bind(since)
    .fetch_all(pool)
    .await
}

/// The quiet groups devices reported since a day, newest first.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct QuietGroupRow {
    pub device_id: Uuid,
    pub hostname: Option<String>,
    pub identity_key: String,
    pub quiet: Json<mdm_core::quiet::QuietInfo>,
    pub program: Json<ProgramIdentity>,
    pub runs: i64,
    pub blocked: i64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

pub async fn quiet_groups(
    pool: &PgPool,
    tenant_id: Uuid,
    since: NaiveDate,
    rule: Option<&str>,
    limit: i64,
) -> sqlx::Result<Vec<QuietGroupRow>> {
    sqlx::query_as(
        "SELECT o.device_id, d.hostname, o.identity_key,
                (array_agg(o.quiet ORDER BY o.day DESC))[1] AS quiet,
                (array_agg(o.program ORDER BY o.day DESC))[1] AS program,
                sum(o.runs)::bigint AS runs, sum(o.blocked)::bigint AS blocked,
                min(o.first_seen) AS first_seen, max(o.last_seen) AS last_seen
           FROM app_control_observations o JOIN devices d ON d.id = o.device_id
          WHERE o.tenant_id = $1 AND o.day >= $2 AND o.quiet IS NOT NULL
            AND ($3::text IS NULL OR o.quiet->>'rule' = $3)
          GROUP BY o.device_id, d.hostname, o.identity_key
          ORDER BY max(o.last_seen) DESC
          LIMIT $4",
    )
    .bind(tenant_id)
    .bind(since)
    .bind(rule)
    .bind(limit)
    .fetch_all(pool)
    .await
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct SeenRow {
    pub identity_key: String,
    pub device_id: Uuid,
    pub program: Json<ProgramIdentity>,
    pub runs: i64,
    pub blocked: i64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

/// Per device and program since a day: total runs, first and last seen, the newest identity.
/// `devices`: only these (training devices, a group); `None` = all of the platform.
pub async fn seen(
    pool: &PgPool,
    tenant_id: Uuid,
    platform: Option<&str>,
    since: NaiveDate,
    devices: Option<&[Uuid]>,
    with_quiet: bool,
) -> sqlx::Result<Vec<SeenRow>> {
    sqlx::query_as(
        "SELECT o.identity_key, o.device_id,
                (array_agg(o.program ORDER BY o.day DESC))[1] AS program,
                sum(o.runs)::bigint AS runs, sum(o.blocked)::bigint AS blocked,
                min(o.first_seen) AS first_seen, max(o.last_seen) AS last_seen
           FROM app_control_observations o JOIN devices d ON d.id = o.device_id
          WHERE o.tenant_id = $1 AND o.day >= $2 AND ($3::text IS NULL OR d.platform = $3)
            AND ($4::uuid[] IS NULL OR o.device_id = ANY($4))
            AND ($5 OR o.identity_key NOT LIKE 'quiet:%')
          GROUP BY o.identity_key, o.device_id",
    )
    .bind(tenant_id)
    .bind(since)
    .bind(platform)
    .bind(devices)
    .bind(with_quiet)
    .fetch_all(pool)
    .await
}

/// Devices that sent observations since a day.
pub async fn observing_devices(
    pool: &PgPool,
    tenant_id: Uuid,
    platform: Option<&str>,
    since: NaiveDate,
) -> sqlx::Result<Vec<Uuid>> {
    let rows: Vec<(Uuid,)> = sqlx::query_as(
        "SELECT DISTINCT o.device_id FROM app_control_observations o JOIN devices d ON d.id = o.device_id
          WHERE o.tenant_id = $1 AND o.day >= $2 AND ($3::text IS NULL OR d.platform = $3)",
    )
    .bind(tenant_id)
    .bind(since)
    .bind(platform)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|r| r.0).collect())
}

/// Installed apps from inventory (`device_apps`) for the picker: one row per app with its device
/// count. Weaker identities than training (no signer or hash); the picker says so.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct InventoryApp {
    pub platform: String,
    pub app_key: String,
    pub name: String,
    pub publisher: Option<String>,
    pub versions: Vec<String>,
    pub devices: i64,
}

pub async fn inventory_apps(
    pool: &PgPool,
    tenant_id: Uuid,
    platform: Option<&str>,
    query: Option<&str>,
    limit: i64,
) -> sqlx::Result<Vec<InventoryApp>> {
    sqlx::query_as(
        "SELECT d.platform, a.app_key, max(a.name) AS name, max(a.publisher) AS publisher,
                array_remove(array_agg(DISTINCT a.version), NULL) AS versions,
                count(DISTINCT a.device_id) AS devices
           FROM device_apps a JOIN devices d ON d.id = a.device_id
          WHERE d.tenant_id = $1 AND ($2::text IS NULL OR d.platform = $2)
            AND ($3::text IS NULL OR a.name ILIKE '%' || $3 || '%' OR a.app_key ILIKE '%' || $3 || '%'
                 OR a.publisher ILIKE '%' || $3 || '%')
          GROUP BY d.platform, a.app_key
          ORDER BY count(DISTINCT a.device_id) DESC, max(a.name)
          LIMIT $4",
    )
    .bind(tenant_id)
    .bind(platform)
    .bind(query)
    .bind(limit)
    .fetch_all(pool)
    .await
}

// ---------------------------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------------------------

/// Stores events; a repeated id (a resent batch) is ignored. Returns the newly stored ones.
pub async fn add_events(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    events: &[Event],
    now: DateTime<Utc>,
) -> sqlx::Result<Vec<Event>> {
    let mut stored = vec![];
    for e in events {
        let r = sqlx::query(
            "INSERT INTO app_control_events
                (id, tenant_id, device_id, at, kind, identity_key, program, entry, reason, count,
                 mode, user_name, mechanism, quiet)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(e.id)
        .bind(tenant_id)
        .bind(device_id)
        .bind(e.at.min(now))
        .bind(e.kind.as_str())
        .bind(e.program.group_key())
        .bind(Json(&e.program))
        .bind(e.entry.as_deref())
        .bind(Json(&e.reason))
        .bind(e.count.max(1) as i32)
        .bind(e.mode.as_str())
        .bind(e.user.as_deref())
        .bind(e.mechanism.as_deref())
        .bind(e.quiet.as_ref().map(Json))
        .execute(&mut *conn)
        .await?;
        if r.rows_affected() == 1 {
            stored.push(e.clone());
        }
    }
    Ok(stored)
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct EventRow {
    pub id: Uuid,
    pub device_id: Uuid,
    pub hostname: Option<String>,
    pub device_group_id: Option<Uuid>,
    pub at: DateTime<Utc>,
    pub kind: String,
    pub identity_key: String,
    pub program: Json<ProgramIdentity>,
    pub entry: Option<String>,
    pub reason: Json<Value>,
    pub count: i32,
    pub mode: String,
    pub user_name: Option<String>,
    pub mechanism: Option<String>,
}

#[derive(Debug, Default)]
pub struct EventFilter<'a> {
    pub device_id: Option<Uuid>,
    pub group_id: Option<Uuid>,
    pub kind: Option<&'a str>,
    pub query: Option<&'a str>,
    pub groups: Option<&'a [Uuid]>,
    pub before: Option<DateTime<Utc>>,
}

pub async fn events(
    pool: &PgPool,
    tenant_id: Uuid,
    f: &EventFilter<'_>,
    limit: i64,
) -> sqlx::Result<Vec<EventRow>> {
    sqlx::query_as(
        "SELECT e.id, e.device_id, d.hostname, d.device_group_id, e.at, e.kind, e.identity_key,
                e.program, e.entry, e.reason, e.count, e.mode, e.user_name, e.mechanism
           FROM app_control_events e JOIN devices d ON d.id = e.device_id
          WHERE e.tenant_id = $1
            AND ($2::uuid IS NULL OR e.device_id = $2)
            AND ($3::uuid IS NULL OR d.device_group_id = $3)
            AND ($4::text IS NULL OR e.kind = $4)
            AND ($5::text IS NULL OR e.program::text ILIKE '%' || $5 || '%' OR d.hostname ILIKE '%' || $5 || '%')
            AND ($6::uuid[] IS NULL OR d.device_group_id = ANY($6))
            AND ($7::timestamptz IS NULL OR e.at < $7)
          ORDER BY e.at DESC LIMIT $8",
    )
    .bind(tenant_id)
    .bind(f.device_id)
    .bind(f.group_id)
    .bind(f.kind)
    .bind(f.query)
    .bind(f.groups)
    .bind(f.before)
    .bind(limit)
    .fetch_all(pool)
    .await
}

// ---------------------------------------------------------------------------------------------
// Per-device training
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct TrainingRun {
    pub id: Uuid,
    pub device_id: Uuid,
    pub started_at: DateTime<Utc>,
    pub until: DateTime<Utc>,
    pub note: Option<String>,
    pub created_by: String,
    pub command_id: Option<Uuid>,
    pub stopped_at: Option<DateTime<Utc>>,
    pub stopped_by: Option<String>,
    #[sqlx(default)]
    pub hostname: Option<String>,
}

pub async fn start_training(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    until: DateTime<Utc>,
    note: Option<&str>,
    command_id: Uuid,
    actor: &str,
) -> sqlx::Result<TrainingRun> {
    stop_training(&mut *conn, tenant_id, device_id, actor).await?;
    sqlx::query_as(
        "INSERT INTO app_control_training (id, tenant_id, device_id, until, note, command_id, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id, device_id, started_at, until, note, created_by, command_id, stopped_at, stopped_by",
    )
    .bind(Uuid::new_v4())
    .bind(tenant_id)
    .bind(device_id)
    .bind(until)
    .bind(note)
    .bind(command_id)
    .bind(actor)
    .fetch_one(conn)
    .await
}

/// Ends the device's running training run; returns whether there was one.
pub async fn stop_training(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    actor: &str,
) -> sqlx::Result<bool> {
    let r = sqlx::query(
        "UPDATE app_control_training SET stopped_at = now(), stopped_by = $3
          WHERE tenant_id = $1 AND device_id = $2 AND stopped_at IS NULL AND until > now()",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(actor)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() > 0)
}

/// Training runs, running ones first; `device_id` limits to one device.
pub async fn training_runs(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Option<Uuid>,
    limit: i64,
) -> sqlx::Result<Vec<TrainingRun>> {
    sqlx::query_as(
        "SELECT t.id, t.device_id, t.started_at, t.until, t.note, t.created_by, t.command_id,
                t.stopped_at, t.stopped_by, d.hostname
           FROM app_control_training t JOIN devices d ON d.id = t.device_id
          WHERE t.tenant_id = $1 AND ($2::uuid IS NULL OR t.device_id = $2)
          ORDER BY (t.stopped_at IS NULL AND t.until > now()) DESC, t.started_at DESC LIMIT $3",
    )
    .bind(tenant_id)
    .bind(device_id)
    .bind(limit)
    .fetch_all(pool)
    .await
}

// ---------------------------------------------------------------------------------------------
// Approval requests
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Request {
    pub id: Uuid,
    pub device_id: Uuid,
    pub hostname: Option<String>,
    pub device_group_id: Option<Uuid>,
    pub requested_at: DateTime<Utc>,
    pub received_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub identity_key: String,
    pub program: Json<ProgramIdentity>,
    pub reason: Option<String>,
    pub minutes: i32,
    pub user_name: Option<String>,
    pub status: String,
    pub decided_by: Option<String>,
    pub decided_at: Option<DateTime<Utc>>,
    pub decision_note: Option<String>,
    pub until: Option<DateTime<Utc>>,
    pub command_id: Option<Uuid>,
    pub list_id: Option<Uuid>,
}

const REQ_COLS: &str = "r.id, r.device_id, d.hostname, d.device_group_id, r.requested_at, r.received_at, \
    r.expires_at, r.identity_key, r.program, r.reason, r.minutes, r.user_name, r.status, r.decided_by, \
    r.decided_at, r.decision_note, r.until, r.command_id, r.list_id";

/// Stores new requests from a device (a repeated id is ignored); returns the new ones.
pub async fn add_requests(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    reqs: &[mdm_core::app_control::DeviceRequest],
    expiry: Duration,
    now: DateTime<Utc>,
) -> sqlx::Result<Vec<Uuid>> {
    let mut out = vec![];
    for r in reqs {
        let reason: Option<String> = r.reason.as_deref().map(|s| s.chars().take(500).collect());
        let res = sqlx::query(
            "INSERT INTO app_control_requests
                (id, tenant_id, device_id, requested_at, expires_at, identity_key, program, reason,
                 minutes, user_name)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(r.id)
        .bind(tenant_id)
        .bind(device_id)
        .bind(r.at.min(now))
        .bind(now + expiry)
        .bind(r.program.group_key())
        .bind(Json(&r.program))
        .bind(reason)
        .bind(r.minutes.clamp(1, mdm_core::app_control::ALLOW_MAX_MINUTES) as i32)
        .bind(r.user.as_deref())
        .execute(&mut *conn)
        .await?;
        if res.rows_affected() == 1 {
            out.push(r.id);
        }
    }
    Ok(out)
}

pub async fn expire_requests(conn: &mut PgConnection, tenant_id: Uuid) -> sqlx::Result<Vec<Uuid>> {
    let rows: Vec<(Uuid,)> = sqlx::query_as(
        "UPDATE app_control_requests SET status = 'expired'
          WHERE tenant_id = $1 AND status = 'pending' AND expires_at < now() RETURNING id",
    )
    .bind(tenant_id)
    .fetch_all(conn)
    .await?;
    Ok(rows.into_iter().map(|r| r.0).collect())
}

pub async fn get_request(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<Request>> {
    sqlx::query_as(&format!(
        "SELECT {REQ_COLS} FROM app_control_requests r JOIN devices d ON d.id = r.device_id
          WHERE r.tenant_id = $1 AND r.id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(conn)
    .await
}

pub async fn requests(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Option<Uuid>,
    open_only: bool,
    groups: Option<&[Uuid]>,
    limit: i64,
) -> sqlx::Result<Vec<Request>> {
    sqlx::query_as(&format!(
        "SELECT {REQ_COLS} FROM app_control_requests r JOIN devices d ON d.id = r.device_id
          WHERE r.tenant_id = $1 AND ($2::uuid IS NULL OR r.device_id = $2)
            AND (NOT $3 OR r.status = 'pending')
            AND ($4::uuid[] IS NULL OR d.device_group_id = ANY($4))
          ORDER BY (r.status = 'pending') DESC, r.requested_at DESC LIMIT $5"
    ))
    .bind(tenant_id)
    .bind(device_id)
    .bind(open_only)
    .bind(groups)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// Moves a pending request to approved or denied. `None` when it isn't pending any more.
#[allow(clippy::too_many_arguments)]
pub async fn decide_request(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    id: Uuid,
    approved: bool,
    actor: &str,
    note: Option<&str>,
    until: Option<DateTime<Utc>>,
    command_id: Option<Uuid>,
    list_id: Option<Uuid>,
) -> sqlx::Result<Option<Request>> {
    let r = sqlx::query(
        "UPDATE app_control_requests SET status = $3, decided_by = $4, decided_at = now(),
                decision_note = $5, until = $6, command_id = $7, list_id = $8
          WHERE tenant_id = $1 AND id = $2 AND status = 'pending'",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(if approved { "approved" } else { "denied" })
    .bind(actor)
    .bind(note)
    .bind(until)
    .bind(command_id)
    .bind(list_id)
    .execute(&mut *conn)
    .await?;
    if r.rows_affected() == 0 {
        return Ok(None);
    }
    get_request(conn, tenant_id, id).await
}

/// Decisions on a device's requests, for the device's next event batch (decided in the last 30
/// days, or still pending so the tray can show it).
pub async fn device_decisions(
    pool: &PgPool,
    tenant_id: Uuid,
    device_id: Uuid,
) -> sqlx::Result<Vec<RequestDecision>> {
    type Row = (Uuid, String, Option<DateTime<Utc>>, Option<String>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, status, until, decision_note FROM app_control_requests
          WHERE tenant_id = $1 AND device_id = $2
            AND (status = 'pending' OR decided_at > now() - interval '30 days'
                 OR (status = 'expired' AND expires_at > now() - interval '30 days'))
          ORDER BY requested_at DESC LIMIT 100",
    )
    .bind(tenant_id)
    .bind(device_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, status, until, message)| RequestDecision {
            id,
            state: match status.as_str() {
                "approved" => RequestState::Approved,
                "denied" => RequestState::Denied,
                "expired" => RequestState::Expired,
                "pending" => RequestState::Pending,
                _ => RequestState::Unknown,
            },
            until,
            message,
        })
        .collect())
}

/// Deletes observations and events past their retention; returns (observations, events).
pub async fn prune(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    observation_days: i64,
    event_days: i64,
) -> sqlx::Result<(u64, u64)> {
    let o = sqlx::query(
        "DELETE FROM app_control_observations WHERE tenant_id = $1 AND day < (now() - $2 * interval '1 day')::date",
    )
    .bind(tenant_id)
    .bind(observation_days as f64)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "DELETE FROM app_control_quiet_summary WHERE tenant_id = $1 AND day < (now() - $2 * interval '1 day')::date",
    )
    .bind(tenant_id)
    .bind(observation_days as f64)
    .execute(&mut *conn)
    .await?;
    let e = sqlx::query(
        "DELETE FROM app_control_events WHERE tenant_id = $1 AND at < now() - $2 * interval '1 day'",
    )
    .bind(tenant_id)
    .bind(event_days as f64)
    .execute(conn)
    .await?;
    Ok((o.rows_affected(), e.rows_affected()))
}
