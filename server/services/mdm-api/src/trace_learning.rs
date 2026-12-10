// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! New versions of approved catalog apps learnt from install traces (docs/design/
//! app-provenance-tracing.md, "Learnt traces in policy"; security path: with `update_policies` the
//! server signs policies that allow more programs).
//!
//! Every 15 minutes [`round`] counts, for an allow list with the `trace` rule, which programs the
//! devices report for each version of the apps approved on the list. A version most devices agree
//! on for long enough becomes one entry of file hashes. It is held for an admin instead when the
//! signer or the source changed or there is nothing to compare it with ([`reasons`]).
//!
//! What the server does by itself is narrow: it publishes the list, and moves a policy, only when
//! the difference is nothing but entries made here ([`Own::only`]); a change somebody made by hand
//! or that waits for a person with more rights is never carried along. A policy with a draft, and
//! groups on an older version, stay where they are.

use crate::app_approve::{lock, may_publish, removed_apps};
use crate::app_block::{block_lists, blocks};
use crate::app_control::{publish_in, unscoped};
use crate::policy::{sign_group_assignments, sign_settings};
use crate::rbac::actor;
use crate::AppState;
use axum::extract::{Path, State};
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use mdm_core::app_control::{
    compare_versions, is_remote_access, Action, AutoRule, Entry, ProgramIdentity, Rule, RuleKind,
    DESKTOP_SETTING,
};
use mdm_core::policy::Setting;
use mdm_core::provenance::{Channel, Fact, FactKind, Sample, Trace};
use mdm_db::trace_learning::{self as db, Learnt, Program};
use mdm_db::{app_control as lists, audit, policies};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use uuid::Uuid;

/// Who is named in the audit log and as publisher.
const ACTOR: &str = "system:trace-learning";
/// The source of the entries made here.
pub(crate) const SOURCE: &str = "auto:trace";
/// Versions of one app that keep their entry even when no device has them any more.
const KEEP: usize = 2;
/// The most versions followed per app, and files per version.
const MAX_VERSIONS: usize = 20;
const MAX_FILES: usize = 40;
/// A version nobody reports any more and that was never learnt is forgotten after this.
const FORGET_DAYS: i64 = 90;

/// The numbers of the list's rule.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Needs {
    /// Devices needed now: the rule's number, or what `platform_percent` comes to.
    pub min_devices: u32,
    /// Share of all devices of the platform, when the rule has that instead of a number.
    pub platform_percent: Option<u32>,
    pub min_percent: u32,
    pub min_days: u32,
    pub update_policies: bool,
}

/// `percent` of `devices`, rounded up. Never one device alone, however small the fleet.
fn of_platform(devices: i64, percent: u32) -> u32 {
    let n = (devices.max(0) as u64 * u64::from(percent)).div_ceil(100);
    u32::try_from(n).unwrap_or(u32::MAX).max(2)
}

async fn needs(conn: &mut sqlx::PgConnection, list: Uuid) -> sqlx::Result<Option<Needs>> {
    let rules = lists::auto_rules(conn, list).await?;
    let Some(mut n) = rules.into_iter().find_map(|r| match r.rule.0 {
        AutoRule::Trace {
            min_devices,
            platform_percent,
            min_percent,
            min_days,
            update_policies,
        } => Some(Needs {
            min_devices,
            platform_percent,
            min_percent,
            min_days,
            update_policies,
        }),
        _ => None,
    }) else {
        return Ok(None);
    };
    if let Some(percent) = n.platform_percent {
        n.min_devices = of_platform(db::platform_devices(conn, list).await?, percent);
    }
    Ok(Some(n))
}

/// What the devices report about one version.
#[derive(Default)]
struct Tally {
    last: Option<Uuid>,
    devices: u32,
    delivered: u32,
    /// Hash -> path and number of devices.
    programs: HashMap<String, (String, u32)>,
    keys: BTreeSet<String>,
    sample: Sample,
}

impl Tally {
    /// Adds a trace; a device counts once, and only when it names the hash of a program.
    fn add(&mut self, device: Uuid, t: &Trace, delivered: bool) {
        let hashes: BTreeMap<String, &str> = t
            .programs
            .iter()
            .flatten()
            .filter_map(|p| Some((p.sha256.as_deref()?.to_ascii_lowercase(), p.path.as_str())))
            .filter(|(h, _)| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
            .collect();
        if hashes.is_empty() || self.last == Some(device) {
            return;
        }
        self.last = Some(device);
        self.devices += 1;
        self.delivered += u32::from(delivered);
        self.keys.insert(t.app_key.clone());
        self.sample.add(t);
        for (h, path) in hashes {
            self.programs
                .entry(h)
                .or_insert_with(|| (path.chars().take(300).collect(), 0))
                .1 += 1;
        }
    }
}

fn share(n: u32, of: u32, percent: u32) -> bool {
    of > 0 && u64::from(n) * 100 >= u64::from(of) * u64::from(percent)
}

/// Brings a version that isn't decided yet up to date with what the devices report now. True: the
/// programs enough devices agree on were all first seen long enough ago.
fn train(r: &mut Learnt, t: &Tally, n: Needs, now: DateTime<Utc>) -> bool {
    let seen: HashMap<&str, DateTime<Utc>> = r
        .programs
        .0
        .iter()
        .map(|p| (p.sha256.as_str(), p.first_seen))
        .collect();
    let mut programs: Vec<Program> = t
        .programs
        .iter()
        .map(|(h, (path, devices))| Program {
            first_seen: seen.get(h.as_str()).copied().unwrap_or(now),
            sha256: h.clone(),
            path: path.clone(),
            devices: *devices,
            agreed: *devices >= n.min_devices && share(*devices, t.devices, n.min_percent),
        })
        .collect();
    programs.sort_by(|a, b| {
        b.devices
            .cmp(&a.devices)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.sha256.cmp(&b.sha256))
    });
    programs.truncate(MAX_FILES);
    let old_enough = now - Duration::days(n.min_days.into());
    let mut agreed = programs.iter().filter(|p| p.agreed).peekable();
    let ready = agreed.peek().is_some() && agreed.all(|p| p.first_seen <= old_enough);
    r.programs.0 = programs;
    r.facts.0 = t
        .sample
        .typical(n.min_percent)
        .values
        .into_iter()
        .map(|(f, _)| f)
        .filter(|f| {
            matches!(
                f.kind,
                FactKind::AppSigner | FactKind::Channel | FactKind::Origin
            )
        })
        .collect();
    r.delivered = share(t.delivered, t.devices, n.min_percent);
    ready
}

/// Signers, channels and origins that are usual for an app: of the versions learnt before, else
/// of those MyDM delivered to enough devices.
fn usual(rows: &[Learnt], app: Uuid, n: Needs) -> BTreeSet<Fact> {
    let of = |f: &dyn Fn(&Learnt) -> bool| -> BTreeSet<Fact> {
        rows.iter()
            .filter(|r| r.app_id == app && f(r))
            .flat_map(|r| r.facts.0.iter().cloned())
            .collect()
    };
    let learnt = of(&|r| r.on_list() || r.state == "replaced");
    if !learnt.is_empty() {
        return learnt;
    }
    of(&|r| {
        r.delivered
            && r.state != "refused"
            && u32::try_from(r.most_devices).is_ok_and(|d| d >= n.min_devices)
    })
}

/// Why a version waits for an admin; empty = it may be learnt.
///
/// An app's own updater leaves nothing but a new version and the publisher's signature (the agent
/// calls it `user_installer`), so for a program signed by the usual publisher that channel is as
/// good as the usual one. A download host or any other channel has to be a usual one.
fn reasons(r: &Learnt, usual: &BTreeSet<Fact>, app: &str, block: &[Rule]) -> Vec<String> {
    let mut out: Vec<&str> = vec![];
    let values = |kind: FactKind| r.facts.0.iter().filter(move |f| f.kind == kind);
    let signer_known = usual.iter().any(|f| f.kind == FactKind::AppSigner);
    let signer = values(FactKind::AppSigner).next();
    match signer {
        Some(s) if s.value == "unsigned" && !r.delivered => out.push("unsigned"),
        Some(s) if usual.contains(s) => {}
        Some(_) if signer_known => out.push("signer_changed"),
        // The first version is measured by what MyDM delivered itself.
        _ if r.delivered => {}
        Some(_) => out.push("nothing_to_compare"),
        None => out.push("signer_unknown"),
    }
    if !r.delivered {
        let updater = Fact {
            kind: FactKind::Channel,
            value: Channel::UserInstaller.as_str().into(),
        };
        if values(FactKind::Channel).next().is_none()
            || !values(FactKind::Channel).all(|f| usual.contains(f) || *f == updater)
            || !values(FactKind::Origin).all(|f| usual.contains(f))
        {
            out.push("source_changed");
        }
    }
    let publisher = signer.and_then(|s| s.value.strip_prefix("by ").map(String::from));
    let programs: Vec<ProgramIdentity> = r
        .programs
        .0
        .iter()
        .filter(|p| p.agreed)
        .map(|p| ProgramIdentity {
            path: Some(p.path.clone()),
            sha256: Some(p.sha256.clone()),
            file_name: p.path.rsplit(['\\', '/']).next().map(String::from),
            signed: publisher.is_some(),
            publisher: publisher.clone(),
            product: Some(app.into()),
            version: Some(r.version.clone()),
            ..Default::default()
        })
        .collect();
    if programs.iter().any(is_remote_access) {
        out.push("remote_access");
    }
    if programs.iter().any(|p| block.iter().any(|b| b.matches(p))) {
        out.push("blocked");
    }
    out.into_iter().map(String::from).collect()
}

fn rule(app: Uuid, sha256: &str) -> Rule {
    Rule {
        app_id: Some(app),
        ..Rule::hash(sha256)
    }
}

/// The entries made here, to tell them from everything else on a list.
struct Own {
    /// Entry ID -> app and the hashes it may hold.
    made: HashMap<String, (Uuid, BTreeSet<String>)>,
    /// Entries dropped here.
    dropped: BTreeSet<String>,
}

impl Own {
    fn new(rows: &[Learnt]) -> Own {
        Own {
            made: rows
                .iter()
                .filter(|r| r.on_list())
                .filter_map(|r| {
                    let hashes = r.programs.0.iter().filter(|p| p.agreed);
                    Some((
                        r.entry_id.clone()?,
                        (r.app_id, hashes.map(|p| p.sha256.clone()).collect()),
                    ))
                })
                .collect(),
            dropped: rows
                .iter()
                .filter(|r| r.state == "replaced")
                .filter_map(|r| r.entry_id.clone())
                .collect(),
        }
    }

    fn is_made(&self, e: &Entry) -> bool {
        self.made.get(base(&e.id)).is_some_and(|(app, hashes)| {
            e.action == Action::Allow && hashes.iter().any(|h| e.rule == rule(*app, h))
        })
    }

    /// Whether `new` differs from `old` by nothing but entries made or dropped here.
    fn only(&self, old: &[Entry], new: &[Entry]) -> bool {
        new.iter()
            .filter(|e| !old.contains(e))
            .all(|e| self.is_made(e))
            && old
                .iter()
                .filter(|e| !new.contains(e))
                .all(|e| self.dropped.contains(base(&e.id)))
    }
}

/// An entry's ID without the number of its linked identity.
fn base(id: &str) -> &str {
    id.split('~').next().unwrap_or(id)
}

async fn draft_entries(conn: &mut sqlx::PgConnection, list: Uuid) -> sqlx::Result<Vec<Entry>> {
    Ok(lists::entries(conn, list)
        .await?
        .iter()
        .flat_map(lists::EntryRow::to_entries)
        .collect())
}

/// Adds the version's entry: one per version, with all its programs.
async fn put_on_list(
    conn: &mut sqlx::PgConnection,
    list: Uuid,
    app: &str,
    r: &mut Learnt,
    me: &str,
) -> ApiResult<()> {
    let rules: Vec<Rule> = r
        .programs
        .0
        .iter()
        .filter(|p| p.agreed)
        .map(|p| rule(r.app_id, &p.sha256))
        .collect();
    for x in &rules {
        x.validate(true).map_err(ApiError::BadRequest)?;
    }
    let Some((first, links)) = rules.split_first() else {
        return Err(ApiError::Conflict(
            "too few devices report the same programs for this version".into(),
        ));
    };
    let name = format!("{app} {}", r.version);
    r.entry_id = Some(lists::add_with_links(conn, list, &name, first, links, SOURCE, me).await?);
    r.state = "learnt".into();
    r.reasons.0 = vec![];
    r.changed_at = Utc::now();
    Ok(())
}

/// One round for a list; how many versions were learnt. Nothing without the rule.
pub async fn round(st: &AppState, list: &lists::AppList) -> ApiResult<usize> {
    let mut conn = st.pool.acquire().await?;
    let Some(n) = needs(&mut conn, list.id).await? else {
        return Ok(0);
    };
    let removed = removed_apps(&lists::decisions(&mut conn, list.id).await?);
    let approved: BTreeSet<Uuid> = lists::entries(&mut conn, list.id)
        .await?
        .iter()
        .filter(|e| e.action == "allow" && e.rule.0.kind != RuleKind::Hash)
        .filter_map(|e| e.rule.0.app_id)
        .filter(|a| !removed.contains(a))
        .collect();
    let keys: BTreeSet<(String, Uuid)> = db::rows(&mut conn, list.id)
        .await?
        .iter()
        .filter(|r| r.state != "refused")
        .flat_map(|r| r.app_keys.iter().map(|k| (k.clone(), r.app_id)))
        .collect();
    drop(conn);

    let apps: BTreeMap<Uuid, mdm_db::apps::App> = mdm_db::apps::list_apps(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .filter(|a| a.platform == list.platform && approved.contains(&a.id))
        .map(|a| (a.id, a))
        .collect();
    let ids: Vec<Uuid> = apps.keys().copied().collect();
    let packages = db::delivered_packages(&st.pool, st.tenant_id, &ids).await?;
    let mut tallies: BTreeMap<(Uuid, String), Tally> = BTreeMap::new();
    db::each_trace(
        &st.pool,
        st.tenant_id,
        &list.platform,
        &ids,
        &keys.into_iter().collect::<Vec<_>>(),
        |device, app, t| {
            let Some(version) = t
                .version
                .clone()
                .filter(|v| !v.is_empty() && v.len() <= 100)
            else {
                return;
            };
            let delivered = t.channel == Channel::Mdm
                && t.installer
                    .as_ref()
                    .and_then(|i| i.sha256.as_ref())
                    .is_some_and(|s| packages.contains(&(app, s.to_ascii_lowercase())));
            tallies
                .entry((app, version))
                .or_default()
                .add(device, &t, delivered);
        },
    )
    .await?;

    let blocked = block_lists(st, Some(&list.platform)).await?;
    let sources = mdm_db::app_updates::all_sources(&st.pool, st.tenant_id).await?;
    let mut block: Vec<Rule> = lists::all_block_rules(&st.pool, st.tenant_id).await?;
    for e in blocked.iter().flat_map(|(_, es)| es) {
        if e.action == "block" {
            block.push(e.rule.0.clone());
            block.extend(e.links.0.iter().cloned());
        }
    }
    let app_blocked = |a: &mdm_db::apps::App| {
        let src: Vec<_> = sources.iter().filter(|s| s.app_id == a.id).collect();
        blocked
            .iter()
            .any(|(_, es)| es.iter().any(|e| blocks(e, a, &src)))
    };

    let now = Utc::now();
    let mut tx = st.pool.begin().await?;
    lock(&mut tx, list.id).await?;
    let mut rows = db::rows(&mut tx, list.id).await?;
    let on_list: BTreeSet<String> = lists::entries(&mut tx, list.id)
        .await?
        .into_iter()
        .map(|e| e.id)
        .collect();
    let mut changed: BTreeSet<Uuid> = BTreeSet::new();
    for r in &mut rows {
        // An entry somebody removed stays removed.
        if r.on_list() && !r.entry_id.as_ref().is_some_and(|e| on_list.contains(e)) {
            r.state = "refused".into();
            r.entry_id = None;
            r.changed_at = now;
            changed.insert(r.id);
        }
        if r.devices != 0 && !tallies.contains_key(&(r.app_id, r.version.clone())) {
            r.devices = 0;
            changed.insert(r.id);
        }
    }

    // What the devices report now, the most common versions first.
    let mut per_app: HashMap<Uuid, usize> = HashMap::new();
    for r in &rows {
        *per_app.entry(r.app_id).or_default() += 1;
    }
    let mut ready: Vec<usize> = vec![];
    let mut order: Vec<(&(Uuid, String), &Tally)> =
        tallies.iter().filter(|(_, t)| t.devices > 0).collect();
    order.sort_by_key(|(_, t)| std::cmp::Reverse(t.devices));
    for ((app, version), t) in order {
        let known = rows
            .iter()
            .position(|r| r.app_id == *app && r.version == *version);
        let i = match known {
            Some(i) => i,
            None => {
                let count = per_app.entry(*app).or_default();
                if *count >= MAX_VERSIONS {
                    continue;
                }
                *count += 1;
                rows.push(Learnt {
                    id: Uuid::new_v4(),
                    app_id: *app,
                    version: version.clone(),
                    state: "training".into(),
                    reasons: Default::default(),
                    programs: Default::default(),
                    facts: Default::default(),
                    app_keys: vec![],
                    delivered: false,
                    devices: 0,
                    most_devices: 0,
                    entry_id: None,
                    decided_by: None,
                    first_seen: now,
                    last_seen: now,
                    changed_at: now,
                });
                rows.len() - 1
            }
        };
        let r = &mut rows[i];
        r.devices = t.devices.try_into().unwrap_or(i32::MAX);
        r.most_devices = r.most_devices.max(r.devices);
        r.last_seen = now;
        let mut keys: BTreeSet<String> = r.app_keys.iter().cloned().collect();
        keys.extend(t.keys.iter().cloned());
        r.app_keys = keys.into_iter().take(MAX_FILES).collect();
        changed.insert(r.id);
        if !matches!(r.state.as_str(), "training" | "held") {
            continue;
        }
        if train(r, t, n, now) {
            ready.push(i);
        } else if r.state == "held" {
            r.state = "training".into();
            r.reasons.0 = vec![];
            r.changed_at = now;
        }
    }

    // Older versions first: each one learnt says what is usual for the next.
    ready.sort_by(|a, b| compare_versions(&rows[*a].version, &rows[*b].version));
    let (mut learnt, mut held) = (vec![], vec![]);
    for i in ready {
        let app = &apps[&rows[i].app_id];
        let mut why = reasons(&rows[i], &usual(&rows, app.id, n), &app.name, &block);
        if app_blocked(app) && !why.iter().any(|w| w == "blocked") {
            why.push("blocked".into());
        }
        let r = &mut rows[i];
        let about = json!({"app_id": app.id, "name": app.name, "version": r.version,
            "devices": r.devices, "reasons": why,
            "programs": r.programs.0.iter().filter(|p| p.agreed).count()});
        if why.is_empty() {
            put_on_list(&mut tx, list.id, &app.name, r, ACTOR).await?;
            learnt.push(about);
        } else if r.state != "held" || r.reasons.0 != why {
            r.state = "held".into();
            r.reasons.0 = why;
            r.changed_at = now;
            held.push(about);
        }
    }

    // Versions no device has any more go, but the two newest stay.
    let mut dropped = vec![];
    for (id, app) in &apps {
        let mut kept: Vec<usize> = (0..rows.len())
            .filter(|i| rows[*i].app_id == *id && rows[*i].on_list())
            .collect();
        kept.sort_by(|a, b| compare_versions(&rows[*b].version, &rows[*a].version));
        for i in kept.into_iter().skip(KEEP) {
            let r = &mut rows[i];
            if r.devices > 0 || db::in_use(&mut tx, st.tenant_id, &list.platform, r).await? {
                continue;
            }
            if let Some(e) = &r.entry_id {
                lists::remove_entry(&mut tx, list.id, e).await?;
            }
            r.state = "replaced".into();
            r.changed_at = now;
            changed.insert(r.id);
            dropped.push(json!({"app_id": id, "name": app.name, "version": r.version}));
        }
    }
    for r in &rows {
        if matches!(r.state.as_str(), "training" | "held")
            && r.devices == 0
            && now - r.last_seen > Duration::days(FORGET_DAYS)
        {
            db::forget(&mut tx, r.id).await?;
        } else if changed.contains(&r.id) {
            db::save(&mut tx, st.tenant_id, list.id, r).await?;
        }
    }
    if !(learnt.is_empty() && held.is_empty() && dropped.is_empty()) {
        audit::append(
            &mut tx,
            st.tenant_id,
            ACTOR,
            "app_list.trace_learn",
            &format!("app_list:{}", list.id),
            json!({"learnt": learnt, "held": held, "dropped": dropped}),
        )
        .await?;
    }
    tx.commit().await?;

    if n.update_policies {
        publish(st, list.id).await?;
    } else if list.publish_mode == "auto" && !learnt.is_empty() {
        let mut tx = st.pool.begin().await?;
        publish_list(st, &mut tx, list.id).await?;
        tx.commit().await?;
    }
    Ok(learnt.len())
}

/// Publishes the list when nothing but entries made here waits in its draft. False: something else
/// does, or the list was never published.
async fn publish_list(st: &AppState, tx: &mut sqlx::PgConnection, list: Uuid) -> ApiResult<bool> {
    lock(&mut *tx, list).await?;
    let Some((_, v)) = lists::version(&mut *tx, st.tenant_id, list, None).await? else {
        return Ok(false);
    };
    let published = &v.entries.0;
    let own = Own::new(&db::rows(&mut *tx, list).await?);
    let draft = draft_entries(&mut *tx, list).await?;
    if !own.only(published, &draft) {
        return Ok(false);
    }
    if draft.iter().any(|e| !published.contains(e)) || published.iter().any(|e| !draft.contains(e))
    {
        publish_in(
            st,
            &mut *tx,
            list,
            Some("Learnt from install traces"),
            ACTOR,
        )
        .await?;
    }
    Ok(true)
}

fn is_list(r: &Value, list: Uuid) -> bool {
    r["id"].as_str().and_then(|i| i.parse().ok()) == Some(list)
}

/// The version of `list` a policy's settings use, when it isn't `newest`.
fn older_version(settings: &[Setting], list: Uuid, newest: i32) -> Option<i32> {
    settings
        .iter()
        .filter(|s| s.setting_type == DESKTOP_SETTING)
        .filter_map(|s| s.value.get("lists")?.as_array())
        .flatten()
        .filter(|r| is_list(r, list))
        .filter_map(|r| i32::try_from(r["version"].as_i64()?).ok())
        .find(|v| *v < newest)
}

fn set_version(settings: &mut [Setting], list: Uuid, to: i32) {
    for s in settings
        .iter_mut()
        .filter(|s| s.setting_type == DESKTOP_SETTING)
    {
        let refs = s.value.get_mut("lists").and_then(Value::as_array_mut);
        for r in refs.into_iter().flatten().filter(|r| is_list(r, list)) {
            r["version"] = json!(to);
        }
    }
}

/// Publishes the list and signs the next version of every policy that uses it, for the groups on
/// the policy's newest version. Repeated each round until all have it.
async fn publish(st: &AppState, list: Uuid) -> ApiResult<()> {
    let mut tx = st.pool.begin().await?;
    let rows = db::rows(&mut tx, list).await?;
    if !rows.iter().any(|r| r.state == "learnt") || !publish_list(st, &mut tx, list).await? {
        return Ok(());
    }
    tx.commit().await?;

    let mut tx = st.pool.begin().await?;
    // Shared with app-update rollouts, which move the same assignments.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('mdm.app_updates.rollout'))")
        .execute(&mut *tx)
        .await?;
    let Some((_, newest)) = lists::version(&mut tx, st.tenant_id, list, None).await? else {
        return Ok(());
    };
    let own = Own::new(&db::rows(&mut tx, list).await?);
    let mut moved: BTreeMap<Uuid, (i64, i64)> = BTreeMap::new();
    // Assigned in their newest version, and without a draft.
    for (policy_id, version, envelope) in
        mdm_db::web_apps::assigned_latest(&mut tx, st.tenant_id).await?
    {
        let mut settings = crate::app_updates::payload_of(&envelope)?.settings;
        let Some(used) = older_version(&settings, list, newest.version) else {
            continue;
        };
        // A list version published by hand that nobody has put into this policy yet stays out.
        let before = lists::version(&mut tx, st.tenant_id, list, Some(used)).await?;
        if !before.is_some_and(|(_, b)| own.only(&b.entries.0, &newest.entries.0)) {
            continue;
        }
        set_version(&mut settings, list, newest.version);
        // Only the app control entries are filled in again: nothing else in the policy changes.
        crate::app_control::expand(st, policy_id, &mut settings).await?;
        let p = sign_settings(st, &mut tx, policy_id, settings, ACTOR).await?;
        if p.version != version + 1 {
            return Err(ApiError::Conflict(
                "a policy was published meanwhile; trying again".into(),
            ));
        }
        moved.insert(policy_id, (version, p.version));
    }
    if !moved.is_empty() {
        let mut groups: BTreeMap<Uuid, Vec<(Uuid, i64, i32)>> = BTreeMap::new();
        for a in mdm_db::app_updates::assigned_policies(&mut tx, st.tenant_id).await? {
            groups
                .entry(a.group_id)
                .or_default()
                .push((a.policy_id, a.version, a.priority));
        }
        for (group_id, mut items) in groups {
            let mut any = false;
            for it in &mut items {
                if let Some((_, to)) = moved.get(&it.0).filter(|(from, _)| *from == it.1) {
                    it.1 = *to;
                    any = true;
                }
            }
            if any {
                sign_group_assignments(st, &mut tx, group_id, &items, ACTOR).await?;
            }
        }
        let policies: Vec<Value> = moved
            .iter()
            .map(|(id, (_, v))| json!({"policy_id": id, "version": v}))
            .collect();
        audit::append(
            &mut tx,
            st.tenant_id,
            ACTOR,
            "app_list.trace_publish",
            &format!("app_list:{list}"),
            json!({"list_version": newest.version, "policies": policies}),
        )
        .await?;
    }
    tx.commit().await?;

    if waiting(st, list).await?.is_empty() {
        let published: BTreeSet<&str> = newest.entries.0.iter().map(|e| base(&e.id)).collect();
        let mut tx = st.pool.begin().await?;
        lock(&mut tx, list).await?;
        for mut r in db::rows(&mut tx, list).await? {
            if r.state == "learnt" && r.entry_id.as_deref().is_some_and(|e| published.contains(e)) {
                r.state = "in_policy".into();
                r.changed_at = Utc::now();
                db::save(&mut tx, st.tenant_id, list, &r).await?;
            }
        }
        tx.commit().await?;
    }
    Ok(())
}

/// Assigned policies whose newest version has an older version of the list: each has a draft, or
/// the list has changes made by hand that nobody has put into it.
async fn waiting(st: &AppState, list: Uuid) -> ApiResult<Vec<String>> {
    let mut conn = st.pool.acquire().await?;
    let Some((_, newest)) = lists::version(&mut conn, st.tenant_id, list, None).await? else {
        return Ok(vec![]);
    };
    let mut out = vec![];
    for (id, name, version, envelope) in policies::latest_envelopes(&st.pool, st.tenant_id).await? {
        let settings = crate::app_updates::payload_of(&envelope)?.settings;
        if older_version(&settings, list, newest.version).is_some()
            && !policies::groups_on_version(&mut conn, st.tenant_id, id, version)
                .await?
                .is_empty()
        {
            out.push(name);
        }
    }
    Ok(out)
}

/// One app version the list learns or learnt.
#[derive(Serialize)]
pub struct LearntView {
    #[serde(flatten)]
    row: Learnt,
    app_name: String,
}

#[derive(Serialize)]
pub struct LearntAnswer {
    /// The list's rule; null when it has none (versions learnt before stay).
    rule: Option<Needs>,
    items: Vec<LearntView>,
    /// Learnt versions wait because the list has other unpublished changes or was never published.
    list_waits: bool,
    /// Policies that still use an older version of the list.
    policies_waiting: Vec<String>,
}

async fn load(st: &AppState, id: Uuid) -> ApiResult<lists::AppList> {
    let mut conn = st.pool.acquire().await?;
    lists::get_list(&mut conn, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)
}

/// `GET /api/v1/app-lists/{id}/learnt`: the app versions the list learns from install traces.
pub async fn list(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<LearntAnswer>> {
    load(&st, id).await?;
    let names: HashMap<Uuid, String> = mdm_db::apps::list_apps(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .map(|a| (a.id, a.name))
        .collect();
    let mut conn = st.pool.acquire().await?;
    let rule = needs(&mut conn, id).await?;
    let rows = db::rows(&mut conn, id).await?;
    let pending = rows.iter().any(|r| r.state == "learnt");
    let list_waits = pending
        && match lists::version(&mut conn, st.tenant_id, id, None).await? {
            None => true,
            Some((_, v)) => {
                !Own::new(&rows).only(&v.entries.0, &draft_entries(&mut conn, id).await?)
            }
        };
    drop(conn);
    Ok(Json(LearntAnswer {
        policies_waiting: if pending && !list_waits {
            waiting(&st, id).await?
        } else {
            vec![]
        },
        items: rows
            .into_iter()
            .map(|row| LearntView {
                app_name: names.get(&row.app_id).cloned().unwrap_or_default(),
                row,
            })
            .collect(),
        rule,
        list_waits,
    }))
}

#[derive(Deserialize)]
pub struct DecideBody {
    /// `approved` or `refused`
    state: String,
}

#[derive(Serialize)]
pub struct DecideAnswer {
    state: String,
}

/// `POST /api/v1/app-lists/{id}/learnt/{vid}`: approve a version that is held or was refused, or
/// refuse one (its entry leaves the list's draft).
pub async fn decide(
    State(st): State<AppState>,
    Path((id, vid)): Path<(Uuid, Uuid)>,
    Json(b): Json<DecideBody>,
) -> ApiResult<Json<DecideAnswer>> {
    unscoped()?;
    load(&st, id).await?;
    let me = actor();
    let mut tx = st.pool.begin().await?;
    lock(&mut tx, id).await?;
    let mut r = db::rows(&mut tx, id)
        .await?
        .into_iter()
        .find(|r| r.id == vid)
        .ok_or(ApiError::NotFound)?;
    let app = mdm_db::apps::get_app(&st.pool, st.tenant_id, r.app_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let reasons = r.reasons.0.clone();
    match b.state.as_str() {
        "approved" => {
            if !matches!(r.state.as_str(), "held" | "refused") {
                return Err(ApiError::Conflict(
                    "only a version that is held or was refused can be approved".into(),
                ));
            }
            // With such a rule the server takes it into policies.
            if needs(&mut tx, id).await?.is_some_and(|n| n.update_policies) && !may_publish() {
                return Err(ApiError::Forbidden {
                    code: "forbidden",
                    message: "this list updates policies by itself, so approving needs policy.publish and group.assign",
                });
            }
            put_on_list(&mut tx, id, &app.name, &mut r, &me).await?;
        }
        "refused" => {
            if r.state == "replaced" {
                return Err(ApiError::Conflict("this version isn't on the list".into()));
            }
            if let Some(e) = r.entry_id.take() {
                lists::remove_entry(&mut tx, id, &e).await?;
            }
            r.state = "refused".into();
            r.changed_at = Utc::now();
        }
        _ => {
            return Err(ApiError::BadRequest(
                "`state` is approved or refused".into(),
            ))
        }
    }
    r.decided_by = Some(me.clone());
    db::save(&mut tx, st.tenant_id, id, &r).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &me,
        "app_list.trace_decide",
        &format!("app_list:{id}"),
        json!({"app_id": app.id, "name": app.name, "version": r.version, "state": b.state,
               "reasons": reasons}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(DecideAnswer { state: r.state }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const N: Needs = Needs {
        min_devices: 2,
        platform_percent: None,
        min_percent: 80,
        min_days: 3,
        update_policies: false,
    };
    const APP: Uuid = Uuid::from_u128(7);

    fn fact(kind: FactKind, v: &str) -> Fact {
        Fact {
            kind,
            value: v.into(),
        }
    }

    fn program(hash: char) -> Program {
        Program {
            sha256: hash.to_string().repeat(64),
            path: r"C:\Tool\tool.exe".into(),
            devices: 5,
            first_seen: Utc::now(),
            agreed: true,
        }
    }

    fn row(version: &str, state: &str, entry: Option<&str>, programs: Vec<Program>) -> Learnt {
        Learnt {
            id: Uuid::new_v4(),
            app_id: APP,
            version: version.into(),
            state: state.into(),
            reasons: Default::default(),
            programs: sqlx::types::Json(programs),
            facts: Default::default(),
            app_keys: vec![],
            delivered: false,
            devices: 5,
            most_devices: 5,
            entry_id: entry.map(Into::into),
            decided_by: None,
            first_seen: Utc::now(),
            last_seen: Utc::now(),
            changed_at: Utc::now(),
        }
    }

    fn trace(hash: char) -> Trace {
        serde_json::from_value(json!({"app_key": "win:Tool", "version": "2",
            "channel": "user_installer", "app_signer": {"by": "Tool Ltd"},
            "programs": [{"path": "C:\\Program Files\\Tool\\tool.exe",
                          "sha256": hash.to_string().repeat(64)}]}))
        .unwrap()
    }

    #[test]
    fn enough_devices_have_to_agree_for_long_enough() {
        let now = Utc::now();
        let mut t = Tally::default();
        for i in 0..4 {
            t.add(Uuid::from_u128(i), &trace('a'), false);
        }
        // The same device again, and one that names no hash, don't count.
        t.add(Uuid::from_u128(3), &trace('a'), false);
        let mut none = trace('a');
        none.programs.as_mut().unwrap()[0].sha256 = None;
        t.add(Uuid::from_u128(9), &none, false);
        assert_eq!(t.devices, 4);
        let mut r = row("2", "training", None, vec![]);
        assert!(!train(&mut r, &t, N, now), "only just seen");
        assert!(r.programs.0[0].agreed);
        assert!(train(&mut r, &t, N, now + Duration::days(3)));
        // Another file on two of six: no agreement any more.
        t.add(Uuid::from_u128(10), &trace('b'), false);
        t.add(Uuid::from_u128(11), &trace('b'), false);
        assert!(!train(&mut r, &t, N, now + Duration::days(9)));
    }

    #[test]
    fn a_share_of_the_platform_is_rounded_up_and_never_one_device() {
        assert_eq!(of_platform(200, 10), 20);
        assert_eq!(of_platform(201, 10), 21);
        assert_eq!(of_platform(3, 100), 3);
        assert_eq!(of_platform(5, 10), 2);
        assert_eq!(of_platform(0, 50), 2);
    }

    #[test]
    fn a_changed_signer_or_source_waits_for_an_admin() {
        let by = |s: &str| fact(FactKind::AppSigner, s);
        let updater = fact(FactKind::Channel, "user_installer");
        let usual = BTreeSet::from([by("by tool ltd"), fact(FactKind::Channel, "mdm")]);
        let none = BTreeSet::new();
        let unsigned = BTreeSet::from([by("unsigned"), fact(FactKind::Channel, "mdm")]);
        let check = |facts: &[Fact], delivered: bool, usual: &BTreeSet<Fact>, block: &[Rule]| {
            let mut r = row("2", "training", None, vec![program('a')]);
            r.facts.0 = facts.to_vec();
            r.delivered = delivered;
            reasons(&r, usual, "Tool", block).join(",")
        };
        // The app's own updater, signed as always.
        let ok = [by("by tool ltd"), updater.clone()];
        assert_eq!(check(&ok, false, &usual, &[]), "");
        assert_eq!(check(&ok, false, &none, &[]), "nothing_to_compare");
        let other = [by("by other"), updater.clone()];
        assert_eq!(check(&other, false, &usual, &[]), "signer_changed");
        // Also when MyDM delivered it; its first version has nothing before it.
        assert_eq!(check(&other[..1], true, &usual, &[]), "signer_changed");
        assert_eq!(check(&other[..1], true, &none, &[]), "");
        // Unsigned only from MyDM itself.
        let bare = [by("unsigned"), updater.clone()];
        assert_eq!(check(&bare, false, &unsigned, &[]), "unsigned");
        assert_eq!(check(&bare[..1], true, &unsigned, &[]), "");
        assert_eq!(check(&bare[..1], true, &usual, &[]), "signer_changed");
        assert_eq!(
            check(std::slice::from_ref(&updater), false, &usual, &[]),
            "signer_unknown"
        );
        // Another download host or channel.
        let host = [
            by("by tool ltd"),
            updater,
            fact(FactKind::Origin, "downloads.example"),
        ];
        assert_eq!(check(&host, false, &usual, &[]), "source_changed");
        let winget = [by("by tool ltd"), fact(FactKind::Channel, "winget")];
        assert_eq!(check(&winget, false, &usual, &[]), "source_changed");
        let block = [Rule::hash(&"a".repeat(64))];
        assert_eq!(check(&ok, false, &usual, &block), "blocked");
    }

    #[test]
    fn only_its_own_entries_are_published() {
        let own = Own::new(&[
            row("2", "learnt", Some("e1"), vec![program('a')]),
            row("1", "replaced", Some("e0"), vec![program('b')]),
        ]);
        let entry = |id: &str, rule: Rule| Entry {
            id: id.into(),
            name: "x".into(),
            action: Action::Allow,
            rule,
            app_key: None,
            notify_on_use: false,
            notify_on_block: true,
        };
        let hash = |c: char| rule(APP, &c.to_string().repeat(64));
        let made = entry("e1", hash('a'));
        let old = entry("e0", hash('b'));
        assert!(own.only(&[], std::slice::from_ref(&made)));
        assert!(own.only(&[old], std::slice::from_ref(&made)));
        // An entry changed by hand, one of somebody else, and one somebody removed.
        assert!(!own.only(&[], &[entry("e1", hash('c'))]));
        assert!(!own.only(&[], &[made.clone(), entry("e2", Rule::origin(APP))]));
        assert!(!own.only(&[made], &[]));
    }
}
