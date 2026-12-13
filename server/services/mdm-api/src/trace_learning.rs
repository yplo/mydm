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
use mdm_core::provenance::{Channel, Fact, FactKind, FileScan, Sample, Trace};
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
const MAX_FILES: usize = mdm_core::provenance::MAX_PROGRAMS;
/// Programs taken from an install MyDM made: the app's approval covers them already, so a few are
/// enough to recognise the version. What came into the app's folder later is always taken.
const OWN_FILES: usize = 20;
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
    /// Quarantine after which a clean malware scan is enough.
    pub scan_days: Option<u32>,
    /// Devices the server installs the list's apps on, to learn from.
    pub train_group: Option<Uuid>,
    pub update_policies: bool,
}

/// What else decides about files: admins' refusals and VirusTotal.
#[derive(Default)]
struct Known {
    /// [`file_key`]s an admin refused.
    refused: BTreeSet<String>,
    /// [`file_key`]s an admin approved.
    approved: BTreeSet<String>,
    /// Hash -> an earlier warning. A later clean scan doesn't take it back; an admin does.
    warned: HashMap<String, String>,
    /// Hash -> VirusTotal's last answer.
    lookups: HashMap<String, db::Lookup>,
    virustotal: bool,
}

/// What the devices report about one file of a version.
#[derive(Default)]
struct Reported {
    path: String,
    devices: u32,
    /// The newest clean scans and any detection by the devices' own anti-malware.
    clean: Vec<FileScan>,
    found: Option<String>,
    /// Somewhere it came after the install.
    later: bool,
}

impl Reported {
    fn malware(&self, lookup: Option<&db::Lookup>) -> Option<String> {
        let vt = lookup.filter(|l| l.verdict.as_deref() == Some("detected"));
        self.found.clone().or_else(|| {
            let names = vt?.names.0.join(", ");
            Some(format!("VirusTotal: {names}").chars().take(300).collect())
        })
    }

    /// The quarantine of `days` is over, a scan after it is clean, and none has warned. With a
    /// VirusTotal key its answer must be from after the quarantine too; a file it doesn't know
    /// needs the clean scan of a device.
    fn released(
        &self,
        first_seen: DateTime<Utc>,
        days: u32,
        lookup: Option<&db::Lookup>,
        virustotal: bool,
        now: DateTime<Utc>,
    ) -> bool {
        let over = first_seen + Duration::days(days.into());
        if now < over || self.malware(lookup).is_some() {
            return false;
        }
        let answer = lookup
            .filter(|l| l.checked_at.is_some_and(|c| c >= over))
            .and_then(|l| l.verdict.as_deref());
        if virustotal && !matches!(answer, Some("clean" | "unknown")) {
            return false;
        }
        (virustotal && answer == Some("clean"))
            || self.clean.iter().any(|s| s.clean_since(over, now))
    }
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
            scan_days,
            train_group,
            update_policies,
        } => Some(Needs {
            min_devices,
            platform_percent,
            min_percent,
            min_days,
            scan_days,
            train_group,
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
    /// Every device has it from MyDM, so the app's approval covers it.
    own: bool,
    /// Devices where the app has more programs than a trace names.
    cut: u32,
    /// By hash.
    programs: HashMap<String, Reported>,
    keys: BTreeSet<String>,
    sample: Sample,
    /// This counts the training group's installs only, with every file that came with them.
    training: bool,
    /// The same for the installs the server made on the training group.
    trained: Option<Box<Tally>>,
}

impl Tally {
    /// Adds a trace; a device counts once, and only when it names the hash of a program.
    fn add(&mut self, device: Uuid, t: &Trace, delivered: bool) {
        let mut own = 0;
        let training = self.training;
        let hashes: BTreeMap<String, &mdm_core::provenance::Program> = t
            .programs
            .iter()
            .flatten()
            .filter(|p| {
                own += usize::from(!p.later);
                if training {
                    return !p.later;
                }
                t.channel != Channel::Mdm || p.later || own <= OWN_FILES
            })
            .filter_map(|p| Some((p.sha256.as_deref()?.to_ascii_lowercase(), p)))
            .filter(|(h, _)| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
            .collect();
        if hashes.is_empty() || self.last == Some(device) {
            return;
        }
        self.own = t.channel == Channel::Mdm && (self.own || self.last.is_none());
        self.last = Some(device);
        self.devices += 1;
        self.delivered += u32::from(delivered);
        self.cut +=
            u32::from(t.programs_total.is_some() && (training || t.channel != Channel::Mdm));
        self.keys.insert(t.app_key.clone());
        self.sample.add(t);
        for (h, p) in hashes {
            let r = self.programs.entry(h).or_default();
            if r.path.is_empty() {
                r.path = p.path.chars().take(300).collect();
            }
            r.devices += 1;
            r.later |= p.later;
            match &p.scan {
                Some(FileScan { found: Some(f), .. }) => {
                    r.found = Some(f.chars().take(300).collect());
                }
                // A few are enough: any of them releases the file.
                Some(s) => {
                    r.clean.push(s.clone());
                    r.clean.sort_by_key(|s| std::cmp::Reverse(s.at));
                    r.clean.truncate(5);
                }
                None => {}
            }
        }
    }
}

fn share(n: u32, of: u32, percent: u32) -> bool {
    of > 0 && u64::from(n) * 100 >= u64::from(of) * u64::from(percent)
}

/// Brings a version that isn't decided yet up to date with what the devices report now. True: the
/// programs enough devices agree on were all first seen long enough ago.
fn train(r: &mut Learnt, t: &Tally, n: Needs, known: &Known, now: DateTime<Utc>) -> bool {
    let seen: HashMap<&str, DateTime<Utc>> = r
        .programs
        .0
        .iter()
        .map(|p| (p.sha256.as_str(), p.first_seen))
        .collect();
    let mut released: BTreeSet<String> = BTreeSet::new();
    let mut programs: Vec<Program> = t
        .programs
        .iter()
        .map(|(h, p)| {
            let first_seen = seen.get(h.as_str()).copied().unwrap_or(now);
            let lookup = known.lookups.get(h);
            let warning = p.malware(lookup).or_else(|| known.warned.get(h).cloned());
            let key = file_key(r.app_id, h);
            let refused = known.refused.contains(&key);
            let decided = refused || known.approved.contains(&key);
            let scanned = n
                .scan_days
                .is_some_and(|d| p.released(first_seen, d, lookup, known.virustotal, now));
            if scanned {
                released.insert(h.clone());
            }
            let common = p.devices >= n.min_devices && share(p.devices, t.devices, n.min_percent);
            Program {
                first_seen,
                sha256: h.clone(),
                path: p.path.clone(),
                devices: p.devices,
                // One warning is enough to leave the file to an admin.
                agreed: warning.is_none() && !refused && (common || scanned),
                malware: warning.filter(|_| !decided),
            }
        })
        .collect();
    programs.sort_by(|a, b| {
        b.devices
            .cmp(&a.devices)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.sha256.cmp(&b.sha256))
    });
    programs.truncate(MAX_FILES);
    // A warning outlives the file's disappearance.
    let gone = |p: &&Program| {
        let key = file_key(r.app_id, &p.sha256);
        p.malware.is_some()
            && !t.programs.contains_key(&p.sha256)
            && !known.refused.contains(&key)
            && !known.approved.contains(&key)
    };
    let gone: Vec<Program> = r.programs.0.iter().filter(gone).take(50).cloned().collect();
    programs.extend(gone.into_iter().map(|p| Program {
        devices: 0,
        agreed: false,
        ..p
    }));
    let old_enough = now - Duration::days(n.min_days.into());
    let mut agreed = programs.iter().filter(|p| p.agreed).peekable();
    let ready = agreed.peek().is_some()
        && agreed.all(|p| p.first_seen <= old_enough || released.contains(&p.sha256));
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

/// [`train`], or the training group: the package of its installs is approved, so one install is
/// enough for the files that came with it. Files from elsewhere then wait for [`grown`].
fn learn(r: &mut Learnt, t: &Tally, n: Needs, known: &Known, now: DateTime<Utc>) -> bool {
    let ready = train(r, t, n, known, now);
    let Some(own) = &t.trained else {
        return ready;
    };
    let mut x = r.clone();
    let one = Needs {
        min_devices: 1,
        min_percent: 1,
        min_days: 0,
        scan_days: None,
        ..n
    };
    if !train(&mut x, own, one, known, now) {
        return ready;
    }
    for p in &mut r.programs.0 {
        p.agreed = false;
    }
    for p in x.programs.0.into_iter().filter(|p| p.agreed) {
        match r.programs.0.iter_mut().find(|o| o.sha256 == p.sha256) {
            Some(o) => o.agreed = o.malware.is_none(),
            None => r.programs.0.push(p),
        }
    }
    r.facts.0 = own
        .sample
        .typical(n.min_percent)
        .values
        .into_iter()
        .map(|(f, _)| f)
        .filter(|f| matches!(f.kind, FactKind::AppSigner | FactKind::Channel))
        .collect();
    r.delivered = true;
    r.programs.0.iter().any(|p| p.agreed)
}

/// Whether the file came with an install on the training group.
fn trained(t: &Tally, sha256: &str) -> bool {
    let own = t.trained.as_ref();
    own.is_some_and(|own| own.programs.contains_key(sha256))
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

/// A malware warning about a file devices have.
fn warned(r: &Learnt) -> bool {
    let mut programs = r.programs.0.iter();
    programs.any(|p| p.malware.is_some() && p.devices > 0)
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
    if warned(r) {
        out.push("malware");
    }
    if programs.iter().any(is_remote_access) {
        out.push("remote_access");
    }
    if programs.iter().any(|p| block.iter().any(|b| b.matches(p))) {
        out.push("blocked");
    }
    out.into_iter().map(String::from).collect()
}

/// The key of an admin's decision about one file of an app.
pub(crate) fn file_key(app: Uuid, sha256: &str) -> String {
    format!("file:{app}:{}", sha256.to_ascii_lowercase())
}

/// Programs that came to a version already on the list, for example plugins: those enough devices
/// have had for long enough, or whose quarantine ended with a clean scan.
fn grown(r: &Learnt, t: &Tally, n: Needs, known: &Known, now: DateTime<Utc>) -> Option<Learnt> {
    let mut next = r.clone();
    let mut fresh = r.clone();
    train(&mut fresh, t, n, known, now);
    // Files of the training group's installs that the count above leaves out.
    for (h, f) in t.trained.iter().flat_map(|own| &own.programs) {
        if !fresh.programs.0.iter().any(|p| p.sha256 == *h) {
            fresh.programs.0.push(Program {
                sha256: h.clone(),
                path: f.path.clone(),
                devices: f.devices,
                first_seen: now,
                agreed: false,
                malware: f
                    .malware(known.lookups.get(h))
                    .or_else(|| known.warned.get(h).cloned()),
            });
        }
    }
    let old_enough = now - Duration::days(n.min_days.into());
    for p in fresh.programs.0 {
        let released = n.scan_days.is_some_and(|d| {
            t.programs.get(&p.sha256).is_some_and(|f| {
                let lookup = known.lookups.get(&p.sha256);
                f.released(p.first_seen, d, lookup, known.virustotal, now)
            })
        });
        let came_with = trained(t, &p.sha256)
            && p.malware.is_none()
            && !known.warned.contains_key(&p.sha256)
            && !known.refused.contains(&file_key(r.app_id, &p.sha256));
        let ready = came_with || (p.agreed && (p.first_seen <= old_enough || released));
        let room = next.programs.0.len() < 2 * MAX_FILES;
        match next.programs.0.iter_mut().find(|o| o.sha256 == p.sha256) {
            Some(o) if o.agreed => o.malware = p.malware,
            Some(o) => {
                *o = Program { agreed: ready, ..p };
            }
            None if room => {
                next.programs.0.push(Program { agreed: ready, ..p });
            }
            None => {}
        }
    }
    // Forgotten once no device has it and it was never approved.
    next.programs.0.retain(|p| {
        p.agreed
            || p.malware.is_some()
            || t.programs.contains_key(&p.sha256)
            || trained(t, &p.sha256)
    });
    let count = |r: &Learnt| r.programs.0.iter().filter(|p| p.agreed).count();
    (next.programs.0 != r.programs.0).then(|| {
        debug_assert!(count(&next) >= count(r));
        next
    })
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
    let decisions = lists::decisions(&mut conn, list.id).await?;
    let removed = removed_apps(&decisions);
    let mut known = Known::default();
    for d in decisions {
        if d.identity_key.starts_with("file:") {
            match d.state.as_str() {
                "ignored" => known.refused.insert(d.identity_key),
                "approved" => known.approved.insert(d.identity_key),
                _ => false,
            };
        }
    }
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
    let training: BTreeSet<Uuid> = match n.train_group {
        Some(g) => db::group_devices(&st.pool, st.tenant_id, g).await?,
        None => vec![],
    }
    .into_iter()
    .collect();
    let packages = db::delivered_packages(&st.pool, st.tenant_id, &ids).await?;
    let mut tallies: BTreeMap<(Uuid, String), Tally> = BTreeMap::new();
    db::each_trace(
        &st.pool,
        st.tenant_id,
        &list.platform,
        &ids,
        &keys.into_iter().collect::<Vec<_>>(),
        None,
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
            let tally = tallies.entry((app, version)).or_default();
            tally.add(device, &t, delivered);
            if delivered && training.contains(&device) {
                let own = tally.trained.get_or_insert_with(|| {
                    Box::new(Tally {
                        training: true,
                        ..Default::default()
                    })
                });
                own.add(device, &t, true);
            }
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
    known.warned = rows
        .iter()
        .flat_map(|r| &r.programs.0)
        .filter_map(|p| Some((p.sha256.clone(), p.malware.clone()?)))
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

    if n.scan_days.is_some() {
        known.virustotal = db::has_virustotal(&mut tx, st.tenant_id).await?;
    }
    if known.virustotal {
        // Only files nothing approves yet, so that the few requests of a free key are enough.
        let agreed: BTreeSet<(Uuid, &str, &str)> = rows
            .iter()
            .filter(|r| r.on_list())
            .flat_map(|r| {
                let of = (r.app_id, r.version.as_str());
                let programs = r.programs.0.iter().filter(|p| p.agreed);
                programs.map(move |p| (of.0, of.1, p.sha256.as_str()))
            })
            .collect();
        let open: BTreeSet<String> = tallies
            .iter()
            .flat_map(|((app, version), t)| {
                let agreed = &agreed;
                t.programs
                    .iter()
                    .filter(move |(h, p)| {
                        (p.later || !t.own)
                            && !agreed.contains(&(*app, version.as_str(), h.as_str()))
                    })
                    .map(|(h, _)| h.clone())
            })
            .collect();
        let open: Vec<String> = open.into_iter().collect();
        db::want_lookups(&mut tx, st.tenant_id, &open).await?;
        known.lookups = db::lookups(&mut tx, st.tenant_id, &open)
            .await?
            .into_iter()
            .map(|l| (l.sha256.clone(), l))
            .collect();
    }

    // What the devices report now, the most common versions first.
    let mut per_app: HashMap<Uuid, usize> = HashMap::new();
    for r in &rows {
        *per_app.entry(r.app_id).or_default() += 1;
    }
    let mut ready: Vec<usize> = vec![];
    let mut more = vec![];
    let mut order: Vec<(&(Uuid, String), &Tally)> =
        tallies.iter().filter(|(_, t)| t.devices > 0).collect();
    order.sort_by_key(|(_, t)| std::cmp::Reverse(t.devices));
    for ((app, version), t) in order {
        let row = rows
            .iter()
            .position(|r| r.app_id == *app && r.version == *version);
        let i = match row {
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
        let before = usual(&rows, *app, n);
        let r = &mut rows[i];
        r.devices = t.devices.try_into().unwrap_or(i32::MAX);
        r.most_devices = r.most_devices.max(r.devices);
        r.last_seen = now;
        let mut keys: BTreeSet<String> = r.app_keys.iter().cloned().collect();
        keys.extend(t.keys.iter().cloned());
        r.app_keys = keys.into_iter().take(MAX_FILES).collect();
        changed.insert(r.id);
        if r.on_list() {
            let Some(mut next) = grown(r, t, n, &known, now) else {
                continue;
            };
            let added = |p: &&Program| {
                p.agreed
                    && !r
                        .programs
                        .0
                        .iter()
                        .any(|o| o.agreed && o.sha256 == p.sha256)
            };
            let a = &apps[app];
            // Files from another publisher or source than the app's wait for an admin, however
            // many devices have them.
            let mut seen = r.clone();
            train(&mut seen, t, n, &known, now);
            seen.programs.0 = vec![];
            if !reasons(&seen, &before, &a.name, &[]).is_empty() {
                for p in &mut next.programs.0 {
                    p.agreed = p.agreed && (!added(&&*p) || trained(t, &p.sha256));
                }
            }
            let new: Vec<Program> = next.programs.0.iter().filter(added).cloned().collect();
            let only_new = Learnt {
                programs: sqlx::types::Json(new.clone()),
                ..next.clone()
            };
            // A warning about a new file leaves it to an admin.
            let warned = app_blocked(a)
                || reasons(
                    &only_new,
                    &next.facts.0.iter().cloned().collect(),
                    &a.name,
                    &block,
                )
                .iter()
                .any(|w| matches!(w.as_str(), "remote_access" | "blocked" | "malware"));
            if warned {
                for p in &mut next.programs.0 {
                    p.agreed &= !new.iter().any(|n| n.sha256 == p.sha256);
                }
            }
            r.programs = next.programs;
            if let (Some(e), false, false) = (&r.entry_id, new.is_empty(), warned) {
                // The entry's own first hash stays the first: only its links grow.
                let links: Vec<Rule> = r
                    .programs
                    .0
                    .iter()
                    .filter(|p| p.agreed)
                    .skip(1)
                    .map(|p| rule(r.app_id, &p.sha256))
                    .collect();
                lists::set_links(&mut tx, list.id, e, &links).await?;
                r.state = "learnt".into();
                r.changed_at = now;
                more.push(json!({"app_id": a.id, "name": a.name, "version": r.version,
                    "devices": r.devices,
                    "files": new.iter().map(|p| json!({"path": p.path, "sha256": p.sha256})).collect::<Vec<_>>()}));
            }
            continue;
        }
        if !matches!(r.state.as_str(), "training" | "held") {
            continue;
        }
        if learn(r, t, n, &known, now) || warned(r) {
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
        // Some of its libraries would stay blocked.
        if tallies
            .get(&(app.id, rows[i].version.clone()))
            .map(|t| t.trained.as_deref().unwrap_or(t))
            .is_some_and(|t| share(t.cut, t.devices, 50))
        {
            why.push("too_many_files".into());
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
    if !(learnt.is_empty() && held.is_empty() && dropped.is_empty() && more.is_empty()) {
        audit::append(
            &mut tx,
            st.tenant_id,
            ACTOR,
            "app_list.trace_learn",
            &format!("app_list:{}", list.id),
            json!({"learnt": learnt, "held": held, "dropped": dropped, "files_added": more}),
        )
        .await?;
    }
    tx.commit().await?;

    if n.update_policies {
        publish(st, list.id).await?;
    } else if list.publish_mode == "auto" && !(learnt.is_empty() && more.is_empty()) {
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
        scan_days: None,
        train_group: None,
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
            malware: None,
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
        assert!(
            !train(&mut r, &t, N, &Known::default(), now),
            "only just seen"
        );
        assert!(r.programs.0[0].agreed);
        assert!(train(
            &mut r,
            &t,
            N,
            &Known::default(),
            now + Duration::days(3)
        ));
        // Another file on two of six: no agreement any more.
        t.add(Uuid::from_u128(10), &trace('b'), false);
        t.add(Uuid::from_u128(11), &trace('b'), false);
        assert!(!train(
            &mut r,
            &t,
            N,
            &Known::default(),
            now + Duration::days(9)
        ));
    }

    #[test]
    fn a_learnt_version_takes_new_files_most_devices_have() {
        let now = Utc::now();
        let mut t = Tally::default();
        for i in 0..5 {
            let mut x = trace('a');
            let p = x.programs.as_mut().unwrap();
            p.push(mdm_core::provenance::Program {
                path: r"C:\Program Files\Tool\plugin.dll".into(),
                sha256: Some("b".repeat(64)),
                later: true,
                scan: None,
                signed: None,
            });
            t.add(Uuid::from_u128(i), &x, true);
        }
        let r = row("2", "in_policy", Some("e"), vec![program('a')]);
        let none = Known::default();
        let agreed = |r: &Learnt| r.programs.0.iter().filter(|p| p.agreed).count();
        let seen = grown(&r, &t, N, &none, now).unwrap();
        assert_eq!((seen.programs.0.len(), agreed(&seen)), (2, 1), "just seen");
        let later = now + Duration::days(3);
        assert_eq!(agreed(&grown(&seen, &t, N, &none, later).unwrap()), 2);
        let refused = Known {
            refused: BTreeSet::from([file_key(APP, &"B".repeat(64))]),
            ..Default::default()
        };
        assert!(grown(&seen, &t, N, &refused, later).is_none_or(|r| agreed(&r) == 1));
    }

    #[test]
    fn a_clean_scan_after_the_quarantine_releases_a_file_one_device_has() {
        let first = Utc::now();
        let day = |d: i64| first + Duration::days(d);
        let n = Needs {
            scan_days: Some(7),
            ..N
        };
        let report = |scan: Option<(i64, i64, Option<&str>)>| {
            let mut x = trace('a');
            x.programs.as_mut().unwrap()[0].scan = scan.map(|(at, signatures, found)| FileScan {
                at: day(at),
                signatures: day(signatures),
                found: found.map(Into::into),
            });
            let mut t = Tally::default();
            t.add(Uuid::from_u128(1), &x, false);
            t
        };
        let learn = |t: &Tally, n: Needs, known: &Known, at: i64| {
            let mut p = program('a');
            p.first_seen = first;
            let mut r = row("2", "training", None, vec![p]);
            train(&mut r, t, n, known, day(at))
        };
        let none = Known::default();
        let clean = report(Some((7, 6, None)));
        assert!(learn(&clean, n, &none, 8));
        assert!(!learn(&clean, N, &none, 8), "off by default");
        assert!(
            !learn(&report(Some((6, 6, None))), n, &none, 8),
            "scanned too early"
        );
        assert!(
            !learn(&report(Some((7, 1, None))), n, &none, 8),
            "old signatures"
        );
        assert!(
            !learn(&report(Some((9, 9, None))), n, &none, 8),
            "from the future"
        );
        assert!(!learn(&report(None), n, &none, 30), "never scanned");
        assert!(!learn(&report(Some((7, 7, Some("Eicar")))), n, &none, 8));

        // With a key, VirusTotal has to have been asked after the quarantine too.
        let vt = |verdict: &str, at: i64| Known {
            virustotal: true,
            lookups: HashMap::from([(
                "a".repeat(64),
                db::Lookup {
                    sha256: "a".repeat(64),
                    checked_at: Some(day(at)),
                    verdict: Some(verdict.into()),
                    names: sqlx::types::Json(vec![]),
                },
            )]),
            ..Default::default()
        };
        assert!(learn(&clean, n, &vt("unknown", 7), 8));
        assert!(!learn(&clean, n, &vt("clean", 6), 8));
        assert!(!learn(&clean, n, &vt("detected", 7), 8));
        assert!(learn(&report(None), n, &vt("clean", 7), 8));
        assert!(!learn(&report(None), n, &vt("unknown", 7), 8));

        // One warning also stops what enough devices agree on.
        let mut t = Tally::default();
        for i in 0..9 {
            t.add(Uuid::from_u128(i), &trace('a'), false);
        }
        assert!(learn(&t, N, &none, 4));
        let mut bad = trace('a');
        bad.programs.as_mut().unwrap()[0].scan = Some(FileScan {
            at: day(1),
            signatures: day(1),
            found: Some("Eicar".into()),
        });
        t.add(Uuid::from_u128(10), &bad, false);
        assert!(!learn(&t, N, &none, 4));

        // It stays after a clean scan and while no device has the file, until an admin decides.
        let mut p = program('a');
        p.first_seen = first;
        p.malware = Some("Eicar".into());
        let mut r = row("2", "held", None, vec![p]);
        let mut known = Known {
            warned: HashMap::from([("a".repeat(64), "Eicar".to_string())]),
            ..Default::default()
        };
        assert!(!train(&mut r, &clean, n, &known, day(8)) && warned(&r));
        let mut other = Tally::default();
        other.add(Uuid::from_u128(1), &trace('b'), false);
        train(&mut r, &other, n, &known, day(9));
        assert!(!warned(&r), "nobody has it");
        assert!(r.programs.0.iter().any(|p| p.malware.is_some()));
        assert!(grown(&r, &other, n, &known, day(9)).is_none_or(|r| r.programs.0.len() == 2));
        known.refused.insert(file_key(APP, &"a".repeat(64)));
        train(&mut r, &clean, n, &known, day(9));
        assert!(!warned(&r) && !r.programs.0[0].agreed);
    }

    #[test]
    fn one_install_on_the_training_group_is_enough_for_the_files_that_came_with_it() {
        let now = Utc::now();
        let hash = |c: char| c.to_string().repeat(64);
        let mut mdm = trace('a');
        mdm.channel = Channel::Mdm;
        let plugin = mdm_core::provenance::Program {
            path: r"C:\Program Files\Tool\plugin.dll".into(),
            sha256: Some(hash('b')),
            later: true,
            scan: None,
            signed: None,
        };
        mdm.programs.as_mut().unwrap().push(plugin);
        // Many devices have other files from elsewhere.
        let mut t = Tally::default();
        for i in 10..20 {
            let mut x = trace('c');
            x.app_signer = serde_json::from_value(json!({"by": "Somebody"})).unwrap();
            t.add(Uuid::from_u128(i), &x, false);
        }
        t.add(Uuid::from_u128(1), &mdm, true);
        let mut own = Tally {
            training: true,
            ..Default::default()
        };
        own.add(Uuid::from_u128(1), &mdm, true);
        t.trained = Some(Box::new(own));
        let agreed = |r: &Learnt| -> Vec<String> {
            let programs = r.programs.0.iter().filter(|p| p.agreed);
            programs.map(|p| p.sha256.clone()).collect()
        };
        let mut r = row("2", "training", None, vec![]);
        let none = Known::default();
        assert!(learn(&mut r, &t, N, &none, now));
        assert_eq!(agreed(&r), [hash('a')]);
        let usual = BTreeSet::from([fact(FactKind::AppSigner, "by tool ltd")]);
        assert!(r.facts.0.contains(usual.first().unwrap()), "{:?}", r.facts);
        assert!(reasons(&r, &usual, "Tool", &[]).is_empty());
        let old = row("2", "learnt", Some("e"), vec![program('d')]);
        let next = grown(&old, &t, N, &none, now).unwrap();
        assert_eq!(agreed(&next).len(), 2, "a and d");

        // It doesn't override a refusal or a warning.
        for known in [
            Known {
                refused: BTreeSet::from([file_key(APP, &hash('a'))]),
                ..Default::default()
            },
            Known {
                warned: HashMap::from([(hash('a'), "Eicar".into())]),
                ..Default::default()
            },
        ] {
            let mut r = row("2", "training", None, vec![]);
            learn(&mut r, &t, N, &known, now);
            assert!(!agreed(&r).contains(&hash('a')));
            let next = grown(&old, &t, N, &known, now).unwrap();
            assert_eq!(agreed(&next), [hash('d')]);
        }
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
