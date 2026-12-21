// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `linux.systemd_unit@1`: one systemd unit per setting (contract §52;
//! docs/design/linux-systemd-units.md). Changes only what drifted, start at boot first, then
//! running or stopped; the sockets, timers and paths that start a unit are turned off before it,
//! since they would start it again. Keeps what each unit had before the agent first changed it and
//! puts that back when the setting goes.
//!
//! Report states are those of `windows.service@1` (§26.1): the reason is the first word of the
//! detail (`absent:`, `refused_critical:`, `rolled_back:`, `no_install_section:`, `cannot_mask:`,
//! `last_run_failed:`, `error:`). Safe apply works the same way and shares its context.

use super::services::context;
use super::{Applied, Plugin};
use crate::sys::Sys;
use mdm_core::policy::SettingState;
use mdm_core::systemd_units::{self as units, UnitItem, UnitSetting, UnitsSection};
use mdm_core::Platform;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

pub struct SystemdUnits;

/// What one unit had before the agent first changed it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Before {
    /// systemd's `UnitFileState`.
    startup: String,
    active: bool,
    /// `startup`, `state`: what the agent changed at least once.
    #[serde(default)]
    changed: BTreeSet<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Record {
    /// systemd's own name of the unit: an alias disappears when the unit is disabled.
    unit: String,
    /// The unit and the sockets, timers and paths changed with it.
    #[serde(default)]
    units: BTreeMap<String, Before>,
    /// Safe apply, as in `services.rs`.
    #[serde(default)]
    changed_at: Option<i64>,
    #[serde(default)]
    changed_online: bool,
    #[serde(default)]
    rolled_back: Option<Value>,
    /// The boot in which a one-shot unit was started, so it is never started again and again.
    #[serde(default)]
    oneshot_boot: Option<u64>,
}

impl Record {
    fn mark(&mut self, u: &Unit, field: &str) {
        self.units
            .entry(u.id.clone())
            .or_insert_with(|| Before {
                startup: u.startup.clone(),
                active: u.is_active(),
                ..Default::default()
            })
            .changed
            .insert(field.into());
    }
    fn value(&self) -> Option<Value> {
        serde_json::to_value(self).ok()
    }
}

/// What `systemctl show` says about one unit.
#[derive(Debug, Clone, Default)]
struct Unit {
    id: String,
    names: Vec<String>,
    load: String,
    startup: String,
    active: String,
    kind: String,
    triggered_by: Vec<String>,
    /// Units that pull it in, at boot among them.
    wanted_by: Vec<String>,
    fragment: String,
    result: String,
    ran: bool,
    props: HashMap<String, String>,
}

const PROPS: &str = "--property=Id,Names,Description,LoadState,UnitFileState,ActiveState,Type,\
TriggeredBy,WantedBy,RequiredBy,UpheldBy,FragmentPath,DropInPaths,Result,\
ExecMainStartTimestampMonotonic,ExecStart,User,DynamicUser,BusName,Transient";

impl Unit {
    fn parse(block: &str) -> Self {
        let mut props: HashMap<String, String> = HashMap::new();
        for l in block.lines() {
            if let Some((k, v)) = l.split_once('=') {
                // ExecStart repeats, one line per command: the first is the program.
                props
                    .entry(k.trim().into())
                    .or_insert_with(|| v.trim().into());
            }
        }
        let get = |k: &str| props.get(k).cloned().unwrap_or_default();
        let list =
            |k: &str| -> Vec<String> { get(k).split_whitespace().map(String::from).collect() };
        let mut wanted_by = list("WantedBy");
        wanted_by.extend(list("RequiredBy"));
        wanted_by.extend(list("UpheldBy"));
        Unit {
            id: get("Id"),
            names: list("Names"),
            load: get("LoadState"),
            startup: get("UnitFileState"),
            active: get("ActiveState"),
            kind: get("Type"),
            triggered_by: list("TriggeredBy"),
            wanted_by,
            fragment: get("FragmentPath"),
            result: get("Result"),
            ran: !matches!(get("ExecMainStartTimestampMonotonic").as_str(), "" | "0"),
            props,
        }
    }
    fn exists(&self) -> bool {
        self.load != "not-found"
    }
    fn is_active(&self) -> bool {
        matches!(
            self.active.as_str(),
            "active" | "activating" | "reloading" | "refreshing"
        )
    }
    fn is_masked(&self) -> bool {
        self.startup.starts_with("masked") || self.load == "masked"
    }
}

/// `systemctl show` of several units, in the order asked. An answer that doesn't name a unit's
/// state is an error, never "not installed".
fn show(sys: &dyn Sys, names: &[&str]) -> Result<Vec<Unit>, String> {
    if names.is_empty() {
        return Ok(vec![]);
    }
    let mut args = vec!["show", "--no-pager", PROPS, "--"];
    args.extend(names);
    let o = sys
        .run("systemctl", &args)
        .map_err(|e| format!("systemctl: {e}"))?;
    let out: Vec<Unit> = o
        .stdout
        .split("\n\n")
        .filter(|b| !b.trim().is_empty())
        .map(Unit::parse)
        .collect();
    if out.len() != names.len() || out.iter().any(|u| u.load.is_empty() || u.id.is_empty()) {
        return Err(format!("systemctl show: {}", o.text()));
    }
    Ok(out)
}

fn show_one(sys: &dyn Sys, name: &str) -> Result<Unit, String> {
    show(sys, &[name])?
        .pop()
        .ok_or_else(|| "systemctl show: no answer".to_string())
}

fn systemctl(sys: &dyn Sys, verb: &[&str], unit: &str) -> Result<(), String> {
    let mut args = verb.to_vec();
    args.extend(["--", unit]);
    match sys.run("systemctl", &args) {
        Ok(o) if o.ok() => Ok(()),
        Ok(o) => Err(format!("error: systemctl {} {unit}: {}", verb[0], o.text())),
        Err(e) => Err(format!("error: systemctl {} {unit}: {e}", verb[0])),
    }
}

fn unmask(sys: &dyn Sys, u: &Unit) -> Result<Unit, String> {
    let verb: &[&str] = if u.startup == "masked-runtime" {
        &["unmask", "--runtime"]
    } else {
        &["unmask"]
    };
    systemctl(sys, verb, &u.id)?;
    show_one(sys, &u.id)
}

/// Bring the unit's start at boot to `want`; what it had is written to `rec` before the change.
/// `Ok(true)`: changed.
fn set_startup(sys: &dyn Sys, rec: &mut Record, u: &Unit, want: &str) -> Result<bool, String> {
    if want == "masked" {
        if u.startup == "masked" {
            return Ok(false);
        }
        if u.fragment.starts_with("/etc/systemd/system/") {
            return Err(format!(
                "cannot_mask: {} was put in /etc/systemd/system by an admin, so it can't be blocked; turn it off instead",
                u.id
            ));
        }
        rec.mark(u, "startup");
        return systemctl(sys, &["mask"], &u.id).map(|()| true);
    }
    let mut now = u.clone();
    let mut changed = false;
    if u.is_masked() {
        // Blocked by someone else is off as well; blocked by an earlier value of this setting isn't
        // what it says now.
        let by_us = rec
            .units
            .get(&u.id)
            .is_some_and(|b| b.changed.contains("startup") && !b.startup.starts_with("masked"));
        if want == "disabled" && !by_us {
            return Ok(false);
        }
        rec.mark(u, "startup");
        now = unmask(sys, u)?;
        changed = true;
    }
    let verb: &[&str] = match (want, now.startup.as_str()) {
        ("enabled", "enabled") | ("disabled", "disabled" | "linked" | "linked-runtime") => {
            return Ok(changed)
        }
        ("enabled", "disabled" | "linked" | "linked-runtime" | "enabled-runtime") => &["enable"],
        ("disabled", "enabled") => &["disable"],
        ("disabled", "enabled-runtime") => &["disable", "--runtime"],
        (_, "bad") => {
            return Err(format!(
                "error: systemd can't read the unit file of {}",
                u.id
            ))
        }
        // No install section of its own: other units decide whether it starts.
        _ => {
            return if (want == "enabled") != now.wanted_by.is_empty() {
                Ok(changed)
            } else if want == "enabled" {
                Err(format!(
                    "no_install_section: {} can't be set to start at boot; other units start it when needed",
                    u.id
                ))
            } else {
                Err(format!(
                    "no_install_section: {} is started by {} and can only be blocked, not turned off at boot",
                    u.id,
                    now.wanted_by.join(", ")
                ))
            }
        }
    };
    rec.mark(u, "startup");
    systemctl(sys, verb, &u.id).map(|()| true)
}

/// Stop the unit if it runs. `Ok(true)`: changed.
fn stop(sys: &dyn Sys, rec: &mut Record, u: &Unit) -> Result<bool, String> {
    if !u.is_active() {
        return Ok(false);
    }
    rec.mark(u, "state");
    systemctl(sys, &["stop"], &u.id).map(|()| true)
}

/// Start the unit if it doesn't run; a one-shot unit at most once per boot.
fn start(sys: &dyn Sys, rec: &mut Record, u: &Unit) -> Result<bool, String> {
    if u.is_active() {
        return Ok(false);
    }
    if u.kind == "oneshot" {
        if u.active == "failed" || (u.ran && !matches!(u.result.as_str(), "" | "success")) {
            return Err(format!(
                "last_run_failed: {} runs once and its last run failed ({})",
                u.id, u.result
            ));
        }
        let boot = sys.boot_time();
        if u.ran || (rec.oneshot_boot.is_some() && rec.oneshot_boot == boot) {
            return Ok(false);
        }
        rec.oneshot_boot = boot;
    }
    rec.mark(u, "state");
    systemctl(sys, &["start"], &u.id).map(|()| true)
}

/// Put back what the record says of `which` units: start at boot of every unit first, then the
/// sockets and timers, and the unit itself last, since a socket can't be opened once its service
/// runs. Units that are gone are skipped.
fn restore(sys: &dyn Sys, rec: &Record, which: &[String]) -> Result<(), String> {
    let mut errors = vec![];
    let mut order: Vec<&String> = which.iter().filter(|u| **u != rec.unit).collect();
    order.extend(which.iter().filter(|u| **u == rec.unit));
    let changed = |id: &String, field: &str| {
        rec.units
            .get(id)
            .filter(|b| b.changed.contains(field))
            .cloned()
    };
    for id in &order {
        if let Some(b) = changed(id, "startup") {
            if let Err(e) = restore_startup(sys, id, &b) {
                errors.push(e);
            }
        }
    }
    for id in &order {
        let Some(b) = changed(id, "state") else {
            continue;
        };
        let done = show_one(sys, id).and_then(|u| match (b.active, u.is_active()) {
            _ if !u.exists() || u.is_masked() => Ok(()),
            (true, false) => systemctl(sys, &["start"], id),
            (false, true) => systemctl(sys, &["stop"], id),
            _ => Ok(()),
        });
        if let Err(e) = done {
            errors.push(e);
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

fn restore_startup(sys: &dyn Sys, id: &str, b: &Before) -> Result<(), String> {
    let mut u = show_one(sys, id)?;
    if b.startup.starts_with("masked") {
        return if u.exists() && !u.is_masked() {
            systemctl(sys, &["mask"], id)
        } else {
            Ok(())
        };
    }
    if u.is_masked() {
        u = unmask(sys, &u)?;
    }
    if !u.exists() {
        return Ok(());
    }
    match (b.startup.as_str(), u.startup.as_str()) {
        ("enabled", s) if s != "enabled" => systemctl(sys, &["enable"], id),
        ("enabled-runtime", s) if !s.starts_with("enabled") => {
            systemctl(sys, &["enable", "--runtime"], id)
        }
        ("disabled" | "linked", "enabled") => systemctl(sys, &["disable"], id),
        _ => Ok(()),
    }
}

fn result(state: SettingState, detail: String, rec: Option<&Record>) -> Applied {
    Applied {
        state,
        detail: Some(detail),
        record: rec.and_then(Record::value),
    }
}

impl Plugin for SystemdUnits {
    fn name(&self) -> &'static str {
        mdm_core::systemd_units::SETTING_NAME
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }
    fn unavailable(&self, sys: &dyn Sys) -> Option<String> {
        (sys.platform() == Platform::Linux && !has_systemd(sys))
            .then(|| "this device doesn't run systemd".to_string())
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let prev: Option<Record> = prev.and_then(|p| serde_json::from_value(p.clone()).ok());
        let fail = |e: String, rec: Option<&Record>| result(SettingState::Failed, e, rec);
        let s = match UnitSetting::parse(value) {
            Ok(s) => s,
            Err(e) => return fail(format!("invalid setting: {e}"), prev.as_ref()),
        };
        if let Some(e) = units::name_problem(&s.name) {
            return fail(format!("invalid setting: {e}"), prev.as_ref());
        }
        let ctx = context();
        let asked = prev.as_ref().map_or(s.name.as_str(), |r| r.unit.as_str());
        let unit = match show_one(sys, asked) {
            Ok(u) => u,
            Err(e) => return fail(format!("error: {e}"), prev.as_ref()),
        };
        if !unit.exists() {
            // Its sockets and timers may still be blocked by us.
            if let Some(r) = &prev {
                let all: Vec<String> = r.units.keys().cloned().collect();
                if let Err(e) = restore(sys, r, &all) {
                    return fail(e, prev.as_ref());
                }
            }
            return result(
                if s.absent_ok() {
                    SettingState::Compliant
                } else {
                    SettingState::Failed
                },
                format!("absent: {} is not installed", s.name),
                None,
            );
        }
        let mut rec = prev.clone().unwrap_or_else(|| Record {
            unit: unit.id.clone(),
            ..Default::default()
        });

        // What is turned off with it: what starts it now, and what this setting turned off
        // before (a blocked socket no longer says what it starts).
        let mut with: Vec<String> = vec![];
        if s.with_triggers() {
            with = unit.triggered_by.clone();
            with.extend(rec.units.keys().cloned());
            with.retain(|n| *n != unit.id && units::name_problem(n).is_none());
            with.sort();
            with.dedup();
        }
        let names: Vec<&str> = with.iter().map(String::as_str).collect();
        let triggers: Vec<Unit> = match show(sys, &names) {
            Ok(t) => t.into_iter().filter(Unit::exists).collect(),
            Err(e) => return fail(format!("error: {e}"), prev.as_ref()),
        };
        let known = std::iter::once(s.name.as_str())
            .chain([unit.id.as_str()])
            .chain(unit.names.iter().map(String::as_str))
            .chain(
                triggers
                    .iter()
                    .flat_map(|t| std::iter::once(&t.id).chain(&t.names).map(String::as_str)),
            );
        if let Some(why) = units::agent_refusal(&s, known) {
            return fail(format!("refused_critical: {why}"), prev.as_ref());
        }

        // Held after a safe-apply rollback until another value arrives.
        if rec.rolled_back.as_ref() == Some(value) {
            return fail(
                format!(
                    "rolled_back: {} was put back because the device lost contact with the server after it changed; a new version of the setting applies again",
                    s.name
                ),
                Some(&rec),
            );
        }
        rec.rolled_back = None;

        // Safe apply.
        if let Some(at) = rec.changed_at {
            if ctx.online && ctx.last_ok.is_some_and(|ok| ok > at) {
                rec.changed_at = None; // a later sync worked: the change is safe
            } else if !ctx.online
                && rec.changed_online
                && s.safe_apply()
                && ctx.safe_apply_minutes > 0
                && ctx.last_ok.is_none_or(|ok| ok <= at)
                && ctx.now - at >= (ctx.safe_apply_minutes * 60) as i64
            {
                let all: Vec<String> = rec.units.keys().cloned().collect();
                let detail = match restore(sys, &rec, &all) {
                    Ok(()) => format!(
                        "rolled_back: {} was put back because the device lost contact with the server for {} minutes after it changed",
                        s.name, ctx.safe_apply_minutes
                    ),
                    Err(e) => format!("rolled_back: putting {} back failed: {e}", s.name),
                };
                rec.changed_at = None;
                rec.rolled_back = Some(value.clone());
                return fail(detail, Some(&rec));
            }
        }

        let mut changed = false;
        let mut errors: Vec<String> = vec![];
        let mut note = |r: Result<bool, String>| match r {
            Ok(c) => changed |= c,
            Err(e) => errors.push(e),
        };

        // Sockets and timers an earlier value turned off and this one doesn't.
        let free: Vec<String> = rec
            .units
            .keys()
            .filter(|k| **k != unit.id && !with.contains(k))
            .cloned()
            .collect();
        if !free.is_empty() {
            let r = restore(sys, &rec, &free);
            if r.is_ok() {
                rec.units.retain(|k, _| !free.contains(k));
            }
            note(r.map(|()| true));
        }
        if let Some(want) = s.startup.as_deref() {
            if want != "enabled" {
                for t in &triggers {
                    note(set_startup(sys, &mut rec, t, want));
                }
            }
            note(set_startup(sys, &mut rec, &unit, want));
        }
        match s.state.as_deref() {
            Some("stopped") => {
                for t in &triggers {
                    note(stop(sys, &mut rec, t));
                }
                note(stop(sys, &mut rec, &unit));
            }
            Some("running") => note(start(sys, &mut rec, &unit)),
            _ => {}
        }

        if changed && s.safe_apply() {
            rec.changed_at = Some(ctx.now);
            rec.changed_online = ctx.online;
        }
        if !errors.is_empty() {
            return fail(errors.join("; "), Some(&rec));
        }
        let mut a = Applied::ok(changed, rec.value());
        if !triggers.is_empty() {
            let ids: Vec<&str> = triggers.iter().map(|t| t.id.as_str()).collect();
            a.detail = Some(format!("with it: {}", ids.join(", ")));
        }
        a
    }

    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        let r: Record = serde_json::from_value(record.clone()).map_err(|e| e.to_string())?;
        let all: Vec<String> = r.units.keys().cloned().collect();
        restore(sys, &r, &all)
    }
}

/// systemd is the running init system (`sd_booted`), not just installed.
fn has_systemd(sys: &dyn Sys) -> bool {
    sys.path_exists(Path::new("/run/systemd/system"))
}

const TYPES: &str = "--type=service,socket,timer,path";

/// The inventory section `systemd_units`; `None` where systemd doesn't run or doesn't answer
/// (not reported, never an empty list).
pub fn inventory(sys: &dyn Sys) -> Option<UnitsSection> {
    if sys.platform() != Platform::Linux || !has_systemd(sys) {
        return None;
    }
    let column = |args: &[&str]| -> Option<Vec<String>> {
        let o = sys.run("systemctl", args).ok().filter(|o| o.ok())?;
        Some(
            o.stdout
                .lines()
                .filter_map(|l| l.split_whitespace().next())
                .map(String::from)
                .collect(),
        )
    };
    let mut names: BTreeSet<String> = column(&[
        "list-unit-files",
        "--no-legend",
        "--no-pager",
        "--plain",
        TYPES,
    ])?
    .into_iter()
    .collect();
    // Instances of templates have no file of their own.
    names.extend(
        column(&[
            "list-units",
            "--all",
            "--no-legend",
            "--no-pager",
            "--plain",
            TYPES,
        ])?
        .into_iter()
        .filter(|n| n.contains('@')),
    );
    // Bare templates can't be started, and their instances are listed.
    let names: Vec<&str> = names
        .iter()
        .map(String::as_str)
        .filter(|n| !n.contains("@."))
        .take(units::MAX_ITEMS)
        .collect();
    let mut found: BTreeMap<String, Unit> = BTreeMap::new();
    for part in names.chunks(100) {
        for u in show(sys, part).ok()? {
            let passing = u.props.get("Transient").is_some_and(|t| t == "yes")
                || u.startup == "transient"
                // Made for one connection or one person (sshd@…, user@1000).
                || (u.id.contains('@') && !u.startup.starts_with("enabled") && !u.is_masked());
            if u.exists() && !passing {
                found.insert(u.id.clone(), u);
            }
        }
    }
    let writable = writable_files(sys, found.values());
    let items = found
        .into_values()
        .map(|u| {
            let mut findings = vec![];
            if u.active == "failed" {
                findings.push("failed".to_string());
            }
            if unit_files(&u).iter().any(|f| writable.contains(*f)) {
                findings.push("writable_unit".into());
            }
            if program(&u).is_some_and(|p| writable.contains(p)) {
                findings.push("writable_program".into());
            }
            let is_service = u.id.ends_with(".service");
            UnitItem {
                state: state_word(&u).into(),
                user: is_service.then(|| account(&u)),
                kind: if is_service {
                    u.kind.clone()
                } else {
                    u.id.rsplit('.').next().unwrap_or_default().into()
                },
                description: u
                    .props
                    .get("Description")
                    .map(|d| d.chars().take(200).collect())
                    .unwrap_or_default(),
                startup: u.startup,
                triggered_by: u.triggered_by,
                name: u.id,
                findings,
            }
        })
        .collect();
    Some(UnitsSection { items })
}

/// The unit's state in the words of contract §52.2. Units that run and end, and units something
/// else starts when needed, say so instead of what they do right now: otherwise the device's
/// history would fill with services that came and went.
fn state_word(u: &Unit) -> &'static str {
    let on_demand = !u.startup.starts_with("enabled")
        && (!u.triggered_by.is_empty() || u.props.get("BusName").is_some_and(|b| !b.is_empty()));
    if u.active == "failed" {
        "failed"
    } else if u.kind == "oneshot" {
        "oneshot"
    } else if on_demand && !u.is_masked() {
        "on_demand"
    } else if u.is_active() {
        "running"
    } else {
        "stopped"
    }
}

fn account(u: &Unit) -> String {
    if u.props.get("DynamicUser").is_some_and(|d| d == "yes") {
        return "dynamic".into();
    }
    match u.props.get("User").map(String::as_str) {
        None | Some("") | Some("0") => "root".into(),
        Some(x) => x.to_string(),
    }
}

/// The unit file and its drop-ins.
fn unit_files(u: &Unit) -> Vec<&str> {
    std::iter::once(u.fragment.as_str())
        .chain(
            u.props
                .get("DropInPaths")
                .map(String::as_str)
                .unwrap_or_default()
                .split_whitespace(),
        )
        .filter(|p| p.starts_with('/') && *p != "/dev/null")
        .collect()
}

/// The program a service runs as root: `ExecStart={ path=/usr/sbin/cupsd ; argv[]=… }`.
fn program(u: &Unit) -> Option<&str> {
    if !u.id.ends_with(".service") || account(u) != "root" {
        return None;
    }
    let rest = u.props.get("ExecStart")?.split_once("path=")?.1;
    Some(rest.split(" ;").next()?.trim()).filter(|p| p.starts_with('/'))
}

/// Of the units' files and programs, those someone other than root can change or replace: the file
/// itself, or the folder it is in.
fn writable_files<'a>(sys: &dyn Sys, all: impl Iterator<Item = &'a Unit>) -> BTreeSet<String> {
    let parent = |p: &str| p.rsplit_once('/').map(|(d, _)| d.to_string());
    let mut files: BTreeSet<String> = BTreeSet::new();
    for u in all {
        files.extend(
            unit_files(u)
                .into_iter()
                .chain(program(u))
                .map(String::from),
        );
    }
    let asked: BTreeSet<String> = files
        .iter()
        .cloned()
        .chain(files.iter().filter_map(|f| parent(f)))
        .filter(|p| !p.is_empty())
        .collect();
    let asked: Vec<&str> = asked.iter().map(String::as_str).collect();
    let mut open: BTreeSet<String> = BTreeSet::new();
    for part in asked.chunks(200) {
        let mut args = vec!["-L", "-c", "%u %g %f %n", "--"];
        args.extend(part);
        // Missing files make stat answer 1 and still list the others.
        let Ok(o) = sys.run("stat", &args) else {
            continue;
        };
        for l in o.stdout.lines() {
            let mut f = l.splitn(4, ' ');
            let (Some(uid), Some(gid), Some(mode), Some(path)) =
                (f.next(), f.next(), f.next(), f.next())
            else {
                continue;
            };
            // The raw mode in hex, with the kind of file: packages block units with a link to
            // /dev/null, which everyone may write to and nobody can change.
            let mode = u32::from_str_radix(mode, 16).unwrap_or(0);
            if !matches!(mode & 0o170000, 0o100000 | 0o040000) {
                continue;
            }
            if uid != "0" || mode & 0o002 != 0 || (mode & 0o020 != 0 && gid != "0") {
                open.insert(path.to_string());
            }
        }
    }
    files
        .into_iter()
        .filter(|f| open.contains(f) || parent(f).is_some_and(|d| open.contains(&d)))
        .collect()
}

#[cfg(test)]
#[path = "systemd_units_tests.rs"]
mod tests;
