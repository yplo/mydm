// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Listening ports (docs/design/listening-ports.md): which ports this device listens on and for
//! which program, which of them other machines use (training), and closing the rest.
//!
//! [`configure`] runs every round after the settings: it lists the listeners, writes the firewall
//! rules of the mode (`mdm.agent_config@1` `port_hardening`) and adds up what they counted. Only
//! an explicit `enforce` ever closes a port; without a policy, with an older server or with a
//! mode this build doesn't know, nothing is closed. [`sync`] sends the day's totals.
//!
//! Exceptions are the rules of every held `desktop.port_exceptions@1`, and the inbound allow
//! rules of `desktop.firewall@1`: a port an admin opened there isn't closed here.
//!
//! Security path: owner's review needed.

pub mod linux;
pub mod windows;

use crate::net::Client;
use crate::sys::Sys;
use anyhow::Result;
use chrono::{DateTime, Duration, NaiveDate, Utc};
use mdm_core::policy::MergedPolicy;
use mdm_core::ports::{
    self as core, coarse, port_range, Mode, Observation, ObservationBatch, Port, Ports, Rule,
    CLOSED, MAX_NETWORKS, MAX_OBSERVATIONS, OPEN,
};
use mdm_core::Platform;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

/// One socket that waits for connections.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Listener {
    pub protocol: String,
    pub address: IpAddr,
    pub port: u16,
    pub pid: u32,
    pub program: Option<String>,
    pub path: Option<String>,
    pub service: Option<String>,
    /// From the range the system hands out by itself.
    pub dynamic: bool,
}

impl Listener {
    fn local(&self) -> bool {
        self.address.is_loopback()
    }
    fn port(&self, dynamic: bool) -> Port {
        Port {
            protocol: self.protocol.clone(),
            port: if dynamic { 0 } else { self.port },
            dynamic,
            addresses: if self.address.is_unspecified() {
                vec![]
            } else {
                vec![self.address.to_string()]
            },
            program: self.program.clone(),
            path: self.path.clone(),
            service: self.service.clone(),
            ..Default::default()
        }
    }
    /// Answers to the device's own requests for an address: never closed.
    fn essential(&self) -> bool {
        self.protocol == "udp" && matches!(self.port, 68 | 546)
    }
}

/// An exception worked out against what listens now.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Resolved {
    pub name: String,
    /// `tcp`, `udp` or `ping`.
    pub protocol: String,
    /// Empty: none now (Linux), or every port of the program or service (Windows).
    pub ports: Vec<(u16, u16)>,
    pub remote: Vec<String>,
    /// Full path of the program (Windows firewall rules name one).
    pub program: Option<String>,
    pub service: Option<String>,
}

/// New connections counted for one port from one network since the last look.
#[derive(Debug, Clone, PartialEq)]
pub struct Seen {
    pub protocol: String,
    pub port: u16,
    pub from: IpAddr,
    pub count: u64,
    pub blocked: bool,
}

/// What this module remembers between rounds (`ports.json`).
#[derive(Debug, Default, Serialize, Deserialize)]
struct Book {
    /// The server takes port reports; nothing is recorded before it said so.
    #[serde(default)]
    server_takes: bool,
    #[serde(default)]
    asked_at: Option<DateTime<Utc>>,
    #[serde(default)]
    training_since: Option<DateTime<Utc>>,
    #[serde(default)]
    counted_at: Option<DateTime<Utc>>,
    /// The rules in place, as last written.
    #[serde(default)]
    rules: Option<String>,
    #[serde(default)]
    section: Option<Ports>,
    /// `<day> <port key>` to the day's totals.
    #[serde(default)]
    totals: BTreeMap<String, Observation>,
    #[serde(default)]
    unsent: bool,
    #[serde(default)]
    sent_at: Option<DateTime<Utc>>,
    /// Ports of the dynamic range by program, with the process that had each: a port another
    /// process of the same program has again is a fixed one.
    #[serde(default)]
    range: BTreeMap<String, u32>,
    #[serde(default)]
    fixed: BTreeSet<String>,
    #[serde(default)]
    windows: windows::Kept,
}

/// The set of ports changed since the inventory last went out.
static INVENTORY_DUE: AtomicBool = AtomicBool::new(false);

fn book_path(dir: &Path) -> PathBuf {
    dir.join("ports.json")
}

fn load(dir: &Path) -> Book {
    std::fs::read(book_path(dir))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save(dir: &Path, b: &Book) -> Result<()> {
    crate::state::write_private(&book_path(dir), &serde_json::to_vec(b)?)
}

// ---- Policy ---------------------------------------------------------------------------------

pub fn mode(merged: &MergedPolicy) -> Mode {
    Mode::parse(
        merged
            .settings
            .iter()
            .find(|s| s.setting.type_name() == "mdm.agent_config")
            .and_then(|s| s.setting.value["port_hardening"].as_str()),
    )
}

/// Every exception that counts now. A rule this build can't read is left out and named.
pub fn exceptions(merged: &MergedPolicy, now: DateTime<Utc>) -> (Vec<Rule>, Vec<String>) {
    let mut rules = vec![];
    let mut problems = vec![];
    for s in &merged.settings {
        match s.setting.type_name() {
            core::SETTING_NAME => {
                let one_by_one = s.setting.value["rules"].as_array().into_iter().flatten();
                for r in one_by_one {
                    match serde_json::from_value::<Rule>(r.clone())
                        .map_err(|e| e.to_string())
                        .and_then(|r| r.check().map(|()| r))
                    {
                        Ok(r) => rules.push(r),
                        Err(e) => problems.push(format!("port exception not used: {e}")),
                    }
                }
            }
            "desktop.firewall" => rules.extend(firewall_rules(&s.setting.value)),
            _ => {}
        }
    }
    rules.retain(|r| r.active(now));
    (rules, problems)
}

/// The inbound allow rules of `desktop.firewall@1` as exceptions.
fn firewall_rules(value: &Value) -> Vec<Rule> {
    let texts = |v: &Value| -> Vec<String> {
        v.as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect()
    };
    value["rules"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| r["direction"] == "in" && r["action"] == "allow")
        .flat_map(|r| {
            let protocols: &[&str] = match r["protocol"].as_str() {
                Some("tcp") => &["tcp"],
                Some("udp") => &["udp"],
                Some("icmp") => &["ping"],
                _ => &["tcp", "udp", "ping"],
            };
            protocols
                .iter()
                .map(|p| {
                    let ports = texts(&r["ports"]);
                    Rule {
                        name: r["name"].as_str().unwrap_or("firewall").to_string(),
                        protocol: p.to_string(),
                        ports: match *p {
                            "ping" => vec![],
                            _ if ports.is_empty() => vec!["1-65535".into()],
                            _ => ports,
                        },
                        remote: texts(&r["remote"]),
                        ..Default::default()
                    }
                })
                .collect::<Vec<_>>()
        })
        .filter(|r| r.check().is_ok())
        .collect()
}

/// Which ports each exception opens now. One for a program or service opens its ports while
/// that program listens there or nobody does (a service about to start again), and not while
/// another program does.
pub fn resolve(rules: &[Rule], listeners: &[Listener], windows: bool) -> Vec<Resolved> {
    let open: Vec<&Listener> = listeners.iter().filter(|l| !l.local()).collect();
    let mut out = vec![];
    for r in rules {
        let mut x = Resolved {
            name: r.name.clone(),
            protocol: r.protocol.clone(),
            ports: vec![],
            remote: r.remote.clone(),
            program: None,
            service: None,
        };
        let named = r.program.is_some() || r.service.is_some();
        let wanted: Vec<(u16, u16)> = r.ports.iter().filter_map(|p| port_range(p)).collect();
        if r.protocol == "ping" || !named {
            x.ports = wanted;
            out.push(x);
            continue;
        }
        let mine = |l: &&&Listener| r.same_listener(&l.port(false));
        if windows {
            // Windows checks the program or service itself. Rules name a program by its path:
            // a file name alone becomes the paths that listen now.
            x.ports = wanted;
            x.service = r.service.clone();
            match &r.program {
                Some(p) if !p.contains(['\\', '/']) && !p.eq_ignore_ascii_case("system") => {
                    let paths: BTreeSet<&String> = open
                        .iter()
                        .filter(mine)
                        .filter_map(|l| l.path.as_ref())
                        .collect();
                    for p in paths {
                        x.program = Some(p.clone());
                        out.push(x.clone());
                    }
                }
                p => {
                    x.program = p.clone();
                    out.push(x);
                }
            }
            continue;
        }
        let of = |l: &&&Listener| l.protocol == r.protocol;
        let mut ports: BTreeSet<(u16, u16)> = BTreeSet::new();
        for (a, b) in &wanted {
            let there: Vec<&&Listener> = open
                .iter()
                .filter(of)
                .filter(|l| (*a..=*b).contains(&l.port))
                .collect();
            if there.iter().all(&mine) {
                ports.insert((*a, *b));
            } else {
                // Only the ports of the range that belong to the program.
                ports.extend(there.iter().filter(|l| mine(l)).map(|l| (l.port, l.port)));
            }
        }
        if wanted.is_empty() {
            for l in open.iter().filter(of).filter(mine) {
                let others = open
                    .iter()
                    .filter(of)
                    .any(|o| o.port == l.port && !r.same_listener(&o.port(false)));
                if !others {
                    ports.insert((l.port, l.port));
                }
            }
        }
        x.ports = ports.into_iter().collect();
        out.push(x);
    }
    out
}

// ---- Rounds ---------------------------------------------------------------------------------

impl Book {
    /// Whether a port of the dynamic range really changes: once another process of the same
    /// program has the same one, it is fixed.
    fn note_range(&mut self, listeners: &[Listener]) {
        let mut now = BTreeMap::new();
        for l in listeners.iter().filter(|l| l.dynamic && !l.local()) {
            let k = Self::range_key(l);
            if self.range.get(&k).is_some_and(|pid| *pid != l.pid) {
                self.fixed.insert(k.clone());
            }
            now.insert(k, l.pid);
        }
        // Remember for a while what is gone: a service between stop and start. Bounded, as
        // programs open such ports all the time.
        for (k, pid) in std::mem::take(&mut self.range) {
            if now.len() < 2_000 {
                now.entry(k).or_insert(pid);
            }
        }
        self.range = now;
        while self.fixed.len() > 500 {
            self.fixed.pop_first();
        }
    }
    fn range_key(l: &Listener) -> String {
        format!(
            "{} {} {}",
            l.protocol,
            l.port,
            l.service.as_deref().or(l.program.as_deref()).unwrap_or("?")
        )
    }
    fn is_dynamic(&self, l: &Listener) -> bool {
        l.dynamic && !self.fixed.contains(&Self::range_key(l))
    }

    /// Adds what the rules counted to the day's totals.
    fn add(&mut self, seen: &[Seen], listeners: &[Listener], now: DateTime<Utc>) {
        let day = now.date_naive();
        for s in seen {
            let l = listeners
                .iter()
                .find(|l| !l.local() && l.protocol == s.protocol && l.port == s.port);
            let p = l.map_or_else(
                // Gone since, or a published container port nobody on the host holds.
                || Port {
                    protocol: s.protocol.clone(),
                    port: s.port,
                    program: Some("container".into()),
                    ..Default::default()
                },
                |l| l.port(self.is_dynamic(l)),
            );
            let o = self
                .totals
                .entry(format!("{day} {}", p.key()))
                .or_insert_with(|| Observation {
                    day,
                    protocol: p.protocol,
                    port: p.port,
                    dynamic: p.dynamic,
                    program: p.program,
                    path: p.path,
                    service: p.service,
                    connections: 0,
                    blocked: 0,
                    networks: vec![],
                    last_at: now,
                });
            if s.blocked {
                o.blocked = o.blocked.saturating_add(s.count);
            } else {
                o.connections = o.connections.saturating_add(s.count);
            }
            o.last_at = now;
            let net = coarse(s.from);
            if o.networks.len() < MAX_NETWORKS && !o.networks.contains(&net) {
                o.networks.push(net);
            }
            self.unsent = true;
        }
        let oldest: NaiveDate = day - Duration::days(30);
        self.totals.retain(|_, o| o.day >= oldest);
        while self.totals.len() > 5_000 {
            self.totals.pop_first();
        }
    }
}

/// The inventory section from what listens now. `open`: `None` while nothing is closed.
fn section(book: &Book, listeners: &[Listener], open: Option<&[Rule]>) -> Ports {
    let mut out = Ports::default();
    for l in listeners {
        if l.local() {
            out.local_only += 1;
            continue;
        }
        let mut p = l.port(book.is_dynamic(l));
        if let Some(rules) = open {
            // Against the real number: an exception for a range covers a changing port in it.
            let real = l.port(false);
            let by = rules.iter().find(|r| r.covers(&real));
            p.exception = by.map(|r| r.name.clone());
            p.state = Some(
                if by.is_some() || l.essential() {
                    OPEN
                } else {
                    CLOSED
                }
                .into(),
            );
        }
        out.ports.push(p);
    }
    out.fit()
}

/// Whether this device can list its ports at all.
fn supported(sys: &dyn Sys) -> bool {
    match sys.platform() {
        Platform::Linux => cfg!(target_os = "linux") || !sys.is_real(),
        Platform::Windows => crate::winver::needs_windows_10(sys).is_none(),
        _ => false,
    }
}

/// One round: list, write the rules, count.
pub fn configure(dir: &Path, sys: &dyn Sys, merged: &MergedPolicy) -> Vec<String> {
    if !supported(sys) || !sys.is_real() {
        return vec![];
    }
    let now = Utc::now();
    if sys.platform() == Platform::Windows {
        return windows::round(dir, sys, merged, now);
    }
    let activated = match sys.run(
        "systemctl",
        &["list-sockets", "--all", "--no-legend", "--plain"],
    ) {
        Ok(o) if o.ok() => linux::activated(&o.stdout),
        _ => BTreeMap::new(),
    };
    match linux::listeners(Path::new("/"), &activated) {
        Ok(l) => round_linux(dir, sys, merged, &l, linux::kubernetes(Path::new("/")), now),
        Err(e) => vec![e],
    }
}

pub fn round_linux(
    dir: &Path,
    sys: &dyn Sys,
    merged: &MergedPolicy,
    listeners: &[Listener],
    kubernetes: bool,
    now: DateTime<Utc>,
) -> Vec<String> {
    let mut book = load(dir);
    let mode = mode(merged);
    let (rules, mut problems) = exceptions(merged, now);
    book.note_range(listeners);

    // What the rules in place counted, before they may be replaced.
    let mut seen = vec![];
    if book.rules.is_some() {
        let mut there = true;
        for (set, blocked) in [
            ("seen4", false),
            ("seen6", false),
            ("closed4", true),
            ("closed6", true),
        ] {
            match sys.run("nft", &["-nj", "list", "set", "inet", linux::TABLE, set]) {
                Ok(o) if o.ok() => {
                    let got = linux::counts(&o.stdout, blocked);
                    if !got.is_empty() {
                        let _ = sys.run("nft", &["flush", "set", "inet", linux::TABLE, set]);
                        seen.extend(got);
                    }
                }
                _ => there = false,
            }
        }
        if !there {
            // Restarted, or somebody removed the table: written again below.
            book.rules = None;
        }
    }
    book.add(&seen, listeners, now);

    let wanted = match mode {
        Mode::Off => None,
        // An older server has no place for what training records.
        Mode::Train if !book.server_takes => None,
        m => {
            let ports: BTreeSet<(String, u16)> = listeners
                .iter()
                .filter(|l| !l.local())
                .map(|l| (l.protocol.clone(), l.port))
                .collect();
            Some(linux::ruleset(
                m,
                &ports,
                &resolve(&rules, listeners, false),
                kubernetes,
            ))
        }
    };
    let mut problem = None;
    if wanted != book.rules {
        match &wanted {
            Some(w) => match load_table(dir, sys, w) {
                Ok(()) => book.rules = wanted.clone(),
                Err(e) => problem = Some(e),
            },
            None => {
                let _ = sys.run("nft", &["delete", "table", "inet", linux::TABLE]);
                book.rules = None;
            }
        }
    }
    let closing = mode == Mode::Enforce && book.rules.is_some() && problem.is_none();
    finish(&mut book, mode, problem.clone(), now);
    let held = section(&book, listeners, closing.then_some(rules.as_slice()));
    keep_section(&mut book, held, mode, problem.clone());
    problems.extend(problem);
    if let Err(e) = save(dir, &book) {
        problems.push(format!("listening ports: {e}"));
    }
    problems
}

/// Since when this device has recorded without a break. More than two days without a look is one.
fn finish(book: &mut Book, mode: Mode, problem: Option<String>, now: DateTime<Utc>) {
    if mode == Mode::Off || problem.is_some() || book.rules.is_none() {
        book.training_since = None;
        book.counted_at = None;
        return;
    }
    let broken = book
        .counted_at
        .is_none_or(|t| now - t > Duration::days(2) || t > now + Duration::days(1));
    if broken || book.training_since.is_none() {
        book.training_since = Some(now);
    }
    book.counted_at = Some(now);
}

fn keep_section(book: &mut Book, mut s: Ports, mode: Mode, problem: Option<String>) {
    s.mode = Some(mode.as_str().into());
    s.problem = problem.map(|p| p.chars().take(300).collect());
    s.training_since = book.training_since;
    let keys = |p: &Ports| -> Vec<(String, Option<String>)> {
        p.ports.iter().map(|x| (x.key(), x.state.clone())).collect()
    };
    let changed = book.section.as_ref().is_none_or(|o| {
        keys(o) != keys(&s)
            || o.mode != s.mode
            || o.problem != s.problem
            || o.warnings != s.warnings
    });
    if changed {
        INVENTORY_DUE.store(true, Ordering::Relaxed);
    }
    book.section = Some(s);
}

fn load_table(dir: &Path, sys: &dyn Sys, ruleset: &str) -> Result<(), String> {
    let file = dir.join("ports.nft");
    sys.write(&file, ruleset.as_bytes(), 0o600)
        .map_err(|e| format!("listening ports: {e}"))?;
    match sys.run("nft", &["-f", &file.to_string_lossy()]) {
        Ok(o) if o.ok() => Ok(()),
        Ok(o) => Err(format!("nftables refused the rules: {}", o.text())),
        Err(_) => Err("needs nftables: install the package nftables".into()),
    }
}

/// The section `listening_ports`; `None` where this device doesn't list ports.
pub fn inventory(dir: &Path) -> Option<Value> {
    serde_json::to_value(load(dir).section?).ok()
}

/// Whether ports came, went or were closed since this was last asked.
pub fn take_inventory_due() -> bool {
    INVENTORY_DUE.swap(false, Ordering::Relaxed)
}

/// Sends the days' totals, at most once an hour. The first call asks the server whether it takes
/// them; one that doesn't is asked again once a day.
pub async fn sync(client: &Client, dir: &Path) -> Result<()> {
    let mut book = load(dir);
    let now = Utc::now();
    let since = |t: Option<DateTime<Utc>>, d: Duration| t.is_none_or(|t| now - t >= d || t > now);
    if book.server_takes {
        if !book.unsent || !since(book.sent_at, Duration::hours(1)) {
            return Ok(());
        }
    } else if !since(book.asked_at, Duration::days(1)) {
        return Ok(());
    }
    let items: Vec<Observation> = book
        .totals
        .values()
        .rev()
        .take(MAX_OBSERVATIONS)
        .cloned()
        .collect();
    book.asked_at = Some(now);
    let resp = client
        .post("/device/v1/ports/observations", &ObservationBatch { items })
        .await?;
    book.server_takes = resp.status != reqwest::StatusCode::NOT_FOUND;
    if book.server_takes {
        resp.ok()?;
        book.sent_at = Some(now);
        book.unsent = false;
        // Days that are over are complete; today's totals go again as they grow.
        let today = now.date_naive();
        if book.totals.len() <= MAX_OBSERVATIONS {
            book.totals.retain(|_, o| o.day >= today);
        }
    }
    save(dir, &book)?;
    Ok(())
}

/// Opens every port this module closed and forgets what it recorded (unenrollment).
pub fn teardown_all(dir: &Path, sys: &dyn Sys) -> Vec<String> {
    let book = load(dir);
    let mut problems = vec![];
    if sys.platform() == Platform::Windows {
        problems.extend(windows::undo(sys, &book.windows).err());
    } else if book.rules.is_some() {
        // Not there is fine.
        let _ = sys.run("nft", &["delete", "table", "inet", linux::TABLE]);
    }
    let _ = sys.remove(&dir.join("ports.nft"));
    let _ = sys.remove(&book_path(dir));
    problems
}

#[cfg(test)]
mod tests;
