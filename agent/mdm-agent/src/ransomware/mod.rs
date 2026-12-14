// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Ransomware protection on Windows and Linux (docs/design/ransomware-protection.md; contract
//! §47; security path: the agent ends and blocks programs by itself).
//!
//! The watchers ([`linux`], [`windows`]) say which process changed which file. [`Engine`] counts
//! that per program group, asks [`mdm_core::ransomware`] what it amounts to, and acts through
//! [`Host`], so everything that decides is tested without an OS. [`Runtime`] holds what must
//! survive a restart: blocked programs, unsent incidents, decoys, and until when the device is
//! cut off from the network.

pub mod decoy;
pub mod isolate;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(windows)]
pub mod windows;

#[cfg(target_os = "linux")]
use linux as os;
#[cfg(windows)]
use windows as os;

use crate::net::Client;
use crate::plugins::{Applied, Plugin};
use crate::sys::Sys;
use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Utc};
use mdm_core::app_control::ProgramIdentity;
use mdm_core::policy::{CommandStatus, MergedPolicy, SettingState};
use mdm_core::ransomware::{
    self as core, Action, Change, CommandParams, Content, FolderAccess, Group, Incident,
    IncidentsRequest, Kind, Mode, Program, Setting, Verdict,
};
use mdm_core::Platform;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Instant;
use uuid::Uuid;

const BOOK: &str = "ransomware.json";
/// Incidents kept until the server has them; the oldest goes first.
const MAX_UNSENT: usize = 200;
const MAX_BLOCKED: usize = 500;
const MAX_RELEASED: usize = 500;

// =============================================================================================
// What survives a restart
// =============================================================================================

/// A program that may not start again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Blocked {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Book {
    /// When this device first had to stop programs: the learning days count from here.
    #[serde(default)]
    pub since: Option<DateTime<Utc>>,
    #[serde(default)]
    pub blocked: Vec<Blocked>,
    /// Windows: files whose permissions deny starting them, because of `blocked`.
    #[serde(default)]
    pub denied: Vec<String>,
    /// SHA-256 of programs an admin released on this device.
    #[serde(default)]
    pub released: Vec<String>,
    #[serde(default)]
    pub unsent: Vec<Incident>,
    #[serde(default)]
    pub isolated_until: Option<DateTime<Utc>>,
    #[serde(default)]
    pub decoys: Vec<decoy::Decoy>,
}

/// The decoy files on this device, for whoever may read the agent's state.
pub fn decoys(dir: &Path) -> Result<Vec<PathBuf>> {
    match std::fs::read(dir.join(BOOK)) {
        Ok(b) => Ok(serde_json::from_slice::<Book>(&b)?
            .decoys
            .into_iter()
            .map(|d| d.path)
            .collect()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(vec![]),
        Err(e) => Err(e).context("reading the list of decoys"),
    }
}

fn load(dir: &Path) -> Book {
    std::fs::read(dir.join(BOOK))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save(dir: &Path, b: &Book) -> Result<()> {
    let tmp = dir.join(format!("{BOOK}.tmp"));
    std::fs::write(&tmp, serde_json::to_vec(b)?).context("writing the ransomware book")?;
    std::fs::rename(&tmp, dir.join(BOOK)).context("saving the ransomware book")?;
    Ok(())
}

// =============================================================================================
// The engine
// =============================================================================================

/// A process, as the watchers know it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proc {
    pub pid: u32,
    pub parent: u32,
    pub exe: String,
}

/// A process changed a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raw {
    pub pid: u32,
    pub path: String,
    pub was: Option<String>,
    pub kind: Kind,
    pub content: Content,
}

/// What the engine needs from the OS.
pub trait Host {
    fn process(&self, pid: u32) -> Option<Proc>;
    /// The program the process runs now.
    fn image(&self, pid: u32) -> Option<String>;
    /// CPU time of the process so far, with that of its ended children where the OS knows it.
    fn cpu_ms(&self, pid: u32) -> Option<u64>;
    /// Processes started by these, directly or not.
    fn descendants(&self, pids: &BTreeSet<u32>) -> BTreeSet<u32>;
    fn exists(&self, path: &str) -> bool;
    fn user_writable(&self, exe: &str) -> bool;
    fn identify(&self, exe: &str) -> ProgramIdentity;
    fn suspend(&self, pids: &BTreeSet<u32>);
    fn resume(&self, pids: &BTreeSet<u32>);
    /// Ends them; an error names what is still running.
    fn end(&self, pids: &BTreeSet<u32>) -> Result<(), String>;
    fn user(&self, pid: u32) -> Option<String>;
    /// The script an interpreter runs.
    fn script(&self, pid: u32) -> Option<String>;
}

/// The setting as it applies now.
#[derive(Debug, Clone, Default)]
pub struct Config {
    pub setting: Setting,
    /// Stop programs; otherwise only report.
    pub enforce: bool,
    pub released: BTreeSet<String>,
    /// Normalised.
    pub roots: Vec<String>,
    pub ignored: Vec<String>,
    /// Decoy files, and the folders the agent made for some of them.
    pub decoys: BTreeSet<String>,
    pub decoy_folders: BTreeSet<String>,
}

impl Config {
    pub fn active(&self) -> bool {
        self.setting.active()
    }

    /// Whether changes of this file count at all.
    pub fn wants(&self, path: &str) -> bool {
        core::counts(path, &self.roots, &self.ignored) || self.is_decoy(path)
    }

    fn know(&mut self, d: &decoy::Decoy) {
        let path = core::norm(&d.path.to_string_lossy());
        if let Some((folder, _)) = path.rsplit_once('/').filter(|_| d.folder) {
            self.decoy_folders.insert(folder.to_string());
        }
        self.decoys.insert(path);
    }

    /// Whether it is one of the decoys, also after it got another ending, or anything in one of
    /// their folders.
    pub fn is_decoy(&self, path: &str) -> bool {
        let p = core::norm(path);
        self.decoys.contains(&p)
            || core::original(&p).is_some_and(|o| self.decoys.contains(o))
            || p.rsplit_once('/')
                .is_some_and(|(folder, _)| self.decoy_folders.contains(folder))
    }
}

/// CPU use of a group since a while ago.
#[derive(Debug, Default)]
struct Cpu {
    at: u64,
    base: HashMap<u32, u64>,
    last: HashMap<u32, u64>,
}

impl Cpu {
    fn join(&mut self, pid: u32, now: u64, host: &dyn Host) {
        if self.base.is_empty() {
            self.at = now;
        }
        if let std::collections::hash_map::Entry::Vacant(e) = self.base.entry(pid) {
            let v = host.cpu_ms(pid).unwrap_or(0);
            e.insert(v);
            self.last.insert(pid, v);
        }
    }

    /// Percent of one core.
    fn percent(&mut self, now: u64, window: u64, host: &dyn Host) -> f64 {
        let mut used = 0u64;
        for (pid, base) in &self.base {
            let last = self.last.entry(*pid).or_insert(*base);
            if let Some(v) = host.cpu_ms(*pid) {
                *last = v.max(*last);
            }
            used += last.saturating_sub(*base);
        }
        let took = now.saturating_sub(self.at).max(1);
        if took > window * 3 {
            self.at = now;
            self.base.clone_from(&self.last);
        }
        used as f64 * 100.0 / took as f64
    }
}

#[derive(Debug, Default)]
struct Running {
    files: Group,
    pids: BTreeSet<u32>,
    cpu: Cpu,
    judged: u64,
    exe: String,
    driver: u32,
}

/// What the engine decided and did.
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    pub incident: Incident,
    /// Programs that must not start again.
    pub block: Vec<(String, String)>,
}

/// How often a group is judged at most.
const JUDGE_EVERY_MS: u64 = 100;
/// So many processes of one program by one parent: the parent drives them.
const DRIVEN: usize = 5;
/// An allowed program isn't looked at again for so long.
const CLEARED_MS: u64 = 600_000;
/// The same program is reported (not stopped) once in so long.
const REPORT_EVERY_MS: u64 = 86_400_000;

/// Counts changes per program group and decides.
#[derive(Debug, Default)]
pub struct Engine {
    procs: HashMap<u32, Proc>,
    groups: HashMap<(u32, String), Running>,
    cleared: HashMap<String, u64>,
    reported: HashMap<String, u64>,
    pruned: u64,
}

impl Engine {
    /// A process started (IDs are used again, so this replaces what was known).
    pub fn started(&mut self, p: Proc) {
        if self.procs.len() > 50_000 {
            self.procs.clear();
        }
        self.procs.insert(p.pid, p);
    }

    fn process(&mut self, pid: u32, host: &dyn Host) -> Option<Proc> {
        if let Some(p) = self.procs.get(&pid) {
            return Some(p.clone());
        }
        let p = host.process(pid)?;
        self.procs.insert(pid, p.clone());
        Some(p)
    }

    /// The parent that isn't the same program, and the program: worker processes count together.
    fn group_of(&mut self, p: &Proc, host: &dyn Host) -> (u32, String) {
        let exe = core::norm(&p.exe);
        let mut parent = p.parent;
        for _ in 0..8 {
            match self.process(parent, host) {
                Some(up) if up.pid != p.pid && core::norm(&up.exe) == exe => parent = up.parent,
                _ => break,
            }
        }
        (parent, exe)
    }

    /// One changed file. Returns what was done when the program gave itself away.
    pub fn change(
        &mut self,
        raw: Raw,
        now: u64,
        cfg: &Config,
        host: &dyn Host,
        at: DateTime<Utc>,
    ) -> Option<Outcome> {
        if now.saturating_sub(self.pruned) > 60_000 {
            self.pruned = now;
            self.groups.retain(|_, g| g.files.prune(now));
            self.cleared
                .retain(|_, t| now.saturating_sub(*t) < CLEARED_MS);
            self.reported
                .retain(|_, t| now.saturating_sub(*t) < REPORT_EVERY_MS);
        }
        let p = self.process(raw.pid, host)?;
        let key = self.group_of(&p, host);
        if self.cleared.contains_key(&key.1) {
            return None;
        }
        let g = self.groups.entry(key.clone()).or_default();
        if g.exe.is_empty() {
            g.exe.clone_from(&p.exe);
            g.driver = key.0;
        }
        if g.pids.insert(raw.pid) {
            g.cpu.join(raw.pid, now, host);
            if g.pids.len() == DRIVEN {
                g.cpu.join(g.driver, now, host);
            }
        }
        let decoy = cfg.is_decoy(&raw.path) || raw.was.as_deref().is_some_and(|w| cfg.is_decoy(w));
        g.files.add(Change {
            at: now,
            path: raw.path,
            was: raw.was,
            kind: raw.kind,
            content: raw.content,
            decoy,
        });
        if now.saturating_sub(g.judged) < JUDGE_EVERY_MS && !decoy {
            return None;
        }
        if !g.files.due(now, &cfg.setting) {
            return None;
        }
        g.judged = now;
        g.files.settle(|p| host.exists(p));
        let facts = Program {
            cpu: g
                .cpu
                .percent(now, u64::from(cfg.setting.window_seconds) * 1000, host),
            user_writable: host.user_writable(&g.exe),
        };
        let mut f = g.files.judge(now, &cfg.setting, facts)?;
        let act = cfg.enforce
            && (f.verdict == Verdict::Ransomware
                || (f.verdict == Verdict::FastWriter && cfg.setting.stop_fast_writers));
        if !act && self.reported.contains_key(&key.1) {
            return None;
        }
        let (exe, driver, mut pids) = (g.exe.clone(), g.driver, g.pids.clone());
        let drives = pids.len() >= DRIVEN;
        // IDs are used again: only processes that still are this program.
        pids.retain(|p| host.image(*p).is_some_and(|x| core::norm(&x) == key.1));

        // Who it is takes a moment (its hash, its signature): meanwhile it does nothing.
        let mut targets = host.descendants(&pids);
        targets.extend(pids.iter().copied());
        let up = self.process(driver, host);
        let system = |h: &dyn Host, exe: &str| {
            core::never_end(exe) && (exe.is_empty() || !h.user_writable(exe))
        };
        let drives = drives && up.as_ref().is_some_and(|u| !system(host, &u.exe));
        if drives {
            targets.insert(driver);
        }
        let mine = std::process::id();
        targets.retain(|p| *p > 4 && *p != mine);
        let untouchable = system(host, &exe);
        if act && !untouchable {
            host.suspend(&targets);
        }
        let id = host.identify(&exe);
        let allowed = id.mydm
            || id.sha256.as_ref().is_some_and(|h| cfg.released.contains(h))
            || cfg.setting.allowed_programs.iter().any(|a| a.matches(&id));
        let compiler = core::compiler(&id) && f.fits_a_compiler();
        if allowed || compiler {
            if act && !untouchable {
                host.resume(&targets);
            }
            // A file users can write may be another program by the next time.
            // A compiler is looked at again: its name covers only what compilers do.
            if allowed && !id.user_writable {
                self.cleared.insert(key.1.clone(), now);
            }
            self.groups.remove(&key);
            return None;
        }
        let first = pids.iter().next_back().copied().unwrap_or(raw.pid);
        let user = host.user(first);
        let script = if core::interpreter(&exe) {
            host.script(first)
        } else if drives && up.as_ref().is_some_and(|u| core::interpreter(&u.exe)) {
            host.script(driver)
        } else {
            None
        };
        let (mut action, mut detail, mut block) = (Action::Reported, None, vec![]);
        if act && untouchable {
            action = Action::NotStopped;
            detail = Some("a part of the operating system did it, which can't be ended".into());
        } else if act {
            match host.end(&targets) {
                Ok(()) => {
                    action = Action::Stopped;
                    if targets.is_empty() {
                        detail = Some("it had ended by itself already".into());
                    }
                }
                Err(e) => {
                    action = Action::NotStopped;
                    detail = Some(e);
                }
            }
            if cfg.setting.block_program {
                let mut what = vec![id.clone()];
                if drives {
                    what.extend(up.as_ref().map(|u| host.identify(&u.exe)));
                }
                for p in what.into_iter().filter(blockable) {
                    if let (Some(path), Some(sha)) = (p.path, p.sha256) {
                        block.push((path, sha));
                    }
                }
                if block.is_empty() && detail.is_none() {
                    detail =
                        Some("ended but not blocked: other software needs this program too".into());
                }
            }
        } else {
            self.reported.insert(key.1.clone(), now);
        }
        if act {
            self.groups.remove(&key);
        }
        let cut = |s: &str, n: usize| s.chars().take(n).collect::<String>();
        f.examples.iter_mut().for_each(|e| *e = cut(e, 1024));
        let mut program = id;
        for (v, n) in [
            (&mut program.path, 1024),
            (&mut program.file_name, 1024),
            (&mut program.publisher, 256),
            (&mut program.product, 256),
            (&mut program.version, 256),
            (&mut program.package, 256),
        ] {
            *v = v.as_deref().map(|s| cut(s, n));
        }
        Some(Outcome {
            incident: Incident {
                id: Uuid::now_v7(),
                at,
                verdict: f.verdict,
                action,
                detail: detail.map(|d| cut(&d, 500)),
                blocked: !block.is_empty(),
                isolated: false,
                points: f.points,
                signs: f.signs,
                files: f.files as u32,
                folders: f.folders as u32,
                destroyed: f.destroyed as u32,
                ending: f.ending.map(|e| cut(&e, 64)),
                examples: f.examples,
                cpu_percent: facts.cpu.round().clamp(0.0, 100_000.0) as u32,
                took_ms: f.took,
                program,
                script: script.map(|s| cut(&s, 1024)),
                parent: up.map(|u| cut(&u.exe, 1024)).filter(|s| !s.is_empty()),
                user: user.map(|u| cut(&u, 256)),
            },
            block,
        })
    }
}

/// Those below `pids` in the map of process to parent.
#[cfg(any(windows, target_os = "linux", test))]
pub(crate) fn below(parents: &HashMap<u32, u32>, pids: &BTreeSet<u32>) -> BTreeSet<u32> {
    let mut found = pids.clone();
    loop {
        let more: Vec<u32> = parents
            .iter()
            .filter(|(p, up)| found.contains(up) && !found.contains(p))
            .map(|(p, _)| *p)
            .collect();
        if more.is_empty() {
            return found.difference(pids).copied().collect();
        }
        found.extend(more);
    }
}

/// The script an interpreter was started with: the first argument that names a file. The rest of
/// the command line is never reported; it may hold secrets.
#[cfg(any(windows, target_os = "linux", test))]
pub(crate) fn script_of(args: &[String], cwd: Option<&Path>) -> Option<String> {
    args.iter()
        .skip(1)
        .filter(|a| !a.is_empty() && a.len() < 1024 && !a.contains('\0'))
        .map(|a| match cwd {
            Some(d) => d.join(a),
            None => PathBuf::from(a),
        })
        .find(|p| p.is_absolute() && p.is_file())
        .map(|p| p.to_string_lossy().into_owned())
}

/// Programs the OS or other software needs are ended, never blocked.
fn blockable(p: &ProgramIdentity) -> bool {
    !p.system
        && !p.mydm
        && !(p.distribution && p.package_verified)
        && !p.path.as_deref().is_none_or(core::interpreter)
}

// =============================================================================================
// Runtime
// =============================================================================================

pub struct Runtime {
    pub dir: PathBuf,
    cfg: RwLock<Config>,
    book: Mutex<Book>,
    engine: Mutex<Engine>,
    started: Instant,
    nudge: OnceLock<Arc<tokio::sync::Notify>>,
    #[cfg(any(windows, target_os = "linux"))]
    watcher: Mutex<Option<os::Watcher>>,
    /// The server's address, which stays reachable while cut off.
    server: Mutex<String>,
    /// The watcher couldn't start, for the setting's state.
    trouble: Mutex<Option<String>>,
}

type Runtimes = Mutex<HashMap<PathBuf, Arc<Runtime>>>;
static RUNTIMES: OnceLock<Runtimes> = OnceLock::new();

pub fn runtime_for(dir: &Path) -> Arc<Runtime> {
    let mut all = RUNTIMES
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    all.entry(dir.to_path_buf())
        .or_insert_with(|| {
            Arc::new(Runtime {
                dir: dir.to_path_buf(),
                cfg: RwLock::new(Config::default()),
                book: Mutex::new(load(dir)),
                engine: Mutex::new(Engine::default()),
                started: Instant::now(),
                nudge: OnceLock::new(),
                #[cfg(any(windows, target_os = "linux"))]
                watcher: Mutex::new(None),
                server: Mutex::new(String::new()),
                trouble: Mutex::new(None),
            })
        })
        .clone()
}

impl Runtime {
    pub fn config(&self) -> Config {
        self.cfg.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn wants(&self, path: &str) -> bool {
        let c = self.cfg.read().unwrap_or_else(|e| e.into_inner());
        c.active() && c.wants(path)
    }

    fn book<T>(&self, f: impl FnOnce(&mut Book) -> T) -> T {
        let mut b = self.book.lock().unwrap_or_else(|e| e.into_inner());
        let out = f(&mut b);
        if let Err(e) = save(&self.dir, &b) {
            tracing::warn!(error = %format!("{e:#}"), "ransomware book not saved");
        }
        out
    }

    pub fn started(&self, p: Proc) {
        let mut e = self.engine.lock().unwrap_or_else(|e| e.into_inner());
        e.started(p);
    }

    /// The blocked program with this size, if its file is one (its hash is computed only then).
    pub fn is_blocked(&self, size: u64, sha256: impl FnOnce() -> Option<String>) -> bool {
        let candidates: Vec<String> = {
            let b = self.book.lock().unwrap_or_else(|e| e.into_inner());
            b.blocked
                .iter()
                .filter(|x| x.size == size)
                .map(|x| x.sha256.clone())
                .collect()
        };
        !candidates.is_empty() && sha256().is_some_and(|h| candidates.contains(&h))
    }

    pub fn blocked(&self) -> Vec<Blocked> {
        let b = self.book.lock().unwrap_or_else(|e| e.into_inner());
        b.blocked.clone()
    }

    #[cfg(windows)]
    fn denied(&self) -> Vec<String> {
        let b = self.book.lock().unwrap_or_else(|e| e.into_inner());
        b.denied.clone()
    }

    #[cfg(windows)]
    fn set_denied(&self, paths: Vec<String>) {
        self.book(|b| b.denied = paths);
    }

    /// A watcher saw a changed file.
    pub fn change(&self, raw: Raw, host: &dyn Host, sys: &dyn Sys) {
        let cfg = self.config();
        if !cfg.active() {
            return;
        }
        let now = self.started.elapsed().as_millis() as u64;
        let at = crate::clock::now();
        let outcome = {
            let mut e = self.engine.lock().unwrap_or_else(|e| e.into_inner());
            e.change(raw, now, &cfg, host, at)
        };
        if let Some(o) = outcome {
            self.record(o, &cfg, sys, at);
        }
    }

    fn record(&self, mut o: Outcome, cfg: &Config, sys: &dyn Sys, at: DateTime<Utc>) {
        let acted = o.incident.action != Action::Reported;
        tracing::warn!(
            program = o.incident.program.path.as_deref().unwrap_or("?"),
            action = o.incident.action.as_str(),
            points = o.incident.points,
            files = o.incident.files,
            "ransomware protection"
        );
        for (path, sha256) in &o.block {
            let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            self.book(|b| {
                b.blocked.retain(|x| x.path != *path);
                b.blocked.push(Blocked {
                    path: path.clone(),
                    sha256: sha256.clone(),
                    size,
                    at,
                });
                if b.blocked.len() > MAX_BLOCKED {
                    b.blocked.remove(0);
                }
            });
        }
        self.refresh_blocks(sys);
        if acted && cfg.setting.isolate {
            let until = at + Duration::minutes(i64::from(cfg.setting.isolate_minutes));
            match self.isolate(sys, until) {
                Ok(()) => o.incident.isolated = true,
                Err(e) => {
                    let d = o.incident.detail.take().unwrap_or_default();
                    let d = format!("{d} The device wasn't cut off: {e}");
                    o.incident.detail = Some(d.trim().chars().take(500).collect());
                }
            }
        }
        self.book(|b| {
            b.unsent.push(o.incident.clone());
            if b.unsent.len() > MAX_UNSENT {
                b.unsent.remove(0);
            }
        });
        if acted {
            tell_people(sys, &o.incident);
        }
        if let Some(n) = self.nudge.get() {
            n.notify_one();
        }
    }

    /// Has the OS refuse the blocked programs.
    fn refresh_blocks(&self, sys: &dyn Sys) {
        #[cfg(any(windows, target_os = "linux"))]
        for p in os::block(self, sys) {
            tracing::warn!(problem = %p, "blocking a program");
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        let _ = sys;
    }

    fn isolate(&self, sys: &dyn Sys, until: DateTime<Utc>) -> Result<(), String> {
        let server = self
            .server
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        isolate::on(sys, &isolate::reachable(sys, &server))?;
        self.book(|b| b.isolated_until = Some(until));
        Ok(())
    }

    fn reconnect(&self, sys: &dyn Sys) -> Result<(), String> {
        isolate::off(sys)?;
        self.book(|b| b.isolated_until = None);
        Ok(())
    }

    /// Ends a cut-off whose time is over; called every few seconds by the watcher.
    pub fn tick(&self, sys: &dyn Sys) {
        let until = {
            let b = self.book.lock().unwrap_or_else(|e| e.into_inner());
            b.isolated_until
        };
        if until.is_some_and(|t| crate::clock::now() >= t) {
            match self.reconnect(sys) {
                Ok(()) => tracing::info!("the device is back on the network"),
                Err(e) => tracing::warn!(error = %e, "reconnecting the device"),
            }
        }
    }
}

/// Tells the person why their program is gone.
fn tell_people(sys: &dyn Sys, i: &Incident) {
    let name = i
        .program
        .path
        .as_deref()
        .and_then(|p| p.rsplit(['/', '\\']).next())
        .unwrap_or("A program");
    let what = match i.action {
        Action::Stopped => "was stopped",
        _ => "could not be stopped",
    };
    let text = format!(
        "MyDM: {name} {what} because it was destroying files. Don't start it again and tell your IT department."
    );
    let _ = match sys.platform() {
        Platform::Windows => sys.run("msg.exe", &["*", "/TIME:0", &text]),
        _ => sys.run_input("wall", &[], format!("{text}\n").as_bytes()),
    };
}

// =============================================================================================
// Rounds
// =============================================================================================

/// The agent's main loop: an incident starts a round at once.
pub fn on_incident(dir: &Path, nudge: Arc<tokio::sync::Notify>) {
    let _ = runtime_for(dir).nudge.set(nudge);
}

/// The setting the held policies ask for; of several, one that stops programs.
pub fn setting(m: &MergedPolicy) -> Option<Setting> {
    let all: Vec<Setting> = m
        .settings
        .iter()
        .filter(|s| s.setting.setting_type == core::SETTING)
        .filter_map(|s| serde_json::from_value(s.setting.value.clone()).ok())
        .collect();
    all.iter()
        .find(|s| s.mode == Mode::Enforce)
        .or_else(|| all.iter().find(|s| s.active()))
        .cloned()
}

/// After every round, with or without the server: starts or stops the watcher, keeps decoys and
/// blocks in place, and undoes everything when no setting asks for it any more.
pub fn configure(dir: &Path, sys: &dyn Sys, m: &MergedPolicy, server: &str) -> Vec<String> {
    let rt = runtime_for(dir);
    let mut problems = vec![];
    let now = crate::clock::now();
    let Some(s) = setting(m).filter(|_| crate::winver::needs_windows_10(sys).is_none()) else {
        return teardown(&rt, sys);
    };
    let homes = decoy::homes(sys);
    let learning = {
        let mut since = None;
        rt.book(|b| {
            if s.mode == Mode::Enforce {
                since = Some(*b.since.get_or_insert(now));
            } else {
                b.since = None;
            }
        });
        since.is_some_and(|t| now < t + Duration::days(i64::from(s.learning_days)))
    };
    let mut roots: Vec<String> = homes
        .iter()
        .map(|h| core::norm(&h.dir.to_string_lossy()))
        .collect();
    roots.extend(s.extra_folders.iter().map(|f| core::norm(f.trim())));
    roots.retain(|r| r.trim_matches('/').len() > 1);
    let mut ignored: Vec<String> = s
        .ignored_folders
        .iter()
        .map(|f| core::norm(f.trim()))
        .collect();
    ignored.push(core::norm(&dir.to_string_lossy()));
    let released: BTreeSet<String> = {
        let b = rt.book.lock().unwrap_or_else(|e| e.into_inner());
        b.released.iter().cloned().collect()
    };
    let mut cfg = Config {
        enforce: s.mode == Mode::Enforce && !learning,
        released,
        roots,
        ignored,
        setting: s.clone(),
        ..Config::default()
    };
    let had = {
        let b = rt.book.lock().unwrap_or_else(|e| e.into_inner());
        b.decoys.clone()
    };
    had.iter().for_each(|d| cfg.know(d));
    let counted = cfg.clone();
    *rt.cfg.write().unwrap_or_else(|e| e.into_inner()) = cfg;
    *rt.server.lock().unwrap_or_else(|e| e.into_inner()) = server.to_string();

    // Decoys: where wanted, and gone again elsewhere.
    let mut places = vec![];
    if s.decoy_files {
        places.extend(homes);
        places.extend(decoy::shared(sys, &s.extra_folders));
    }
    let (have, p) = decoy::settle(&places, &had, &|path| counted.wants(path), &mut |d| {
        // On the list before it is made, so a crash leaves none that nobody knows.
        rt.book(|b| b.decoys.push(d.clone()));
    });
    problems.extend(p);
    if have != had {
        {
            let mut c = rt.cfg.write().unwrap_or_else(|e| e.into_inner());
            c.decoys.clear();
            c.decoy_folders.clear();
            have.iter().for_each(|d| c.know(d));
        }
        rt.book(|b| b.decoys = have);
    }
    if !s.block_program || s.mode != Mode::Enforce {
        rt.book(|b| b.blocked.clear());
    }
    rt.refresh_blocks(sys);

    #[cfg(any(windows, target_os = "linux"))]
    if sys.is_real() && sys.platform() == crate::sys::this_platform() {
        let mut w = rt.watcher.lock().unwrap_or_else(|e| e.into_inner());
        if w.as_ref().is_some_and(|w| !w.alive()) {
            *w = None;
        }
        let r = match &*w {
            Some(w) => w.refresh(),
            None => os::Watcher::start(rt.clone()).map(|n| *w = Some(n)),
        };
        let mut t = rt.trouble.lock().unwrap_or_else(|e| e.into_inner());
        *t = r.err();
        problems.extend(t.iter().map(|e| format!("ransomware protection: {e}")));
    }

    // Still cut off after a restart, with the server's address as it is now.
    let until = {
        let b = rt.book.lock().unwrap_or_else(|e| e.into_inner());
        b.isolated_until
    };
    if let Some(until) = until {
        let r = if now >= until {
            rt.reconnect(sys)
        } else {
            rt.isolate(sys, until)
        };
        problems.extend(r.err().map(|e| format!("network isolation: {e}")));
    }
    problems
}

fn teardown(rt: &Arc<Runtime>, sys: &dyn Sys) -> Vec<String> {
    *rt.cfg.write().unwrap_or_else(|e| e.into_inner()) = Config {
        setting: Setting {
            mode: Mode::Off,
            ..Setting::default()
        },
        ..Config::default()
    };
    let mut problems = vec![];
    #[cfg(any(windows, target_os = "linux"))]
    {
        // Taken out before it is stopped: its last event may want the lock.
        let w = rt.watcher.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(w) = w {
            w.stop();
        }
    }
    *rt.trouble.lock().unwrap_or_else(|e| e.into_inner()) = None;
    let book = rt.book.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if book.isolated_until.is_some() {
        problems.extend(
            rt.reconnect(sys)
                .err()
                .map(|e| format!("network isolation: {e}")),
        );
    }
    if !book.blocked.is_empty() {
        rt.book(|b| b.blocked.clear());
        rt.refresh_blocks(sys);
    }
    if !book.decoys.is_empty() {
        let (have, p) = decoy::settle(&[], &book.decoys, &|_| false, &mut |_| {});
        problems.extend(p);
        rt.book(|b| b.decoys = have);
    }
    if book.since.is_some() || !book.released.is_empty() {
        rt.book(|b| {
            b.since = None;
            b.released.clear();
        });
    }
    problems
}

/// Unenroll: nothing of it stays.
pub fn teardown_all(sys: &dyn Sys) -> Vec<String> {
    let all: Vec<Arc<Runtime>> = RUNTIMES
        .get()
        .map(|r| {
            r.lock()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    all.iter().flat_map(|rt| teardown(rt, sys)).collect()
}

/// Sends incidents; one the server refuses isn't kept forever.
pub async fn sync(client: &Client, dir: &Path) -> Result<()> {
    let rt = runtime_for(dir);
    loop {
        let batch: Vec<Incident> = {
            let b = rt.book.lock().unwrap_or_else(|e| e.into_inner());
            b.unsent.iter().take(core::MAX_PER_CALL).cloned().collect()
        };
        if batch.is_empty() {
            return Ok(());
        }
        let ids: BTreeSet<Uuid> = batch.iter().map(|i| i.id).collect();
        let resp = client
            .post(
                "/device/v1/ransomware/incidents",
                &IncidentsRequest { incidents: batch },
            )
            .await?;
        if resp.status == reqwest::StatusCode::NOT_FOUND {
            // An older server: kept for when it is updated.
            return Ok(());
        }
        if resp.status != reqwest::StatusCode::BAD_REQUEST {
            resp.ok()?;
        } else {
            tracing::warn!("the server refused a ransomware report");
        }
        rt.book(|b| b.unsent.retain(|i| !ids.contains(&i.id)));
    }
}

/// `ransomware_action` (contract §47.3).
pub fn command(dir: &Path, sys: &dyn Sys, params: &Value) -> (CommandStatus, String) {
    let p = match core::check_command(params) {
        Ok(p) => p,
        Err(e) => return (CommandStatus::Failed, e),
    };
    let rt = runtime_for(dir);
    let done = |r: Result<(), String>, ok: String| match r {
        Ok(()) => (CommandStatus::Done, ok),
        Err(e) => (CommandStatus::Failed, e),
    };
    match p {
        CommandParams::Release { sha256 } => {
            let sha = sha256.to_lowercase();
            let was = rt.book(|b| {
                let n = b.blocked.len();
                b.blocked.retain(|x| x.sha256 != sha);
                if !b.released.contains(&sha) {
                    b.released.push(sha.clone());
                    if b.released.len() > MAX_RELEASED {
                        b.released.remove(0);
                    }
                }
                n != b.blocked.len()
            });
            let mut c = rt.cfg.write().unwrap_or_else(|e| e.into_inner());
            c.released.insert(sha);
            drop(c);
            rt.refresh_blocks(sys);
            let text = if was {
                "the program may run again"
            } else {
                "the program wasn't blocked; it won't be stopped from now on"
            };
            (CommandStatus::Done, text.into())
        }
        CommandParams::Isolate { minutes } => {
            if !rt.config().active() {
                return (
                    CommandStatus::Failed,
                    "no policy turns ransomware protection on for this device".into(),
                );
            }
            let until = crate::clock::now() + Duration::minutes(minutes);
            done(rt.isolate(sys, until), format!("cut off until {until}"))
        }
        CommandParams::Reconnect => done(rt.reconnect(sys), "back on the network".into()),
    }
}

// =============================================================================================
// The setting plugin
// =============================================================================================

/// `desktop.ransomware_protection@1`. Like app control, the work is done by [`configure`] after
/// every round; the plugin checks the value and sets Defender's own protection.
pub struct RansomwareProtection;

impl Plugin for RansomwareProtection {
    fn name(&self) -> &'static str {
        "desktop.ransomware_protection"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux]
    }
    fn unavailable(&self, sys: &dyn Sys) -> Option<String> {
        crate::winver::needs_windows_10(sys)
    }

    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let s: Setting = match serde_json::from_value(value.clone()) {
            Ok(s) => s,
            Err(e) => return Applied::failed(format!("unreadable setting: {e}"), prev.cloned()),
        };
        if s.mode == Mode::Unknown {
            return Applied {
                state: SettingState::Unsupported,
                detail: Some("this agent doesn't know the mode".into()),
                record: prev.cloned(),
            };
        }
        let mut record = prev.cloned().unwrap_or_else(|| json!({}));
        let was = record.clone();
        record["mode"] = json!(s.mode);
        let mut detail = match s.mode {
            Mode::Off => "off",
            Mode::Enforce => "stops programs",
            _ => "only reports",
        }
        .to_string();
        let trouble = trouble();
        if let (Some(t), true) = (&trouble, s.active()) {
            return Applied::failed(format!("not watching: {t}"), Some(record));
        }
        if sys.platform() == Platform::Windows {
            match folder_access(sys, s.controlled_folder_access, &mut record) {
                Ok(Some(d)) => detail = format!("{detail}; {d}"),
                Ok(None) => {}
                Err(e) => return Applied::failed(e, Some(record)),
            }
        }
        Applied {
            state: if was == record {
                SettingState::Compliant
            } else {
                SettingState::Applied
            },
            detail: Some(detail),
            record: Some(record),
        }
    }

    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        if sys.platform() != Platform::Windows {
            return Ok(());
        }
        let mut r = record.clone();
        folder_access(sys, FolderAccess::Unchanged, &mut r).map(|_| ())
    }
}

/// What keeps a watcher of this process from running.
fn trouble() -> Option<String> {
    let all = RUNTIMES.get()?.lock().unwrap_or_else(|e| e.into_inner());
    all.values()
        .find_map(|rt| rt.trouble.lock().unwrap_or_else(|e| e.into_inner()).clone())
}

/// Microsoft Defender's controlled folder access. The value found first is kept in the record
/// (`folder_access`) and put back when the setting no longer asks for one.
fn folder_access(
    sys: &dyn Sys,
    want: FolderAccess,
    record: &mut Value,
) -> Result<Option<String>, String> {
    let ps = |script: &str| {
        let o = sys
            .run(
                "powershell.exe",
                &["-NoProfile", "-NonInteractive", "-Command", script],
            )
            .map_err(|e| format!("Microsoft Defender: {e}"))?;
        if o.ok() {
            Ok(o.text().trim().to_string())
        } else {
            Err(format!("Microsoft Defender: {}", o.text().trim()))
        }
    };
    const READ: &str = "$ErrorActionPreference='Stop'; $s = Get-MpComputerStatus; \
         '{0} {1}' -f [int](Get-MpPreference).EnableControlledFolderAccess, [int]($s.AntivirusEnabled -and $s.RealTimeProtectionEnabled)";
    let value = match want {
        FolderAccess::On => 1,
        FolderAccess::Audit => 2,
        FolderAccess::Unchanged => {
            let Some(old) = record["folder_access"].as_i64() else {
                return Ok(None);
            };
            ps(&format!(
                "$ErrorActionPreference='Stop'; Set-MpPreference -EnableControlledFolderAccess {old}"
            ))?;
            if let Some(r) = record.as_object_mut() {
                r.remove("folder_access");
            }
            return Ok(Some("controlled folder access is as it was".into()));
        }
    };
    let read = || -> Result<(i64, bool), String> {
        let t = ps(READ)?;
        let mut it = t.split_whitespace().map(|x| x.parse::<i64>());
        match (it.next(), it.next()) {
            (Some(Ok(a)), Some(Ok(b))) => Ok((a, b == 1)),
            _ => Err(format!("Microsoft Defender: unexpected answer {t:?}")),
        }
    };
    let (now, defends) = read()?;
    if !defends {
        return Err(
            "controlled folder access needs Microsoft Defender Antivirus with real-time protection, which isn't active here".into(),
        );
    }
    if now != value {
        if record["folder_access"].is_null() {
            record["folder_access"] = json!(now);
        }
        ps(&format!(
            "$ErrorActionPreference='Stop'; Set-MpPreference -EnableControlledFolderAccess {value}"
        ))?;
        if read()?.0 != value {
            return Err(
                "Windows didn't take the controlled folder access setting; another policy or tamper protection holds it".into(),
            );
        }
    }
    Ok(Some(
        if value == 1 {
            "controlled folder access is on"
        } else {
            "controlled folder access only logs"
        }
        .into(),
    ))
}

#[cfg(test)]
mod tests;
