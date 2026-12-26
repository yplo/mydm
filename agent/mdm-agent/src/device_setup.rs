// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Automatic setup of what a setting needs (`mdm.device_setup@1`, docs/contracts/v1.md §48;
//! `mdm_core::device_setup`). Security path: the agent installs packages by itself.
//!
//! Before the plugins run, [`prepare`] checks the recipes the merged policy's settings need and,
//! where the policy allows it, installs what is missing from the repositories the device already
//! uses. Only packages of the agent's own recipe table are ever named. A setting whose recipe
//! waits (for an approval, the allowed hours or a restart) is reported `pending` by
//! [`plugins::apply_all`](crate::plugins::apply_all); a recipe that can't or may not run leaves the
//! setting to its plugin, which reports what it always did. After the plugins, [`settle`] removes
//! packages the agent installed that no setting needs any more.
//!
//! `device-setup.json` names the packages **before** they are installed, so a run that was cut
//! short is finished or undone later, never forgotten. Packages that were there before are never
//! written down and so never removed.

use crate::plugins::directory_signin::{family, install, installed, uninstall};
use crate::plugins::{Applied, Plugin};
use crate::sys::Sys;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use mdm_core::device_setup::{
    recipe, Approval, Mode, Recipe, RecipeReport, Rules, Setting, SetupReport, State, RECIPES,
    SETTING_NAME,
};
use mdm_core::directory_signin::Family;
use mdm_core::policy::{CommandStatus, MergedPolicy};
use mdm_core::virtualization::TOOLS_SETTING;
use mdm_core::Platform;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::Path;

const FILE: &str = "device-setup.json";
/// Hours until a failed setup is tried again: after the first, the second and every later failure.
const RETRY_HOURS: [u64; 3] = [1, 4, 24];

/// What the agent knows about one recipe.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
struct Entry {
    state: State,
    detail: Option<String>,
    since: Option<DateTime<Utc>>,
    packages: Vec<String>,
    /// Packages the agent installed: the only ones it ever removes.
    installed: Vec<String>,
    /// Packages an installation was started for, written down first.
    pending: Vec<String>,
    /// An admin approved it; used up once it is set up.
    approved: bool,
    failures: u32,
    retry_at: Option<DateTime<Utc>>,
    /// Boot time when a recipe that needs a restart was set up.
    boot: Option<u64>,
}

impl Entry {
    fn set(&mut self, state: State, detail: Option<String>, now: DateTime<Utc>) {
        if self.state != state || self.since.is_none() {
            self.since = Some(now);
        }
        self.state = state;
        self.detail = detail;
    }

    fn fail(&mut self, why: String, now: DateTime<Utc>) {
        let hours = RETRY_HOURS[(self.failures as usize).min(RETRY_HOURS.len() - 1)];
        self.failures = self.failures.saturating_add(1);
        let secs = mdm_core::backoff::delay(
            hours * 3600,
            hours * 2 * 3600,
            1,
            crate::agent::unit_random(),
        );
        self.retry_at = Some(now + Duration::seconds(secs as i64));
        self.set(State::Failed, Some(why), now);
    }

    /// What the package manager pulled in with the recipe's packages is the agent's too, so that
    /// removing them later isn't refused because a package that came with them depends on them
    /// (lab run on Hyper-V, 25 Dec 2026: Ubuntu's kernel tools depend on
    /// `linux-cloud-tools-common`). `before` is the list from before the install; without one (the
    /// package manager didn't answer) nothing is added. Never a kernel, which the machine may be
    /// running by now, nor a signing key the package manager imported.
    fn own_pulled_in(&mut self, sys: &dyn Sys, f: Family, before: Option<Vec<String>>) {
        let (Some(before), Some(after)) = (before, all_installed(sys, f)) else {
            return;
        };
        for p in after {
            if before.binary_search(&p).is_err() && !self.installed.contains(&p) && !never_ours(&p)
            {
                self.installed.push(p);
            }
        }
    }

    /// An installation ended, one way or another: what is there now and wasn't before is ours.
    fn own_pending(&mut self, sys: &dyn Sys, f: Family) {
        for p in std::mem::take(&mut self.pending) {
            if installed(sys, f, &p) && !self.installed.contains(&p) {
                self.installed.push(p);
            }
        }
    }
}

type Book = BTreeMap<String, Entry>;

fn load(dir: &Path) -> Book {
    std::fs::read(dir.join(FILE))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save(dir: &Path, book: &Book) -> anyhow::Result<()> {
    crate::state::write_private(&dir.join(FILE), &serde_json::to_vec_pretty(book)?)
}

/// What the merged policy lets the agent set up; of each setting the highest priority counts.
pub fn rules(merged: &MergedPolicy) -> Rules {
    let mut all: Vec<_> = merged.settings.iter().collect();
    all.sort_by_key(|s| std::cmp::Reverse(s.priority));
    Rules::of_settings(
        all.into_iter()
            .map(|s| (s.setting.type_name(), &s.setting.value)),
    )
}

fn serves(r: &Recipe, merged: &MergedPolicy) -> bool {
    merged
        .settings
        .iter()
        .any(|s| r.serves.contains(&s.setting.type_name()) && r.wanted_by(&s.setting.value))
}

/// Whether the dependency would change anything on this device.
fn relevant(sys: &dyn Sys, r: &Recipe) -> bool {
    if r.serves.contains(&TOOLS_SETTING) {
        return crate::virtualization::tool_belongs(sys, r.id);
    }
    !r.serves.contains(&crate::disk_encryption::SETTING)
        || crate::disk_encryption::linux_tools_useful(sys)
}

fn present(sys: &dyn Sys, r: &Recipe) -> bool {
    r.files.iter().any(|f| sys.path_exists(Path::new(f))) && kernel_parts_there(sys, r)
}

/// The running kernel's packages of `r` (`Recipe::kernel`) are installed where the distribution
/// has them, so a kernel update brings them again.
fn kernel_parts_there(sys: &dyn Sys, r: &Recipe) -> bool {
    if r.kernel.is_empty() || family(sys) != Family::Debian {
        return true;
    }
    let base = r.packages(Family::Debian).len();
    packages_of(sys, r, Family::Debian)
        .iter()
        .skip(base)
        .all(|p| installed(sys, Family::Debian, p))
}

/// Whether the recipe's files are there, whoever installed them.
pub fn installed_here(sys: &dyn Sys, id: &str) -> bool {
    recipe(id).is_some_and(|r| present(sys, r))
}

/// Why packages can't be installed on this system at all.
pub(crate) fn sealed(sys: &dyn Sys) -> Option<&'static str> {
    if crate::image::built_in(sys).is_some() {
        return Some("this system is built as an image");
    }
    if sys.path_exists(Path::new("/run/ostree-booted")) {
        return Some("this system is updated as an image (bootc or rpm-ostree)");
    }
    let mounts = sys.read_string(Path::new("/proc/mounts")).ok().flatten()?;
    (crate::image::root_read_only(&mounts) == Some(true)).then_some("the system drive is read-only")
}

/// One round's result for the plugins.
#[derive(Debug, Default)]
pub struct Gate {
    /// Setting types (without the major) that wait, with the `pending` detail.
    held: BTreeMap<String, String>,
    /// Recipes that aren't ready, for the setting's own report.
    open: Vec<Open>,
    /// Something the server should hear of now.
    pub changed: bool,
}

/// A recipe that isn't ready this round.
#[derive(Debug, Clone)]
pub struct Open {
    pub id: &'static str,
    pub state: State,
    pub detail: String,
}

/// The recipes of the running round that `type_name` needs and that aren't ready.
pub fn open_of(type_name: &str) -> Vec<Open> {
    CURRENT.with(|c| {
        c.borrow()
            .as_ref()
            .map(|g| {
                g.open
                    .iter()
                    .filter(|o| recipe(o.id).is_some_and(|r| r.serves.contains(&type_name)))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    })
}

thread_local! {
    static CURRENT: RefCell<Option<Gate>> = const { RefCell::new(None) };
}

/// Keeps a gate current until dropped.
pub struct Entered;

impl Drop for Entered {
    fn drop(&mut self) {
        CURRENT.with(|c| *c.borrow_mut() = None);
    }
}

/// Make `gate` current for the plugins this thread runs.
pub fn enter(gate: Gate) -> Entered {
    CURRENT.with(|c| *c.borrow_mut() = Some(gate));
    Entered
}

/// The `pending` detail when something this setting type needs is waiting.
pub fn held_setting(type_name: &str) -> Option<String> {
    CURRENT.with(|c| {
        c.borrow()
            .as_ref()
            .and_then(|g| g.held.get(type_name).cloned())
    })
}

/// Check, and set up where allowed, what the merged settings need. Runs with the round's update
/// schedule current.
pub fn prepare(dir: &Path, sys: &dyn Sys, merged: &MergedPolicy, now: DateTime<Utc>) -> Gate {
    prepare_with(RECIPES, dir, sys, merged, now)
}

fn prepare_with(
    recipes: &[Recipe],
    dir: &Path,
    sys: &dyn Sys,
    merged: &MergedPolicy,
    now: DateTime<Utc>,
) -> Gate {
    let mut gate = Gate::default();
    if sys.platform() != Platform::Linux {
        return gate;
    }
    let rules = rules(merged);
    let mut book = load(dir);
    let before = book.clone();
    let fam = family(sys);
    for r in recipes
        .iter()
        .filter(|r| serves(r, merged) && relevant(sys, r))
    {
        let mut e = book.remove(r.id).unwrap_or_default();
        e.packages = packages_of(sys, r, fam);
        if decide(sys, r, rules.of(r), fam, &mut e, now) {
            // Written down before anything is installed.
            book.insert(r.id.into(), e.clone());
            match save(dir, &book) {
                Ok(()) => set_up(dir, sys, r, fam, &mut e, now),
                Err(err) => {
                    e.pending.clear();
                    e.fail(format!("could not write the state file: {err:#}"), now);
                }
            }
        }
        let words = e.detail.clone().unwrap_or_default();
        // A recipe only some values need (`when`) holds none of the type's other settings: the
        // plugin asks `open_of` for the values that need it.
        if r.when.is_empty()
            && matches!(
                e.state,
                State::WaitingApproval | State::WaitingTime | State::WaitingRestart
            )
        {
            for t in r.serves {
                gate.held.insert((*t).into(), words.clone());
            }
        }
        if e.state != State::Ready {
            gate.open.push(Open {
                id: r.id,
                state: e.state,
                detail: words,
            });
        }
        book.insert(r.id.into(), e);
    }
    gate.changed = report(&before) != report(&book);
    if book != before {
        if let Err(e) = save(dir, &book) {
            tracing::warn!(error = %format!("{e:#}"), "keeping the device setup state");
        }
    }
    gate
}

/// Bring the entry's state up to date; `true` when the recipe is to be installed now, its missing
/// packages being in `pending`.
fn decide(
    sys: &dyn Sys,
    r: &Recipe,
    set: Option<&Setting>,
    fam: Family,
    e: &mut Entry,
    now: DateTime<Utc>,
) -> bool {
    let id = r.id;
    if present(sys, r) {
        e.own_pending(sys, fam); // a run that was cut short after the installation
        ready(sys, e, now);
        return false;
    }
    e.boot = None;
    let packages = e.packages.join(", ");
    if e.packages.is_empty() {
        let why = format!("{id} is missing, and MyDM knows no package for it on this system");
        e.set(State::Missing, Some(why), now);
        return false;
    }
    let Some(set) = set.filter(|s| s.allows(r)) else {
        let why = if r.restart && set.is_some_and(|s| s.mode != Mode::Report) {
            format!(
                "{id} is missing: setting it up needs a restart, which the policy doesn't allow"
            )
        } else {
            format!("{id} is missing: install the package {packages}, or allow automatic setup")
        };
        e.set(State::Missing, Some(why), now);
        return false;
    };
    if let Some(why) = sealed(sys) {
        let why = format!("{id} is missing: {why}, so {packages} has to be part of the image");
        e.set(State::Missing, Some(why), now);
        return false;
    }
    if set.mode == Mode::Approve && !e.approved {
        let why = format!("{id} is missing: waiting for an admin to approve its setup");
        e.set(State::WaitingApproval, Some(why), now);
        return false;
    }
    if e.state == State::Failed && e.retry_at.is_some_and(|t| now < t) {
        return false;
    }
    // An admin's approval is for now; by itself the agent keeps to the allowed hours.
    if !e.approved {
        let d = crate::schedule::check(
            mdm_core::update_schedule::Kind::App,
            &format!("setup:{id}"),
            false,
        );
        if !d.goes() {
            let why = format!(
                "{id} is missing: its setup waits ({})",
                d.detail().unwrap_or_default()
            );
            e.set(State::WaitingTime, Some(why), now);
            return false;
        }
    }
    for p in packages_of(sys, r, fam) {
        if !installed(sys, fam, &p) && !e.pending.contains(&p) {
            e.pending.push(p);
        }
    }
    e.set(State::SettingUp, None, now);
    true
}

fn ready(sys: &dyn Sys, e: &mut Entry, now: DateTime<Utc>) {
    e.approved = false;
    e.failures = 0;
    e.retry_at = None;
    if e.boot.is_some() && e.boot == sys.boot_time() {
        let why = "set up; waiting for a restart".to_string();
        e.set(State::WaitingRestart, Some(why), now);
    } else {
        e.boot = None;
        e.set(State::Ready, None, now);
    }
}

fn set_up(dir: &Path, sys: &dyn Sys, r: &Recipe, fam: Family, e: &mut Entry, now: DateTime<Utc>) {
    let missing = |sys: &dyn Sys| -> Vec<String> {
        packages_of(sys, r, fam)
            .into_iter()
            .filter(|p| !installed(sys, fam, p))
            .collect()
    };
    let what = missing(sys);
    tracing::info!(recipe = r.id, packages = %what.join(" "), "setting up what a setting needs");
    let before = all_installed(sys, fam);
    let mut done = install(sys, fam, &refs(&what));
    let mut what = what;
    if done.is_err() && fam == Family::Debian {
        // A run cut short, or package lists that are missing or old (a fresh cloud image).
        let _ = sys.run("dpkg", &["--configure", "-a"]);
        let _ = sys.run("apt-get", &["update", "-q"]);
        // the running kernel's package may be known only now
        for p in missing(sys) {
            if !e.pending.contains(&p) {
                e.pending.push(p.clone());
            }
            if !what.contains(&p) {
                what.push(p);
            }
        }
        done = install(sys, fam, &refs(&what));
    }
    e.own_pending(sys, fam);
    e.own_pulled_in(sys, fam, before);
    if let Err(why) = done {
        return e.fail(clip(&why), now);
    }
    if present(sys, r) {
        if r.restart {
            e.boot = sys.boot_time();
            crate::schedule::request_restart(dir, now);
        }
        return ready(sys, e, now);
    }
    let mut why = format!(
        "{} is installed, but the check still fails",
        what.join(", ")
    );
    match uninstall(sys, fam, &e.installed) {
        Ok(()) => e.installed.clear(),
        Err(err) => why = format!("{why}; removing it again: {err}"),
    }
    e.fail(clip(&why), now);
}

fn refs(w: &[String]) -> Vec<&str> {
    w.iter().map(String::as_str).collect()
}

/// Package managers can be long-winded: the end says what went wrong.
fn clip(s: &str) -> String {
    let s = s.trim();
    let n = s.chars().count();
    if n <= 600 {
        return s.into();
    }
    let head: String = s.chars().take(150).collect();
    let tail: String = s.chars().skip(n - 440).collect();
    format!("{head} … {tail}")
}

/// After the plugins: remove what the agent installed for settings that are gone (their undo has
/// run by now). Returns whether the report changed.
pub fn settle(
    dir: &Path,
    sys: &dyn Sys,
    merged: &MergedPolicy,
    applied: &BTreeMap<String, Value>,
    now: DateTime<Utc>,
) -> bool {
    if sys.platform() != Platform::Linux {
        return false;
    }
    let mut book = load(dir);
    let before = book.clone();
    let ids: Vec<String> = book.keys().cloned().collect();
    for id in ids {
        // A recipe of a newer agent, after a rollback to this one: leave it for the next update.
        let Some(r) = recipe(&id) else { continue };
        let undoing = applied
            .keys()
            .any(|k| r.serves.contains(&k.split('#').next().unwrap_or_default()));
        if serves(r, merged) || undoing {
            continue;
        }
        let Some(mut e) = book.remove(&id) else {
            continue;
        };
        if e.retry_at.is_some_and(|t| {
            now < t
                && e.detail
                    .as_deref()
                    .is_some_and(|d| d.starts_with("removing "))
        }) {
            book.insert(id, e);
            continue;
        }
        if let Err(why) = take_back(sys, r, &mut e) {
            tracing::warn!(recipe = %id, error = %why, "could not remove a package; will retry");
            e.fail(
                format!("removing {}: {}", e.installed.join(", "), clip(&why)),
                now,
            );
            book.insert(id, e);
        }
    }
    if book != before {
        if let Err(e) = save(dir, &book) {
            tracing::warn!(error = %format!("{e:#}"), "keeping the device setup state");
        }
    }
    report(&before) != report(&book)
}

/// The recipe's packages on this family, with those named after the running kernel where the
/// distribution has one for it (`Recipe::kernel`).
fn packages_of(sys: &dyn Sys, r: &Recipe, fam: Family) -> Vec<String> {
    let mut out: Vec<String> = r.packages(fam).iter().map(|p| p.to_string()).collect();
    if fam != Family::Debian || r.kernel.is_empty() {
        return out;
    }
    let release = sys
        .run("uname", &["-r"])
        .ok()
        .filter(|o| o.ok())
        .map(|o| o.stdout.trim().to_string())
        .unwrap_or_default();
    // a release is letters, digits, dots and hyphens; anything else names no package
    if release.is_empty()
        || !release
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
    {
        return out;
    }
    for prefix in r.kernel {
        let p = format!("{prefix}{release}");
        let known = installed(sys, fam, &p)
            || sys
                .run("apt-cache", &["show", "--no-all-versions", &p])
                .is_ok_and(|o| o.ok() && o.stdout.contains("Package:"));
        if known {
            out.push(p);
        }
    }
    out
}

/// Packages the agent never counts as its own, whatever brought them: kernels (the machine may
/// start from one by now) and `gpg-pubkey`, rpm's entries for imported signing keys.
fn never_ours(p: &str) -> bool {
    p == "gpg-pubkey"
        || p == "kernel"
        || [
            "kernel-",
            "linux-image-",
            "linux-modules-",
            "linux-headers-",
            "linux-signed-",
        ]
        .iter()
        .any(|k| p.starts_with(k))
}

/// Every installed package by name, sorted; `None` when the package manager doesn't answer.
fn all_installed(sys: &dyn Sys, f: Family) -> Option<Vec<String>> {
    let o = match f {
        Family::Debian => sys.run("dpkg-query", &["-W", "-f=${db:Status-Abbrev} ${Package}\n"]),
        Family::Other => return None,
        _ => sys.run("rpm", &["-qa", "--qf", "%{NAME}\n"]),
    }
    .ok()
    .filter(|o| o.ok())?;
    let mut v: Vec<String> = o
        .stdout
        .lines()
        .filter_map(|l| match f {
            // `ii ` = installed; half-removed packages leave `rc`
            Family::Debian => l.strip_prefix("ii ").map(str::trim),
            _ => Some(l.trim()),
        })
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect();
    if v.is_empty() {
        return None;
    }
    v.sort();
    v.dedup();
    Some(v)
}

/// Remove the packages the agent installed for `r`, unless they are in use by now.
fn take_back(sys: &dyn Sys, r: &Recipe, e: &mut Entry) -> Result<(), String> {
    let fam = family(sys);
    e.own_pending(sys, fam);
    e.installed.retain(|p| installed(sys, fam, p));
    if e.installed.is_empty() {
        return Ok(());
    }
    let switched_on = r.unit.is_some_and(|u| {
        sys.run("systemctl", &["is-enabled", u])
            .is_ok_and(|o| o.stdout.trim() == "enabled")
    });
    if switched_on || needed_by_others(sys, fam, &e.installed) {
        tracing::info!(
            recipe = r.id,
            "kept: something else on this device uses it now"
        );
        return Ok(());
    }
    // The TPM unlock stays when the setting goes, and dracut can't build a start-up image for it
    // without these (lab run 14 Dec 2026: every later `dracut -f`, a kernel update's too, failed).
    if r.serves.contains(&"mdm.disk_encryption") && crate::disk_encryption::tpm_unlock_in_use(sys) {
        tracing::info!(
            recipe = r.id,
            "kept: the encrypted drive opens with the TPM at start-up"
        );
        return Ok(());
    }
    uninstall(sys, fam, &e.installed)?;
    tracing::info!(recipe = r.id, packages = %e.installed.join(" "), "removed again: no setting needs it");
    Ok(())
}

/// Whether another installed package depends on one of these (a dry run changes nothing).
fn needed_by_others(sys: &dyn Sys, fam: Family, packages: &[String]) -> bool {
    let (program, mut args) = match fam {
        Family::Debian => ("dpkg", vec!["--dry-run", "--remove"]),
        _ => ("rpm", vec!["-e", "--test"]),
    };
    args.extend(packages.iter().map(String::as_str));
    !sys.run(program, &args).is_ok_and(|o| o.ok())
}

/// Unenroll: the same for every recipe. With `keep`, packages of settings that stay on the device
/// (contract §21) stay too. Returns what couldn't be removed.
pub fn remove_all(dir: &Path, sys: &dyn Sys, keep: bool) -> Vec<String> {
    let mut errors = vec![];
    for (id, mut e) in load(dir) {
        let Some(r) = recipe(&id) else { continue };
        if keep && r.serves.iter().any(|t| crate::kept::is_kept(t)) {
            continue;
        }
        if let Err(why) = take_back(sys, r, &mut e) {
            errors.push(format!("{id}: {}", clip(&why)));
        }
    }
    let _ = std::fs::remove_file(dir.join(FILE));
    errors
}

/// The command `device_setup`: approve recipes once. Only what the device's policy lists, so a
/// command can't widen the policy.
pub fn approve(
    dir: &Path,
    sys: &dyn Sys,
    merged: &MergedPolicy,
    params: &Value,
    now: DateTime<Utc>,
) -> (CommandStatus, String) {
    if sys.platform() != Platform::Linux {
        return (
            CommandStatus::Unsupported,
            "automatic setup is only available on Linux".into(),
        );
    }
    let a: Approval = serde_json::from_value(params.clone()).unwrap_or_default();
    if a.recipes.is_empty() {
        return (CommandStatus::Failed, "no recipes named".into());
    }
    let rules = rules(merged);
    let mut book = load(dir);
    for id in &a.recipes {
        match recipe(id) {
            Some(r) if rules.allows(r) && serves(r, merged) => {
                let e = book.entry(id.clone()).or_default();
                e.approved = true;
                e.failures = 0;
                e.retry_at = None;
                e.since.get_or_insert(now);
            }
            _ => {
                return (
                    CommandStatus::Failed,
                    format!(
                        "the device's policy doesn't allow setting up `{}`",
                        clip(id)
                    ),
                )
            }
        }
    }
    match save(dir, &book) {
        Ok(()) => (
            CommandStatus::Done,
            format!("being set up in this round: {}", a.recipes.join(", ")),
        ),
        Err(e) => (CommandStatus::Failed, format!("{e:#}")),
    }
}

fn report(book: &Book) -> SetupReport {
    SetupReport {
        recipes: book
            .iter()
            .map(|(id, e)| RecipeReport {
                id: id.clone(),
                state: e.state,
                detail: e.detail.clone(),
                since: e
                    .since
                    .map(|t| t.to_rfc3339_opts(SecondsFormat::Secs, true)),
                packages: e.packages.clone(),
                installed_by_agent: !e.installed.is_empty(),
            })
            .collect(),
    }
}

/// Inventory section `device_setup`; `None` off Linux, where no recipe exists.
pub fn section(dir: &Path, sys: &dyn Sys) -> Option<Value> {
    if sys.platform() != Platform::Linux {
        return None;
    }
    let mut r = report(&load(dir));
    let fam = family(sys);
    // Recipes no setting needs yet, for the readiness report.
    for x in RECIPES {
        if r.get(x.id).is_none() {
            r.recipes.push(RecipeReport {
                id: x.id.into(),
                state: if present(sys, x) {
                    State::Ready
                } else if relevant(sys, x) {
                    State::Missing
                } else {
                    State::NotNeeded
                },
                packages: packages_of(sys, x, fam),
                ..RecipeReport::default()
            });
        }
    }
    r.recipes.sort_by(|a, b| a.id.cmp(&b.id));
    serde_json::to_value(r).ok()
}

/// `mdm.device_setup@1`: the work is done by [`prepare`] and [`settle`]; the setting says what is
/// still open.
pub struct DeviceSetupPlugin;

impl Plugin for DeviceSetupPlugin {
    fn name(&self) -> &'static str {
        SETTING_NAME
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }
    fn apply(&self, _: &dyn Sys, _id: &str, _value: &Value, _prev: Option<&Value>) -> Applied {
        // The guest tools speak for themselves (`linux.vm_guest_tools@1`).
        let open = CURRENT.with(|c| {
            let c = c.borrow();
            let open = c.iter().flat_map(|g| &g.open);
            open.filter(|o| mdm_core::virtualization::guest_tool(o.id).is_none())
                .map(|o| o.detail.as_str())
                .collect::<Vec<_>>()
                .join("; ")
        });
        Applied {
            detail: Some(open).filter(|o| !o.is_empty()),
            ..Applied::ok(false, None)
        }
    }
    fn remove(&self, _: &dyn Sys, _record: &Value) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;
    use mdm_core::policy::MergedSetting;
    use serde_json::json;
    use std::path::PathBuf;

    const NFT: &str = "/usr/sbin/nft";

    struct Tmp(PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn tmp() -> Tmp {
        let d = std::env::temp_dir().join(format!("mdm-setup-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&d).unwrap();
        Tmp(d)
    }

    fn policy(settings: &[(&str, Value)]) -> MergedPolicy {
        MergedPolicy {
            settings: settings
                .iter()
                .map(|(t, v)| MergedSetting {
                    setting: serde_json::from_value(json!({"type": t, "value": v})).unwrap(),
                    policy_id: uuid::Uuid::nil(),
                    policy_version: 1,
                    priority: 0,
                })
                .collect(),
            overridden: vec![],
        }
    }
    fn firewall(mode: &str) -> MergedPolicy {
        policy(&[
            ("desktop.firewall@1", json!({"default_inbound": "block"})),
            ("mdm.device_setup@1", json!({"mode": mode})),
        ])
    }

    /// A Linux machine whose package manager installs and removes nftables.
    fn machine(os: &str, query: &str, install: &str, remove: &str) -> FakeSys {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/etc/os-release", os);
        sys.put("/proc/mounts", "/dev/sda1 / ext4 rw,relatime 0 0\n");
        sys.answer(query, 1, "");
        sys.answer("systemctl is-enabled", 1, "disabled\n");
        let q = query.to_string();
        sys.on(install, move |s| {
            s.answer(&q, 0, "install ok installed");
            s.put(NFT, "");
        });
        let q = query.to_string();
        sys.on(remove, move |s| {
            s.answer(&q, 1, "");
            let _ = s.remove(Path::new(NFT));
        });
        sys
    }
    fn ubuntu() -> FakeSys {
        machine(
            "ID=ubuntu\nID_LIKE=debian\n",
            "dpkg-query -W",
            "apt-get install",
            "apt-get remove",
        )
    }
    fn count(sys: &FakeSys, prefix: &str) -> usize {
        sys.ran().iter().filter(|c| c.starts_with(prefix)).count()
    }
    fn state(dir: &Path, id: &str) -> State {
        load(dir).get(id).map(|e| e.state).unwrap_or_default()
    }

    #[test]
    fn report_mode_and_no_setting_install_nothing() {
        for m in [
            firewall("report"),
            firewall("something_later"),
            policy(&[("desktop.firewall@1", json!({}))]),
        ] {
            let (d, sys) = (tmp(), ubuntu());
            let g = prepare(&d.0, &sys, &m, Utc::now());
            assert!(g.held.is_empty(), "the plugin reports what it always did");
            assert!(
                g.open[0].detail.contains("install the package nftables"),
                "{:?}",
                g.open
            );
            assert_eq!(state(&d.0, "nftables"), State::Missing);
            assert_eq!(count(&sys, "apt-get"), 0);
        }
    }

    #[test]
    fn auto_sets_up_and_takes_back_on_every_family() {
        let rocky = || {
            machine(
                "ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n",
                "rpm -q",
                "dnf install -y nftables",
                "dnf remove -y nftables",
            )
        };
        let suse = || {
            machine(
                "ID=\"opensuse-leap\"\nID_LIKE=\"suse opensuse\"\n",
                "rpm -q",
                "zypper --non-interactive install nftables",
                "zypper --non-interactive remove nftables",
            )
        };
        for sys in [ubuntu(), rocky(), suse()] {
            let d = tmp();
            let now = Utc::now();
            let g = prepare(&d.0, &sys, &firewall("auto"), now);
            assert!(g.held.is_empty() && g.open.is_empty() && g.changed, "{g:?}");
            assert!(sys.path_exists(Path::new(NFT)));
            assert_eq!(load(&d.0)["nftables"].installed, ["nftables"]);
            let s = SetupReport::from_value(&section(&d.0, &sys).unwrap());
            assert!(s.get("nftables").unwrap().installed_by_agent);
            assert_eq!(s.get("tpm2-tools").unwrap().state, State::NotNeeded);
            // A second round changes nothing.
            let before = sys.ran().iter().filter(|c| c.contains("install")).count();
            assert!(!prepare(&d.0, &sys, &firewall("auto"), now).changed);
            let after = sys.ran().iter().filter(|c| c.contains("install")).count();
            assert_eq!(before, after);

            // Dropping only the setup setting keeps it while the firewall needs it.
            let only = policy(&[("desktop.firewall@1", json!({}))]);
            assert!(!settle(&d.0, &sys, &only, &BTreeMap::new(), now));
            assert!(sys.path_exists(Path::new(NFT)));
            // The firewall is gone but not undone yet: nft is still needed for that.
            let undoing = BTreeMap::from([("desktop.firewall#default".to_string(), json!({}))]);
            settle(&d.0, &sys, &policy(&[]), &undoing, now);
            assert!(sys.path_exists(Path::new(NFT)));
            assert!(settle(&d.0, &sys, &policy(&[]), &BTreeMap::new(), now));
            assert!(!sys.path_exists(Path::new(NFT)));
            assert!(load(&d.0).is_empty());
        }
    }

    #[test]
    fn approve_waits_for_the_command_and_stays_within_the_policy() {
        let (d, sys, now) = (tmp(), ubuntu(), Utc::now());
        let m = firewall("approve");
        let g = prepare(&d.0, &sys, &m, now);
        assert!(g.held["desktop.firewall"].contains("approve"), "{g:?}");
        assert_eq!(state(&d.0, "nftables"), State::WaitingApproval);
        assert_eq!(count(&sys, "apt-get"), 0);
        {
            let _e = enter(g);
            assert!(held_setting("desktop.firewall").is_some());
            assert!(held_setting("desktop.password").is_none());
        }
        assert!(held_setting("desktop.firewall").is_none());

        let go = |m: &MergedPolicy, p: Value| approve(&d.0, &sys, m, &p, now).0;
        assert_eq!(go(&m, json!({})), CommandStatus::Failed);
        for id in ["tpm2-tools", "curl", "nftables; reboot"] {
            assert_eq!(
                go(&m, json!({"recipes": [id]})),
                CommandStatus::Failed,
                "{id}"
            );
        }
        let nft = json!({"recipes": ["nftables"]});
        assert_eq!(go(&firewall("report"), nft.clone()), CommandStatus::Failed);
        assert_eq!(count(&sys, "apt-get"), 0);
        assert_eq!(go(&m, nft), CommandStatus::Done);
        assert!(prepare(&d.0, &sys, &m, now).held.is_empty());
        let e = &load(&d.0)["nftables"];
        assert_eq!(e.state, State::Ready);
        assert!(!e.approved, "an approval counts once");
    }

    #[test]
    fn a_package_that_was_there_is_never_removed() {
        let (d, sys, now) = (tmp(), ubuntu(), Utc::now());
        sys.put(NFT, "");
        sys.answer("dpkg-query -W", 0, "install ok installed");
        prepare(&d.0, &sys, &firewall("auto"), now);
        settle(&d.0, &sys, &policy(&[]), &BTreeMap::new(), now);
        assert!(remove_all(&d.0, &sys, false).is_empty());
        assert_eq!(count(&sys, "apt-get"), 0);
        assert!(sys.path_exists(Path::new(NFT)));
    }

    #[test]
    fn a_package_in_use_by_others_stays() {
        for (cmd, code, out) in [
            ("dpkg --dry-run --remove", 1, "dependency problems"),
            ("systemctl is-enabled nftables.service", 0, "enabled\n"),
        ] {
            let (d, sys, now) = (tmp(), ubuntu(), Utc::now());
            prepare(&d.0, &sys, &firewall("auto"), now);
            sys.answer(cmd, code, out);
            settle(&d.0, &sys, &policy(&[]), &BTreeMap::new(), now);
            assert_eq!(count(&sys, "apt-get remove"), 0, "{cmd}");
        }
    }

    #[test]
    fn failures_wait_before_the_next_try() {
        let (d, sys) = (tmp(), FakeSys::new(Platform::Linux));
        sys.put("/etc/os-release", "ID=debian\n");
        sys.answer("dpkg-query -W", 1, "");
        sys.answer("apt-get", 100, "E: Unable to locate package nftables");
        let m = firewall("auto");
        let mut now = Utc::now();
        let mut last = 0;
        for least in [1, 4, 24, 24] {
            let g = prepare(&d.0, &sys, &m, now);
            assert!(
                g.held.is_empty(),
                "a failure leaves the setting to its plugin"
            );
            let e = load(&d.0)["nftables"].clone();
            assert_eq!(e.state, State::Failed);
            assert!(e.detail.unwrap().contains("Unable to locate package"));
            let tries = count(&sys, "apt-get install");
            assert_eq!(tries, last + 2, "once more after updating the lists");
            let wait = e.retry_at.unwrap() - now;
            assert!(
                wait.num_hours() >= least / 2 && wait.num_hours() <= least * 2,
                "{wait}"
            );
            prepare(&d.0, &sys, &m, now + Duration::minutes(1));
            assert_eq!(count(&sys, "apt-get install"), tries, "not before its time");
            last = tries;
            now = e.retry_at.unwrap() + Duration::seconds(1);
        }
    }

    #[test]
    fn installed_without_effect_is_taken_back() {
        let (d, sys, now) = (tmp(), FakeSys::new(Platform::Linux), Utc::now());
        sys.put("/etc/os-release", "ID=debian\n");
        sys.answer("dpkg-query -W", 1, "");
        sys.on("apt-get install", |s| {
            s.answer("dpkg-query -W", 0, "install ok installed")
        });
        prepare(&d.0, &sys, &firewall("auto"), now);
        let e = &load(&d.0)["nftables"];
        assert_eq!(e.state, State::Failed);
        assert!(e.detail.as_deref().unwrap().contains("check still fails"));
        assert!(e.installed.is_empty());
        assert_eq!(count(&sys, "apt-get remove -y nftables"), 1);
    }

    #[test]
    fn an_interrupted_run_is_still_undone() {
        // Written down, installed, and the agent died before it could note the result.
        let (d, sys, now) = (tmp(), ubuntu(), Utc::now());
        let e = Entry {
            state: State::SettingUp,
            pending: vec!["nftables".into()],
            ..Entry::default()
        };
        save(&d.0, &Book::from([("nftables".to_string(), e)])).unwrap();
        sys.put(NFT, "");
        sys.answer("dpkg-query -W", 0, "install ok installed");
        settle(&d.0, &sys, &policy(&[]), &BTreeMap::new(), now);
        assert_eq!(count(&sys, "apt-get remove -y nftables"), 1);
        assert!(load(&d.0).is_empty());
    }

    #[test]
    fn image_and_read_only_systems_are_left_alone() {
        let ostree = ubuntu();
        ostree.put("/run/ostree-booted", "");
        let ro = ubuntu();
        ro.put("/proc/mounts", "/dev/sda1 / ext4 ro,relatime 0 0\n");
        for sys in [ostree, ro] {
            let d = tmp();
            let g = prepare(&d.0, &sys, &firewall("auto"), Utc::now());
            assert!(
                g.open[0].detail.contains("part of the image"),
                "{:?}",
                g.open
            );
            assert_eq!(state(&d.0, "nftables"), State::Missing);
            assert_eq!(count(&sys, "apt-get"), 0);
        }
    }

    #[test]
    fn business_hours_hold_it_but_not_an_approval() {
        use crate::schedule::{self, Gate as Schedule};
        let all = json!([{"days": ["mon","tue","wed","thu","fri","sat","sun"], "start": "00:00", "end": "00:00"}]);
        let s = mdm_core::update_schedule::Schedule::from_value(&json!({"business_hours": all}));
        let now = Utc::now();
        let _in = schedule::enter(std::sync::Arc::new(Schedule::with(
            Some(s),
            Default::default(),
            now,
            0,
        )));
        let (d, sys) = (tmp(), ubuntu());
        let g = prepare(&d.0, &sys, &firewall("auto"), now);
        assert!(
            g.held["desktop.firewall"].contains("business hours"),
            "{g:?}"
        );
        assert_eq!(state(&d.0, "nftables"), State::WaitingTime);
        let m = firewall("approve");
        approve(&d.0, &sys, &m, &json!({"recipes": ["nftables"]}), now);
        prepare(&d.0, &sys, &m, now);
        assert_eq!(state(&d.0, "nftables"), State::Ready);
    }

    #[test]
    fn a_restart_recipe_waits_for_the_restart() {
        let (d, sys, now) = (tmp(), ubuntu(), Utc::now());
        let r = [Recipe {
            restart: true,
            ..*recipe("nftables").unwrap()
        }];
        let g = prepare_with(&r, &d.0, &sys, &firewall("auto"), now);
        assert!(g.held.is_empty());
        assert_eq!(count(&sys, "apt-get"), 0, "restarts aren't allowed");
        let m = policy(&[
            ("desktop.firewall@1", json!({})),
            (
                "mdm.device_setup@1",
                json!({"mode": "auto", "restart": "when_allowed"}),
            ),
        ]);
        let g = prepare_with(&r, &d.0, &sys, &m, now);
        assert!(g.held["desktop.firewall"].contains("restart"), "{g:?}");
        assert_eq!(state(&d.0, "nftables"), State::WaitingRestart);
        *sys.boot.lock().unwrap() = Some(2_000);
        assert!(prepare_with(&r, &d.0, &sys, &m, now).held.is_empty());
        assert_eq!(state(&d.0, "nftables"), State::Ready);
    }

    #[test]
    fn unenroll_removes_what_the_agent_installed_unless_the_setting_stays() {
        for keep in [false, true] {
            let (d, sys) = (tmp(), ubuntu());
            prepare(&d.0, &sys, &firewall("auto"), Utc::now());
            assert!(remove_all(&d.0, &sys, keep).is_empty());
            let stays = keep && crate::kept::is_kept("desktop.firewall");
            assert_eq!(sys.path_exists(Path::new(NFT)), stays);
        }
    }

    #[test]
    fn tpm_packages_stay_while_the_drive_opens_with_the_tpm() {
        let sys = ubuntu();
        sys.answer("dpkg-query -W", 0, "install ok installed");
        sys.answer("dpkg --dry-run --remove", 0, "");
        let r = recipe("tpm2-tools").unwrap();
        let entry = || Entry {
            installed: vec!["tpm2-tools".into()],
            ..Entry::default()
        };
        sys.put(
            "/etc/crypttab",
            "# x\ndm_crypt-0 UUID=3db6f91c-0e49-4eed-a08a-3e1be665faa4 none luks,discard,tpm2-device=auto\n",
        );
        take_back(&sys, r, &mut entry()).unwrap();
        assert_eq!(
            count(&sys, "apt-get remove"),
            0,
            "kept for the start-up image"
        );
        // Without the TPM unlock (or for another recipe) it goes as before.
        sys.put(
            "/etc/crypttab",
            "dm_crypt-0 UUID=3db6f91c none luks\n# tpm2-device=auto\n",
        );
        take_back(&sys, r, &mut entry()).unwrap();
        assert_eq!(count(&sys, "apt-get remove"), 1);
    }

    #[test]
    fn the_running_kernels_tools_come_with_ubuntus_hyper_v_daemons() {
        let r = recipe("linux-cloud-tools").unwrap();
        let k = "linux-cloud-tools-6.8.0-147-generic";
        let sys = FakeSys::new(Platform::Linux);
        sys.answer("uname -r", 0, "6.8.0-147-generic\n");
        assert_eq!(
            packages_of(&sys, r, Family::Debian),
            ["linux-cloud-tools-common"],
            "not in the package lists (yet): left out"
        );
        sys.answer(
            &format!("apt-cache show --no-all-versions {k}"),
            0,
            &format!("Package: {k}\n"),
        );
        assert_eq!(
            packages_of(&sys, r, Family::Debian),
            ["linux-cloud-tools-common", k]
        );
        // Another family, another recipe or a release that names no package: nothing added.
        assert!(packages_of(&sys, r, Family::Rhel).is_empty());
        let h = recipe("hyperv-daemons").unwrap();
        assert_eq!(packages_of(&sys, h, Family::Debian), ["hyperv-daemons"]);
        sys.answer("uname -r", 0, "6.8; rm -rf /\n");
        assert_eq!(packages_of(&sys, r, Family::Debian).len(), 1);

        // Present only with the running kernel's tools: after a kernel update they come again.
        sys.answer("uname -r", 0, "6.8.0-147-generic\n");
        sys.put("/etc/os-release", "ID=ubuntu\nID_LIKE=debian\n");
        sys.put("/usr/sbin/hv_kvp_daemon", "");
        assert!(!present(&sys, r));
        sys.answer(
            &format!("dpkg-query -W -f=${{Status}} {k}"),
            0,
            "install ok installed",
        );
        assert!(present(&sys, r));
    }

    #[test]
    fn what_came_with_the_packages_is_the_agents_too() {
        let sys = FakeSys::new(Platform::Linux);
        let q = "dpkg-query -W -f=${db:Status-Abbrev}";
        sys.answer(q, 0, "ii  base-files\nrc  old-conf\n");
        let before = all_installed(&sys, Family::Debian);
        assert_eq!(before.as_deref(), Some(&["base-files".to_string()][..]));
        sys.answer(
            q,
            0,
            "ii  base-files\nii  linux-cloud-tools-common\nii  linux-cloud-tools-6.8.0-163-generic\n\
             ii  linux-image-6.8.0-163-generic\nii  linux-modules-6.8.0-163-generic\nrc  old-conf\n",
        );
        let mut e = Entry {
            installed: vec!["linux-cloud-tools-common".into()],
            ..Entry::default()
        };
        e.own_pulled_in(&sys, Family::Debian, before);
        assert_eq!(
            e.installed,
            [
                "linux-cloud-tools-common",
                "linux-cloud-tools-6.8.0-163-generic"
            ]
        );
        // rpm lists an imported signing key as a package; it is never the agent's either.
        let rpm = "rpm -qa";
        sys.answer(rpm, 0, "bash\n");
        let before = all_installed(&sys, Family::Rhel);
        sys.answer(rpm, 0, "bash\ngpg-pubkey\nhypervkvpd\nkernel-core\n");
        let mut e = Entry::default();
        e.own_pulled_in(&sys, Family::Rhel, before);
        assert_eq!(e.installed, ["hypervkvpd"]);
        // No list from before the installation: nothing is taken for the agent's.
        let mut e = Entry::default();
        e.own_pulled_in(&sys, Family::Debian, None);
        assert!(e.installed.is_empty());
    }

    #[test]
    fn other_platforms_have_no_recipes() {
        let (d, sys) = (tmp(), FakeSys::new(Platform::Windows));
        assert!(!prepare(&d.0, &sys, &firewall("auto"), Utc::now()).changed);
        assert!(section(&d.0, &sys).is_none());
        let (s, _) = approve(&d.0, &sys, &firewall("auto"), &json!({}), Utc::now());
        assert_eq!(s, CommandStatus::Unsupported);
        assert!(sys.ran().is_empty());
    }
}
