// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Removing driver packages Windows no longer needs (`windows.driver_cleanup@1` and the command
//! `driver_cleanup`; docs/design/driver-cleanup.md, docs/contracts/v1.md §76).
//!
//! What may go is decided by [`mdm_core::driver_store::plan`] from facts read here: the
//! third-party packages (DISM's `Get-WindowsDriver`), every device with the packages its record
//! names ([`crate::pnp_nodes`]), services and printer drivers. If the packages or the devices
//! can't be read, nothing is removed.
//!
//! Packages go one at a time through `pnputil /delete-driver oemNN.inf`, never with `/force` or
//! `/uninstall`, so Windows still refuses one that is in use. Everything is read again before
//! each, and a package is matched by its number, its maker's file name and its version: Windows
//! gives a freed number to the next package. For the same reason what `windows.driver_updates@1`
//! wrote down about a removed package is taken out ([`forget`]): its rollback goes by the number.
//!
//! Where the policy says so (`remove_device_records`), Windows' records of the absent devices that
//! hold a package go first, one at a time through `pnputil /remove-device`, each checked against
//! the PC's devices right before.
//!
//! `driver-store.json` keeps since when devices are absent (Windows doesn't always say), what
//! was removed or refused, the device records removed whose package is still there, and the events not reported yet.

use crate::plugins::{driver_updates, Applied, Plugin};
use crate::pnp_nodes::PnpNode;
use crate::sys::Sys;
use chrono::{DateTime, Duration, Utc};
use mdm_core::api::DeviceEvent;
use mdm_core::driver_store::{
    is_oem_inf, plan, records, removable, CommandParams, DriverStore, Facts, Mode, Node, Package,
    PackageRef, Removed, Setting, StorePackage, Verdict, Why, MAX_PER_RUN, SETTING_NAME,
};
use mdm_core::policy::{CommandStatus, MergedPolicy, SettingState};
use mdm_core::Platform;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const FILE: &str = "driver-store.json";
/// Packages the policy removes in one round; the next round goes on.
const PER_ROUND: usize = 10;
const EVERY_HOURS: i64 = 24;
const RETRY_HOURS: i64 = 1;
/// A package Windows refused to remove is left alone this long.
const REFUSED_DAYS: i64 = 7;
const KEEP_REMOVED: usize = 100;
const KEEP_EVENTS: usize = 200;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Refused {
    package: PackageRef,
    code: i32,
    at: DateTime<Utc>,
}

/// Between "about to remove" and "removed", so a stop in between isn't forgotten.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Removing {
    package: Removed,
    by: String,
}

/// The record of an absent device that MyDM removes or has removed, and the package it named.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Forgotten {
    device: String,
    name: Option<String>,
    class: Option<String>,
    absent_since: Option<DateTime<Utc>>,
    package: PackageRef,
    by: String,
    at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Book {
    /// When the agent first saw a device absent, by instance ID.
    absent: BTreeMap<String, DateTime<Utc>>,
    refused: Vec<Refused>,
    /// Newest first.
    removed: Vec<Removed>,
    removing: Option<Removing>,
    /// The device record about to be removed.
    forgetting: Option<Forgotten>,
    /// Removed records whose package is still there: they tell that it may go.
    forgotten: Vec<Forgotten>,
    events: Vec<DeviceEvent>,
    /// The policy's next run, and the setting it last ran with.
    next_at: Option<DateTime<Utc>>,
    ran_with: Option<Value>,
    /// The setting the reported list was asked for with; none without a policy.
    listed_with: Option<Value>,
    /// How the last run went.
    outcome: Option<Outcome>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Outcome {
    removed: usize,
    left: usize,
    refused: usize,
    /// Device records.
    records: usize,
    problem: Option<String>,
}

impl Outcome {
    fn text(&self) -> String {
        if let Some(p) = &self.problem {
            return p.clone();
        }
        let mut t = vec![match self.removed {
            0 => "no driver package to remove".to_string(),
            n => format!("{n} driver package(s) removed"),
        }];
        if self.records > 0 {
            t.push(format!("{} old device record(s) removed", self.records));
        }
        if self.left > 0 {
            t.push(format!("{} more follow", self.left));
        }
        if self.refused > 0 {
            t.push(format!("{} kept: Windows refused", self.refused));
        }
        t.join("; ")
    }
}

fn load(dir: &Path) -> Book {
    std::fs::read(dir.join(FILE))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save(dir: &Path, b: &Book) -> anyhow::Result<()> {
    crate::state::write_private(&dir.join(FILE), &serde_json::to_vec_pretty(b)?)
}

fn works_here(sys: &dyn Sys) -> bool {
    sys.platform() == Platform::Windows && crate::winver::needs_windows_10(sys).is_none()
}

/// The policy's setting, if there is one.
fn policy_setting(merged: &MergedPolicy) -> Option<&Value> {
    merged
        .settings
        .iter()
        .find(|m| m.setting.type_name() == SETTING_NAME)
        .map(|m| &m.setting.value)
}

/// Packages, services and printer drivers. A list that can't be read is `null`, except the
/// packages, whose failure fails the script. The `pnputil` call makes Windows load the driver
/// database, which has the sizes.
const SCRIPT: &str = "$ErrorActionPreference = 'Stop'; \
try { & pnputil.exe /enum-drivers | Out-Null } catch { }; $size = @{}; \
foreach ($db in 'HKLM:\\DRIVERS\\DriverDatabase', 'HKLM:\\SYSTEM\\DriverDatabase') { try { Get-ItemProperty -Path \"$db\\DriverPackages\\*\" | ForEach-Object { if ($_.FileSize) { $size[$_.PSChildName] = $_.FileSize } } } catch { } }; \
$p = @(Get-WindowsDriver -Online | Where-Object { -not $_.Inbox } | ForEach-Object { \
  $f = Split-Path -Parent $_.OriginalFileName; $d = $_.Date; if ($d) { if ($d.Kind -eq 'Local') { $d = $d.ToUniversalTime() }; $d = $d.ToString('yyyy-MM-dd') }; \
  [ordered]@{ inf = $_.Driver; name = (Split-Path -Leaf $_.OriginalFileName); folder = $f; provider = $_.ProviderName; class = $_.ClassName; version = $_.Version; date = $d; size = $size[(Split-Path -Leaf $f)]; boot = $_.BootCritical } }); \
$svc = $null; try { $svc = @(Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\*' | ForEach-Object { $_.ImagePath } | Where-Object { $_ -like '*DriverStore*' }) } catch { }; \
$prn = $null; try { $prn = @(Get-PrinterDriver | ForEach-Object { $_.InfPath } | Where-Object { $_ }) } catch { }; \
ConvertTo-Json -Compress -Depth 3 @{ packages = $p; services = $svc; printers = $prn }";

fn text(v: &Value) -> Option<String> {
    v.as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn list(v: &Value) -> Option<Vec<String>> {
    match v {
        Value::Array(a) => Some(a.iter().filter_map(text).collect()),
        Value::String(_) => Some(text(v).into_iter().collect()),
        _ => None,
    }
}

fn packages(v: &Value) -> Result<Vec<Package>, String> {
    let items = match &v["packages"] {
        Value::Array(a) => a.clone(),
        o @ Value::Object(_) => vec![o.clone()],
        _ => return Err("the driver packages couldn't be read".into()),
    };
    Ok(items
        .iter()
        .filter_map(|p| {
            Some(Package {
                inf: text(&p["inf"]).filter(|i| is_oem_inf(i))?.to_lowercase(),
                original_name: text(&p["name"]).unwrap_or_default(),
                folder: text(&p["folder"]).unwrap_or_default(),
                provider: text(&p["provider"]),
                class: text(&p["class"]),
                version: text(&p["version"]),
                date: text(&p["date"]),
                size: p["size"].as_u64(),
                boot_critical: p["boot"].as_bool(),
            })
        })
        .collect())
}

/// Since when an absent device is gone: what Windows wrote down, or else since the agent has
/// known it, never before it was last connected. A date before Windows 10 or in the future comes
/// from a wrong clock.
fn absent_since(n: &PnpNode, book: &mut Book, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let first = *book.absent.entry(n.instance_id.clone()).or_insert(now);
    let floor = DateTime::from_timestamp(1_420_070_400, 0)?; // 2015-01-01
    let sane = |t: &DateTime<Utc>| *t >= floor && *t <= now;
    match n.last_removal.filter(sane) {
        Some(t) if n.last_arrival.is_none_or(|a| a <= t) => Some(t),
        _ => Some(first.max(n.last_arrival.filter(sane).unwrap_or(first))),
    }
}

/// How the last removal of a device's record went: what counts is whether the record is still
/// there. `true` when it is gone.
fn settle_record(book: &mut Book, devices: &[PnpNode]) -> bool {
    let Some(f) = book.forgetting.take() else {
        return false;
    };
    if devices
        .iter()
        .any(|n| n.instance_id.eq_ignore_ascii_case(&f.device))
    {
        return false;
    }
    note_event(
        book,
        "drivers.device_record_removed",
        f.at,
        json!({"device": f.device, "name": f.name, "class": f.class,
            "last_connected": f.absent_since.map(|t| t.format("%Y-%m-%d").to_string()),
            "inf": f.package.inf, "original_name": f.package.original_name,
            "version": f.package.version, "by": f.by}),
    );
    book.forgotten.push(f);
    true
}

fn note_event(book: &mut Book, event_type: &str, at: DateTime<Utc>, data: Value) {
    book.events.push(DeviceEvent {
        event_type: event_type.into(),
        at,
        data,
    });
    let over = book.events.len().saturating_sub(KEEP_EVENTS);
    book.events.drain(..over);
}

fn node_of(n: &PnpNode, book: &mut Book, now: DateTime<Utc>) -> Node {
    Node {
        instance_id: n.instance_id.clone(),
        present: n.present,
        inf: n.inf.clone(),
        extensions: n.extensions.clone(),
        absent_since: if n.present {
            None
        } else {
            absent_since(n, book, now)
        },
        class: n.class.clone(),
        name: n.name.clone(),
        driver_version: n.driver_version.clone(),
        forgotten: false,
    }
}

/// What `windows.driver_updates@1` still needs: the driver to go back to from one that is in use.
fn needed_by_updates(applied: &BTreeMap<String, Value>, nodes: &[Node]) -> BTreeSet<String> {
    let in_use = |inf: &str| {
        nodes.iter().any(|n| {
            n.present
                && n.inf
                    .iter()
                    .chain(&n.extensions)
                    .any(|i| i.eq_ignore_ascii_case(inf))
        })
    };
    installs(applied)
        .filter(|i| i["rolled_back"].as_bool() != Some(true))
        .filter(|i| i["inf"].as_str().is_none_or(in_use))
        .filter_map(|i| text(&i["before_inf"]))
        .collect()
}

fn installs(applied: &BTreeMap<String, Value>) -> impl Iterator<Item = &Value> {
    applied
        .iter()
        .filter(|(k, _)| k.split('#').next() == Some(driver_updates::NAME))
        .filter_map(|(_, r)| r["installed"].as_object())
        .flat_map(|o| o.values())
}

/// A package is gone and its number free: driver updates must not roll back by it. Without the
/// previous driver the plugin says it can't roll back.
fn forget(applied: &mut BTreeMap<String, Value>, inf: &str) {
    let is = |v: &Value| v.as_str().is_some_and(|s| s.eq_ignore_ascii_case(inf));
    for (k, r) in applied.iter_mut() {
        if k.split('#').next() != Some(driver_updates::NAME) {
            continue;
        }
        let Some(o) = r.get_mut("installed").and_then(Value::as_object_mut) else {
            continue;
        };
        o.retain(|_, i| !is(&i["inf"]));
        for i in o.values_mut() {
            if is(&i["before_inf"]) {
                i["before_inf"] = Value::Null;
            }
        }
    }
}

/// Read everything the rules look at.
fn read(
    sys: &dyn Sys,
    merged: &MergedPolicy,
    applied: &BTreeMap<String, Value>,
    book: &mut Book,
    now: DateTime<Utc>,
) -> Result<Facts, String> {
    let o = sys
        .run(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", SCRIPT],
        )
        .map_err(|e| format!("the driver packages couldn't be read: {e}"))?;
    if !o.ok() {
        let why = o
            .stderr
            .trim()
            .lines()
            .next()
            .unwrap_or_default()
            .to_string();
        return Err(format!("the driver packages couldn't be read: {why}"));
    }
    let v: Value = serde_json::from_str(o.stdout.trim())
        .map_err(|e| format!("the driver packages couldn't be read: {e}"))?;
    let packages = packages(&v)?;
    // The devices after the packages: one plugged in meanwhile is seen.
    let raw = sys
        .pnp_nodes()
        .map_err(|e| format!("the PC's devices couldn't be read: {e}"))?;
    if !raw.iter().any(|n| n.present) {
        return Err("the PC's devices couldn't be read: none is connected".into());
    }
    let restart = crate::schedule::restart_pending(sys) || raw.iter().any(|n| n.restart_required);
    book.absent
        .retain(|id, _| raw.iter().any(|n| !n.present && n.instance_id == *id));
    settle_record(book, &raw);
    // A device that came back has a new record, and a package that is gone needs no evidence.
    book.forgotten.retain(|f| {
        packages.iter().any(|p| {
            p.inf.eq_ignore_ascii_case(&f.package.inf)
                && p.original_name
                    .eq_ignore_ascii_case(&f.package.original_name)
                && p.version.as_deref() == Some(f.package.version.as_str())
        }) && !raw
            .iter()
            .any(|n| n.instance_id.eq_ignore_ascii_case(&f.device))
    });
    let mut nodes: Vec<Node> = raw.iter().map(|n| node_of(n, book, now)).collect();
    nodes.extend(book.forgotten.iter().map(|f| Node {
        instance_id: f.device.clone(),
        inf: Some(f.package.inf.clone()),
        absent_since: f.absent_since,
        forgotten: true,
        ..Default::default()
    }));
    let approved_versions = merged
        .settings
        .iter()
        .filter(|m| m.setting.type_name() == driver_updates::NAME)
        .flat_map(|m| driver_updates::items(&m.setting.value))
        .filter(|i| i.install)
        .map(|i| i.version)
        .collect();
    Ok(Facts {
        packages,
        mydm_infs: needed_by_updates(applied, &nodes),
        nodes,
        service_paths: list(&v["services"]),
        printer_infs: list(&v["printers"]),
        restart_pending: restart,
        approved_versions,
    })
}

/// The rules, and what Windows refused before.
fn decide(
    facts: &Facts,
    setting: &Setting,
    book: &mut Book,
    now: DateTime<Utc>,
) -> Vec<StorePackage> {
    book.refused
        .retain(|r| now.signed_duration_since(r.at) < Duration::days(REFUSED_DAYS));
    let mut p = plan(facts, setting, now);
    for x in p.iter_mut().filter(|x| x.verdict == Verdict::Removable) {
        if book.refused.iter().any(|r| r.package.names(x)) {
            x.verdict = Verdict::Kept;
            x.why = Why::Refused;
        }
    }
    p
}

struct Run<'a> {
    dir: &'a Path,
    sys: &'a dyn Sys,
    merged: &'a MergedPolicy,
    setting: Setting,
    by: &'a str,
    now: DateTime<Utc>,
}

impl Run<'_> {
    /// Note a removal that happened.
    fn removed(&self, book: &mut Book, applied: &mut BTreeMap<String, Value>, r: Removing) {
        forget(applied, &r.package.inf);
        let p = &r.package;
        note_event(
            book,
            "drivers.removed",
            p.at,
            json!({"inf": p.inf, "original_name": p.original_name, "provider": p.provider,
                "version": p.version, "size": p.size, "why": p.why, "by": r.by}),
        );
        book.removed.insert(0, r.package);
        book.removed.truncate(KEEP_REMOVED);
    }

    /// Remove Windows' record of an absent device, if everything the rules saw is still so.
    /// `Ok(Some(code))`: Windows kept it. `Err`: something changed or can't be read.
    fn forget_device(
        &self,
        book: &mut Book,
        n: &Node,
        package: &PackageRef,
    ) -> Result<Option<i32>, String> {
        let devices = || {
            self.sys
                .pnp_nodes()
                .map_err(|e| format!("the PC's devices couldn't be read: {e}"))
        };
        let changed = || format!("a device changed while {} was removed", package.inf);
        let raw = devices()?;
        let same = raw
            .iter()
            .find(|x| x.instance_id == n.instance_id)
            .is_some_and(|x| node_of(x, book, self.now) == *n);
        let used = raw.iter().any(|x| {
            x.present
                && x.inf
                    .iter()
                    .chain(&x.extensions)
                    .any(|i| i.eq_ignore_ascii_case(&package.inf))
        });
        if n.present || !same || used {
            return Err(changed());
        }
        book.forgetting = Some(Forgotten {
            device: n.instance_id.clone(),
            name: n.name.clone(),
            class: n.class.clone(),
            absent_since: n.absent_since,
            package: package.clone(),
            by: self.by.into(),
            at: self.now,
        });
        if let Err(e) = save(self.dir, book) {
            book.forgetting = None;
            return Err(format!("could not write the state file: {e:#}"));
        }
        // Without /subtree and /force: this one record only.
        let code = match self
            .sys
            .run("pnputil.exe", &["/remove-device", &n.instance_id])
        {
            Ok(o) => o.code,
            Err(e) => {
                tracing::warn!(error = %e, "pnputil");
                -1
            }
        };
        tracing::info!(device = %n.instance_id, inf = %package.inf, code, "device record removal");
        // Should this fail, the next read settles it.
        let raw = devices()?;
        Ok((!settle_record(book, &raw)).then_some(code))
    }

    /// Remove up to `limit` packages: all that may go, or of `chosen` those that may.
    fn go(
        &self,
        book: &mut Book,
        applied: &mut BTreeMap<String, Value>,
        chosen: Option<&[PackageRef]>,
        limit: usize,
    ) -> Outcome {
        let mut out = Outcome::default();
        loop {
            let facts = match read(self.sys, self.merged, applied, book, self.now) {
                Ok(f) => f,
                Err(e) => {
                    out.problem = Some(e);
                    return out;
                }
            };
            let mut p = decide(&facts, &self.setting, book, self.now);
            // How the last one went: what counts is whether the package is still there.
            if let Some(r) = book.removing.take() {
                let was = PackageRef {
                    inf: r.package.inf.clone(),
                    original_name: r.package.original_name.clone(),
                    version: r.package.version.clone().unwrap_or_default(),
                };
                if p.iter().any(|x| was.names(x)) {
                    // A run that was cut short before it began has nothing to say about it.
                    if let Some(code) = REFUSAL.take() {
                        out.refused += 1;
                        book.refused.push(Refused {
                            package: was,
                            code,
                            at: self.now,
                        });
                        p = decide(&facts, &self.setting, book, self.now);
                    }
                } else {
                    out.removed += 1;
                    self.removed(book, applied, r);
                }
            }
            REFUSAL.set(None);
            let next: Vec<PackageRef> = removable(&facts, &p)
                .into_iter()
                .filter(|r| chosen.is_none_or(|c| c.contains(r)))
                .collect();
            let Some(r) = next.first().filter(|_| out.removed + out.refused < limit) else {
                out.left = next.len();
                return out;
            };
            let Some(x) = p.iter().find(|x| r.names(x)) else {
                return out;
            };
            let held = records(&facts, &x.inf);
            if !held.is_empty() {
                for n in held {
                    match self.forget_device(book, n, r) {
                        Ok(None) => out.records += 1,
                        Ok(Some(code)) => {
                            out.refused += 1;
                            book.refused.push(Refused {
                                package: r.clone(),
                                code,
                                at: self.now,
                            });
                            break;
                        }
                        Err(e) => {
                            out.problem = Some(e);
                            return out;
                        }
                    }
                }
                // Everything is read and decided again before the package itself.
                continue;
            }
            book.removing = Some(Removing {
                package: Removed {
                    inf: x.inf.clone(),
                    original_name: x.original_name.clone(),
                    provider: x.provider.clone(),
                    version: x.version.clone(),
                    size: x.size,
                    why: x.why,
                    at: self.now,
                },
                by: self.by.into(),
            });
            if let Err(e) = save(self.dir, book) {
                book.removing = None;
                out.problem = Some(format!("could not write the state file: {e:#}"));
                return out;
            }
            // Without /force and /uninstall: Windows has the last word.
            let code = match self.sys.run("pnputil.exe", &["/delete-driver", &x.inf]) {
                Ok(o) => o.code,
                Err(e) => {
                    tracing::warn!(error = %e, "pnputil");
                    -1
                }
            };
            tracing::info!(inf = %x.inf, name = %x.original_name, code, "driver package removal");
            REFUSAL.set(Some(code));
        }
    }
}

thread_local! {
    /// pnputil's answer for `Book::removing` of this run.
    static REFUSAL: std::cell::Cell<Option<i32>> = const { std::cell::Cell::new(None) };
    /// What the plugin reports in this round.
    static CURRENT: RefCell<Option<(SettingState, String)>> = const { RefCell::new(None) };
}

/// Before the plugins of a round: clean up where the policy says so and it is due. `true` when
/// the inventory should go out now.
pub fn round(
    dir: &Path,
    sys: &dyn Sys,
    merged: &MergedPolicy,
    applied: &mut BTreeMap<String, Value>,
    now: DateTime<Utc>,
) -> bool {
    CURRENT.with(|c| *c.borrow_mut() = None);
    if !works_here(sys) {
        return false;
    }
    let value = policy_setting(merged);
    let mut book = load(dir);
    // Another setting makes another list: the console gets it now, not in a few hours.
    let relist = book.listed_with.as_ref() != value && {
        book.listed_with = value.cloned();
        save(dir, &book)
            .inspect_err(
                |e| tracing::warn!(error = %format!("{e:#}"), "keeping the driver store state"),
            )
            .is_ok()
    };
    let Some(value) = value else {
        return relist;
    };
    let say = |state, text: String| CURRENT.with(|c| *c.borrow_mut() = Some((state, text)));
    let setting = Setting::from_value(value);
    if setting.mode != Mode::Remove {
        say(
            SettingState::Compliant,
            "reports what could be removed; removes nothing".into(),
        );
        return relist;
    }
    let changed = book.ran_with.as_ref() != Some(value);
    let due = changed || book.next_at.is_none_or(|t| now >= t)
        // A clock that was ahead must not put the next run off for years.
        || book.next_at.is_some_and(|t| t - now > Duration::hours(EVERY_HOURS));
    let mut news = false;
    if due {
        let run = Run {
            dir,
            sys,
            merged,
            setting,
            by: "policy",
            now,
        };
        let out = run.go(&mut book, applied, None, PER_ROUND);
        news = out.removed + out.refused + out.records > 0;
        book.ran_with = Some(value.clone());
        book.next_at = Some(if out.problem.is_some() {
            now + Duration::hours(RETRY_HOURS)
        } else if out.left > 0 {
            now
        } else {
            now + Duration::hours(EVERY_HOURS)
        });
        book.outcome = Some(out);
        if let Err(e) = save(dir, &book) {
            tracing::warn!(error = %format!("{e:#}"), "keeping the driver store state");
        }
    }
    let o = book.outcome.unwrap_or_default();
    say(
        if o.problem.is_some() {
            SettingState::Failed
        } else if o.left > 0 {
            SettingState::Pending
        } else if due && o.removed > 0 {
            SettingState::Applied
        } else {
            SettingState::Compliant
        },
        o.text(),
    );
    news || relist
}

/// The command `driver_cleanup`: remove the packages an admin chose, those of them that may go.
pub fn command(
    dir: &Path,
    sys: &dyn Sys,
    merged: &MergedPolicy,
    applied: &mut BTreeMap<String, Value>,
    params: &Value,
    now: DateTime<Utc>,
) -> (CommandStatus, String) {
    if !works_here(sys) {
        return (
            CommandStatus::Unsupported,
            "driver packages are cleaned up on Windows 10 and later only".into(),
        );
    }
    let Ok(CommandParams { packages: chosen }) = serde_json::from_value(params.clone()) else {
        return (CommandStatus::Failed, "malformed parameters".into());
    };
    if chosen.is_empty() || chosen.len() > MAX_PER_RUN || chosen.iter().any(|p| !is_oem_inf(&p.inf))
    {
        return (
            CommandStatus::Failed,
            format!("needs 1 to {MAX_PER_RUN} third-party packages"),
        );
    }
    let mut book = load(dir);
    // An admin asks again: what Windows refused before is tried again.
    book.refused.retain(|r| !chosen.contains(&r.package));
    let run = Run {
        dir,
        sys,
        merged,
        setting: policy_setting(merged).map_or_else(Setting::default, Setting::from_value),
        by: "admin",
        now,
    };
    let out = run.go(&mut book, applied, Some(&chosen), MAX_PER_RUN);
    if let Err(e) = save(dir, &book) {
        tracing::warn!(error = %format!("{e:#}"), "keeping the driver store state");
    }
    if let Some(p) = out.problem {
        let done = match out.removed {
            0 => String::new(),
            n => format!("{n} removed, then: "),
        };
        return (CommandStatus::Failed, format!("{done}{p}"));
    }
    let mut parts = vec![format!("{} of {} removed", out.removed, chosen.len())];
    if out.records > 0 {
        parts.push(format!("{} old device record(s) removed", out.records));
    }
    if out.refused > 0 {
        parts.push(format!("{} kept: Windows refused", out.refused));
    }
    let other = chosen.len().saturating_sub(out.removed + out.refused);
    if other > 0 {
        parts.push(format!("{other} no longer there or needed again"));
    }
    let status = if out.refused > 0 && out.removed == 0 {
        CommandStatus::Failed
    } else {
        CommandStatus::Done
    };
    (status, parts.join("; "))
}

/// The inventory section; `None` where it doesn't exist or couldn't be read, so a passing error
/// never clears it.
pub fn section(
    dir: &Path,
    sys: &dyn Sys,
    merged: &MergedPolicy,
    applied: &BTreeMap<String, Value>,
    now: DateTime<Utc>,
) -> Option<Value> {
    if !works_here(sys) {
        return None;
    }
    let mut book = load(dir);
    let before = book.clone();
    let value = policy_setting(merged);
    let setting = value.map_or_else(Setting::default, Setting::from_value);
    let facts = match read(sys, merged, applied, &mut book, now) {
        Ok(f) => f,
        Err(e) => {
            tracing::warn!(error = %e, "driver store");
            return None;
        }
    };
    let packages = decide(&facts, &setting, &mut book, now);
    if book != before {
        if let Err(e) = save(dir, &book) {
            tracing::warn!(error = %format!("{e:#}"), "keeping the driver store state");
        }
    }
    serde_json::to_value(DriverStore {
        setting,
        from_policy: value.is_some(),
        packages,
        removed: book.removed,
    })
    .ok()
}

/// Removals the server hasn't heard of yet.
pub fn pending_events(dir: &Path) -> Vec<DeviceEvent> {
    load(dir).events
}

/// The report with these events was accepted.
pub fn events_sent(dir: &Path, sent: &[DeviceEvent]) {
    if sent.is_empty() {
        return;
    }
    let mut b = load(dir);
    b.events
        .retain(|e| !sent.iter().any(|s| s.at == e.at && s.data == e.data));
    if let Err(e) = save(dir, &b) {
        tracing::warn!(error = %format!("{e:#}"), "keeping the driver store state");
    }
}

/// The round does the work ([`round`]); the plugin reports it. Dropping the setting ends the
/// cleanup; removed packages don't come back.
pub struct DriverCleanup;

impl Plugin for DriverCleanup {
    fn name(&self) -> &'static str {
        SETTING_NAME
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }
    fn unavailable(&self, sys: &dyn Sys) -> Option<String> {
        crate::winver::needs_windows_10(sys)
    }
    fn apply(&self, _: &dyn Sys, _: &str, _: &Value, _: Option<&Value>) -> Applied {
        let (state, detail) = CURRENT
            .with(|c| c.borrow().clone())
            .unwrap_or((SettingState::Compliant, String::new()));
        Applied {
            state,
            detail: (!detail.is_empty()).then_some(detail),
            record: None,
        }
    }
    fn remove(&self, _: &dyn Sys, _: &Value) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    const STORE: &str = r"C:\Windows\System32\DriverStore\FileRepository";

    fn now() -> DateTime<Utc> {
        "2026-12-25T12:00:00Z".parse().unwrap()
    }

    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("mydm-store-{name}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn pkg(n: u32, name: &str, version: &str, date: &str) -> Value {
        json!({"inf": format!("oem{n}.inf"), "name": format!("{name}.inf"),
            "folder": format!(r"{STORE}\{name}.inf_amd64_{n:04}"), "provider": "Intel",
            "class": "Net", "version": version, "date": date, "size": 1000, "boot": false})
    }

    fn node(id: &str, inf: &str, present: bool) -> PnpNode {
        PnpNode {
            instance_id: id.into(),
            present,
            inf: Some(inf.into()),
            ..Default::default()
        }
    }

    /// A PC whose `pnputil /delete-driver` takes packages out of the store.
    fn pc(packages: &[Value], nodes: Vec<PnpNode>) -> FakeSys {
        let sys = FakeSys::new(Platform::Windows);
        *sys.nodes.lock().unwrap() = Some(nodes);
        store(&sys, packages);
        for p in packages {
            let inf = p["inf"].as_str().unwrap().to_string();
            let line = format!("pnputil.exe /delete-driver {inf}");
            sys.on(&line, move |s| {
                let mut left: Vec<Value> = serde_json::from_str::<Value>(&current(s)).unwrap()
                    ["packages"]
                    .as_array()
                    .unwrap()
                    .clone();
                left.retain(|x| x["inf"] != inf.as_str());
                store(s, &left);
            });
        }
        sys
    }

    fn current(sys: &FakeSys) -> String {
        let a = sys.answers.lock().unwrap();
        a.iter()
            .rev()
            .find(|(p, _, _)| p == "powershell.exe")
            .unwrap()
            .2
            .clone()
    }

    fn store(sys: &FakeSys, packages: &[Value]) {
        let v = json!({"packages": packages, "services": [], "printers": []});
        sys.answer("powershell.exe", 0, &v.to_string());
    }

    fn four() -> FakeSys {
        pc(
            &[
                pkg(1, "nic", "1.0", "2023-01-01"),
                pkg(2, "nic", "2.0", "2024-01-01"),
                pkg(3, "nic", "3.0", "2025-01-01"),
                pkg(4, "nic", "4.0", "2026-01-01"),
            ],
            vec![node(r"PCI\NIC", "oem4.inf", true)],
        )
    }

    fn merged(settings: &[(&str, Value)]) -> MergedPolicy {
        MergedPolicy {
            settings: settings
                .iter()
                .map(|(t, v)| mdm_core::policy::MergedSetting {
                    setting: serde_json::from_value(
                        json!({"type": t, "id": "default", "value": v}),
                    )
                    .unwrap(),
                    policy_id: uuid::Uuid::nil(),
                    policy_version: 1,
                    priority: 0,
                })
                .collect(),
            overridden: vec![],
        }
    }

    fn cleanup(value: Value) -> MergedPolicy {
        merged(&[("windows.driver_cleanup@1", value)])
    }

    fn deletes(sys: &FakeSys) -> Vec<String> {
        sys.ran()
            .into_iter()
            .filter(|c| c.contains("delete-driver"))
            .collect()
    }

    fn reported() -> Applied {
        DriverCleanup.apply(
            &FakeSys::new(Platform::Windows),
            "default",
            &json!({}),
            None,
        )
    }

    #[test]
    fn removes_what_nothing_needs_and_says_so() {
        let (d, sys) = (dir("policy"), four());
        let m = cleanup(json!({"mode": "remove"}));
        let mut applied = BTreeMap::new();
        assert!(round(&d, &sys, &m, &mut applied, now()));
        // Never forced, never uninstalled from a device.
        assert_eq!(
            deletes(&sys),
            [
                "pnputil.exe /delete-driver oem1.inf",
                "pnputil.exe /delete-driver oem2.inf"
            ]
        );
        assert_eq!(reported().state, SettingState::Applied);
        assert_eq!(
            reported().detail.as_deref(),
            Some("2 driver package(s) removed")
        );
        let e = pending_events(&d);
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].event_type, "drivers.removed");
        assert_eq!(e[0].data["version"], "1.0");
        assert_eq!(e[0].data["why"], "superseded");
        assert_eq!(e[0].data["by"], "policy");
        events_sent(&d, &e);
        assert!(pending_events(&d).is_empty());

        // Once a day is enough, and a changed setting counts at once.
        let ran = sys.ran().len();
        round(&d, &sys, &m, &mut applied, now() + Duration::hours(2));
        assert_eq!(sys.ran().len(), ran);
        assert_eq!(reported().state, SettingState::Compliant);
        round(&d, &sys, &m, &mut applied, now() + Duration::hours(25));
        assert!(sys.ran().len() > ran);
        let s = section(&d, &sys, &m, &applied, now()).unwrap();
        let s = mdm_core::driver_store::parse(&s).unwrap();
        assert!(s.from_policy);
        assert_eq!(s.packages.len(), 2);
        assert_eq!(s.removed.len(), 2);
    }

    #[test]
    fn a_changed_setting_sends_the_list_again_once() {
        let (d, sys) = (dir("relist"), four());
        let sent = |m: &MergedPolicy| round(&d, &sys, m, &mut BTreeMap::new(), now());
        let none = merged(&[]);
        assert!(!sent(&none));
        let report = cleanup(json!({"mode": "report"}));
        assert!(sent(&report));
        assert!(!sent(&report));
        assert!(sent(&cleanup(json!({"mode": "report", "x": 1}))));
        // Without the policy the list is another one too.
        assert!(sent(&none));
        assert!(!sent(&none));
        assert!(deletes(&sys).is_empty());
    }

    #[test]
    fn a_report_removes_nothing() {
        for value in [
            json!({"mode": "report"}),
            json!({}),
            json!({"mode": "later"}),
        ] {
            let (d, sys) = (dir("report"), four());
            let m = cleanup(value);
            round(&d, &sys, &m, &mut BTreeMap::new(), now());
            assert_eq!(reported().state, SettingState::Compliant);
            let s = section(&d, &sys, &m, &BTreeMap::new(), now()).unwrap();
            let s = mdm_core::driver_store::parse(&s).unwrap();
            assert_eq!(s.packages[0].verdict, Verdict::Removable);
            assert!(deletes(&sys).is_empty());
        }
    }

    #[test]
    fn nothing_goes_when_something_cant_be_read() {
        let m = cleanup(json!({"mode": "remove", "remove_device_records": true}));
        let break_it: [fn(&FakeSys); 4] = [
            |s| *s.nodes.lock().unwrap() = None,
            |s| *s.nodes.lock().unwrap() = Some(vec![]),
            |s| s.answer("powershell.exe", 1, ""),
            |s| s.answer("powershell.exe", 0, "{\"packages\": null}"),
        ];
        for f in break_it {
            let (d, sys) = (dir("unread"), four());
            f(&sys);
            // True only because the setting is new: the run itself touched nothing.
            assert!(round(&d, &sys, &m, &mut BTreeMap::new(), now()));
            let o = load(&d).outcome.unwrap();
            assert!(o.problem.is_some());
            assert_eq!((o.removed, o.refused), (0, 0));
            assert_eq!(o.records, 0);
            assert!(deletes(&sys).is_empty());
            assert!(!round(&d, &sys, &m, &mut BTreeMap::new(), now()));
            assert_eq!(reported().state, SettingState::Failed);
            assert!(deletes(&sys).is_empty());
            // Left out rather than reported empty.
            assert!(section(&d, &sys, &m, &BTreeMap::new(), now()).is_none());
        }
    }

    #[test]
    fn a_waiting_restart_holds_everything() {
        let (d, sys) = (dir("restart"), four());
        sys.nodes.lock().unwrap().as_mut().unwrap()[0].restart_required = true;
        let m = cleanup(json!({"mode": "remove"}));
        round(&d, &sys, &m, &mut BTreeMap::new(), now());
        assert!(deletes(&sys).is_empty());
    }

    #[test]
    fn what_windows_refuses_stays_and_isnt_asked_again() {
        let (d, sys) = (dir("refused"), four());
        // Still there afterwards, whatever the exit code says.
        sys.hooks.lock().unwrap().clear();
        sys.answer("pnputil.exe /delete-driver", 5, "");
        let m = cleanup(json!({"mode": "remove"}));
        let mut applied = BTreeMap::new();
        round(&d, &sys, &m, &mut applied, now());
        assert_eq!(deletes(&sys).len(), 2);
        assert!(reported().detail.unwrap().contains("Windows refused"));
        assert!(pending_events(&d).is_empty());
        let s = section(&d, &sys, &m, &applied, now()).unwrap();
        let s = mdm_core::driver_store::parse(&s).unwrap();
        assert_eq!(s.packages[0].why, Why::Refused);
        assert_eq!(s.packages[0].verdict, Verdict::Kept);
        round(&d, &sys, &m, &mut applied, now() + Duration::hours(25));
        assert_eq!(deletes(&sys).len(), 2);
        round(&d, &sys, &m, &mut applied, now() + Duration::days(8));
        assert_eq!(deletes(&sys).len(), 4);
    }

    #[test]
    fn a_command_removes_only_what_was_chosen_and_may_go() {
        let (d, sys) = (dir("command"), four());
        let one = |inf: &str, name: &str, v: &str| json!({"inf": inf, "original_name": name, "version": v});
        let p = json!({"packages": [
            one("oem1.inf", "nic.inf", "1.0"),
            // The number of another package by now.
            one("oem2.inf", "audio.inf", "2.0"),
            // In use, and kept to go back to.
            one("oem4.inf", "nic.inf", "4.0"),
            one("oem3.inf", "nic.inf", "3.0"),
        ]});
        let (s, text) = command(&d, &sys, &merged(&[]), &mut BTreeMap::new(), &p, now());
        assert_eq!(s, CommandStatus::Done, "{text}");
        assert_eq!(deletes(&sys), ["pnputil.exe /delete-driver oem1.inf"]);
        assert_eq!(text, "1 of 4 removed; 3 no longer there or needed again");
        assert_eq!(pending_events(&d)[0].data["by"], "admin");
        // One of Windows' own drivers can't even be named.
        let own = json!({"packages": [one("usb.inf", "usb.inf", "1.0")]});
        let (s, _) = command(&d, &sys, &merged(&[]), &mut BTreeMap::new(), &own, now());
        assert_eq!(s, CommandStatus::Failed);
        assert_eq!(deletes(&sys).len(), 1);
    }

    /// The previous driver of one MyDM installed stays; what goes is forgotten, so a rollback
    /// never goes by a number Windows has given to another package.
    #[test]
    fn driver_updates_can_still_roll_back() {
        let (d, sys) = (dir("rollback"), four());
        let m = cleanup(json!({"mode": "remove"}));
        let rec = json!({"installed": {
            "now": {"inf": "oem4.inf", "before_inf": "oem1.inf", "version": "4.0"},
            "old": {"inf": "oem2.inf", "before_inf": "oem1.inf", "version": "2.0"},
            "undone": {"inf": "oem9.inf", "before_inf": "oem2.inf", "rolled_back": true},
        }});
        let mut applied = BTreeMap::from([("windows.driver_updates#default".to_string(), rec)]);
        round(&d, &sys, &m, &mut applied, now());
        assert_eq!(deletes(&sys), ["pnputil.exe /delete-driver oem2.inf"]);
        let i = &applied["windows.driver_updates#default"]["installed"];
        assert_eq!(i["now"]["before_inf"], "oem1.inf");
        assert!(i.get("old").is_none());
        assert!(i["undone"]["before_inf"].is_null());
    }

    #[test]
    fn absent_hardware_without_a_date_counts_from_when_the_agent_saw_it() {
        let sys = pc(
            &[
                pkg(5, "dock", "1.0", "2024-01-01"),
                pkg(6, "cam", "1.0", "2024-01-01"),
                // The versions their records name, which Windows doesn't delete.
                pkg(15, "dock", "2.0", "2025-01-01"),
                pkg(16, "cam", "2.0", "2025-01-01"),
            ],
            vec![
                node(r"PCI\NIC", "netio.inf", true),
                node(r"USB\DOCK", "oem15.inf", false),
                PnpNode {
                    last_removal: Some(now() - Duration::days(200)),
                    ..node(r"USB\CAM", "oem16.inf", false)
                },
            ],
        );
        let d = dir("absent");
        let m = cleanup(json!({"mode": "remove"}));
        let mut applied = BTreeMap::new();
        round(&d, &sys, &m, &mut applied, now());
        assert_eq!(deletes(&sys), ["pnputil.exe /delete-driver oem6.inf"]);
        round(&d, &sys, &m, &mut applied, now() + Duration::days(89));
        assert_eq!(deletes(&sys).len(), 1);
        round(&d, &sys, &m, &mut applied, now() + Duration::days(91));
        assert_eq!(deletes(&sys).len(), 2);
    }

    /// A dock unplugged 100 days ago, two versions of its driver, and something connected.
    fn dock() -> FakeSys {
        let sys = pc(
            &[
                pkg(5, "dock", "1.0", "2024-01-01"),
                pkg(6, "dock", "2.0", "2025-01-01"),
            ],
            vec![
                node(r"PCI\NIC", "netio.inf", true),
                PnpNode {
                    last_removal: Some(now() - Duration::days(100)),
                    class: Some("Media".into()),
                    name: Some("Dock audio".into()),
                    driver_version: Some("2.0".into()),
                    ..node(r"USB\DOCK&1", "oem6.inf", false)
                },
            ],
        );
        sys.on(r"pnputil.exe /remove-device USB\DOCK&1", |s| {
            let mut n = s.nodes.lock().unwrap();
            n.as_mut()
                .unwrap()
                .retain(|x| x.instance_id != r"USB\DOCK&1");
        });
        sys
    }

    fn changes(sys: &FakeSys) -> Vec<String> {
        let mut l = sys.ran();
        l.retain(|c| c.contains("delete-driver") || c.contains("remove-device"));
        l
    }

    #[test]
    fn a_device_record_goes_with_its_driver_only_when_asked() {
        let (d, sys) = (dir("record-off"), dock());
        let mut applied = BTreeMap::new();
        round(
            &d,
            &sys,
            &cleanup(json!({"mode": "remove"})),
            &mut applied,
            now(),
        );
        assert_eq!(changes(&sys), ["pnputil.exe /delete-driver oem5.inf"]);

        let (d, sys) = (dir("record-on"), dock());
        let m = cleanup(json!({"mode": "remove", "remove_device_records": true}));
        let s = section(&d, &sys, &m, &applied, now()).unwrap();
        let s = mdm_core::driver_store::parse(&s).unwrap();
        assert_eq!(s.packages[1].devices, ["Dock audio"]);
        round(&d, &sys, &m, &mut applied, now());
        // The older version first, then the record, then the driver it held.
        assert_eq!(
            changes(&sys),
            [
                "pnputil.exe /delete-driver oem5.inf",
                r"pnputil.exe /remove-device USB\DOCK&1",
                "pnputil.exe /delete-driver oem6.inf"
            ]
        );
        let e = pending_events(&d);
        let kinds: Vec<_> = e.iter().map(|e| e.event_type.as_str()).collect();
        assert_eq!(
            kinds,
            [
                "drivers.removed",
                "drivers.device_record_removed",
                "drivers.removed"
            ]
        );
        assert_eq!(e[1].data["device"], r"USB\DOCK&1");
        assert_eq!(e[1].data["name"], "Dock audio");
        assert_eq!(e[1].data["by"], "policy");
        assert_eq!(e[1].data["last_connected"], "2026-09-16");
        assert!(load(&d).forgetting.is_none());
        assert!(reported().detail.unwrap().contains("1 old device record"));
    }

    #[test]
    fn a_record_windows_keeps_leaves_the_driver_alone() {
        let (d, sys) = (dir("record-kept"), dock());
        sys.hooks.lock().unwrap().clear();
        sys.answer("pnputil.exe /remove-device", 5, "");
        let one = json!({"packages": [
            {"inf": "oem6.inf", "original_name": "dock.inf", "version": "2.0"}]});
        let m = cleanup(json!({"remove_device_records": true}));
        let (s, text) = command(&d, &sys, &m, &mut BTreeMap::new(), &one, now());
        assert_eq!(s, CommandStatus::Failed, "{text}");
        assert_eq!(changes(&sys), [r"pnputil.exe /remove-device USB\DOCK&1"]);
        assert!(pending_events(&d).is_empty());
        let s = section(&d, &sys, &m, &BTreeMap::new(), now()).unwrap();
        let s = mdm_core::driver_store::parse(&s).unwrap();
        assert_eq!(s.packages[1].why, Why::Refused);
    }

    /// Plugged in between the decision and the removal.
    #[test]
    fn a_device_that_comes_back_keeps_its_record() {
        let (d, sys) = (dir("record-back"), dock());
        let mut book = Book::default();
        let m = cleanup(json!({"mode": "remove", "remove_device_records": true}));
        let run = Run {
            dir: &d,
            sys: &sys,
            merged: &m,
            setting: Setting::default(),
            by: "policy",
            now: now(),
        };
        let raw = sys.nodes.lock().unwrap().clone().unwrap();
        let n = node_of(&raw[1], &mut book, now());
        let p = PackageRef {
            inf: "oem6.inf".into(),
            original_name: "dock.inf".into(),
            version: "2.0".into(),
        };
        let changes_of: [fn(&mut Vec<PnpNode>); 3] = [
            |l| l[1].present = true,
            |l| l[1].inf = Some("oem7.inf".into()),
            // Another device of the same kind.
            |l| l.push(node(r"USB\DOCK&2", "oem6.inf", true)),
        ];
        for f in changes_of {
            *sys.nodes.lock().unwrap() = Some(raw.clone());
            f(sys.nodes.lock().unwrap().as_mut().unwrap());
            assert!(run.forget_device(&mut book, &n, &p).is_err());
            assert!(changes(&sys).is_empty());
        }
    }

    /// Stopped after the record was removed: it is still reported, and the driver goes next time.
    #[test]
    fn a_stop_after_the_record_was_removed() {
        let (d, sys) = (dir("record-cut"), dock());
        sys.nodes.lock().unwrap().as_mut().unwrap().truncate(1);
        let b = Book {
            forgetting: Some(Forgotten {
                device: r"USB\DOCK&1".into(),
                name: None,
                class: Some("Media".into()),
                absent_since: Some(now() - Duration::days(100)),
                package: PackageRef {
                    inf: "oem6.inf".into(),
                    original_name: "dock.inf".into(),
                    version: "2.0".into(),
                },
                by: "admin".into(),
                at: now(),
            }),
            ..Default::default()
        };
        save(&d, &b).unwrap();
        let m = cleanup(json!({"mode": "remove"}));
        round(&d, &sys, &m, &mut BTreeMap::new(), now());
        assert_eq!(
            changes(&sys),
            [
                "pnputil.exe /delete-driver oem5.inf",
                "pnputil.exe /delete-driver oem6.inf"
            ]
        );
        assert_eq!(
            pending_events(&d)[0].event_type,
            "drivers.device_record_removed"
        );
        section(&d, &sys, &m, &BTreeMap::new(), now()).unwrap();
        assert!(load(&d).forgotten.is_empty());
    }

    #[test]
    fn dates_of_a_wrong_clock_dont_count() {
        let mut b = Book::default();
        let at = |days| Some(now() - Duration::days(days));
        let n = |arrival, removal| PnpNode {
            last_arrival: arrival,
            last_removal: removal,
            ..node("X", "oem1.inf", false)
        };
        let mut since = |n: PnpNode| absent_since(&n, &mut b, now()).unwrap();
        assert_eq!(since(n(at(20), at(10))), at(10).unwrap());
        assert_eq!(since(n(None, at(9000))), now());
        assert_eq!(since(n(None, at(-5))), now());
        // Connected again after the removal Windows wrote down.
        assert_eq!(since(n(at(10), at(20))), now());
    }

    #[test]
    fn a_removal_cut_short_is_still_reported() {
        let (d, sys) = (dir("cut"), four());
        let m = cleanup(json!({"mode": "remove"}));
        let b = Book {
            removing: Some(Removing {
                package: Removed {
                    inf: "oem8.inf".into(),
                    original_name: "gone.inf".into(),
                    provider: None,
                    version: Some("1.0".into()),
                    size: None,
                    why: Why::Superseded,
                    at: now(),
                },
                by: "policy".into(),
            }),
            ..Default::default()
        };
        save(&d, &b).unwrap();
        round(&d, &sys, &m, &mut BTreeMap::new(), now());
        assert_eq!(pending_events(&d)[0].data["inf"], "oem8.inf");
        assert_eq!(pending_events(&d).len(), 3);
    }

    #[test]
    fn older_windows_and_other_systems_do_nothing() {
        let d = dir("other");
        let sys = FakeSys::new(Platform::Linux);
        let m = cleanup(json!({"mode": "remove"}));
        assert!(!round(&d, &sys, &m, &mut BTreeMap::new(), now()));
        assert!(section(&d, &sys, &m, &BTreeMap::new(), now()).is_none());
        let (s, _) = command(&d, &sys, &m, &mut BTreeMap::new(), &json!({}), now());
        assert_eq!(s, CommandStatus::Unsupported);
        assert!(sys.ran().is_empty());
    }

    /// This PC (Windows, elevated, read-only): what the agent would report.
    #[test]
    #[ignore]
    fn live_machine() {
        let d = dir("live");
        let sys = crate::sys::OsSys::new();
        let v = section(&d, &sys, &merged(&[]), &BTreeMap::new(), Utc::now())
            .expect("Windows 10 or later, elevated");
        eprintln!("{}", serde_json::to_string_pretty(&v).unwrap());
    }
}
