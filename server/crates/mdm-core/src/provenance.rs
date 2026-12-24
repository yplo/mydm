// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Where an installed app came from, what is usual for it, and when a difference is an alert
//! (docs/design/app-provenance-tracing.md). Shared by the agents, which compare their own
//! installs, and the server, which learns what is usual and checks alerts again.
//!
//! A [`Trace`] is what a device says about one install; every field is optional, and a field that
//! is absent was **not reported**: it is never a difference. The server counts the [`Fact`]s of a
//! sample of devices ([`Sample`]), keeps no traces of them, and turns the counters into a
//! [`Typical`] trace. What the catalog itself knows ([`Expectation`]) wins over the sample for the
//! signer and the origin, so a majority of devices can't overrule what MyDM delivered.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

/// The optional inventory section.
pub const SECTION: &str = "app_provenance";
/// The most traces in one report, and changes in one trace.
pub const MAX_TRACES: usize = 500;
pub const MAX_CHANGES: usize = 200;
/// The most programs in one trace (20 until 7 Dec 2026; older servers keep the first 20).
pub const MAX_PROGRAMS: usize = 200;
/// The most updates kept per app.
pub const MAX_UPDATES: usize = 20;
/// Longest value taken from a device.
const MAX_VALUE: usize = 300;

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    /// The agent installed it from the content store.
    Mdm,
    /// Windows Update, from this server.
    Wsus,
    /// Microsoft Store, or Google Play on Android.
    Store,
    Winget,
    /// An installer a person ran.
    UserInstaller,
    /// A repository configured on the device.
    PackageRepo,
    /// A package file installed by hand.
    LocalPackage,
    Snap,
    Flatpak,
    OtherStore,
    Adb,
    Sideload,
    /// Not known, or a value a newer agent sends.
    #[default]
    #[serde(other)]
    Unknown,
}

impl Channel {
    pub fn as_str(self) -> &'static str {
        match self {
            Channel::Mdm => "mdm",
            Channel::Wsus => "wsus",
            Channel::Store => "store",
            Channel::Winget => "winget",
            Channel::UserInstaller => "user_installer",
            Channel::PackageRepo => "package_repo",
            Channel::LocalPackage => "local_package",
            Channel::Snap => "snap",
            Channel::Flatpak => "flatpak",
            Channel::OtherStore => "other_store",
            Channel::Adb => "adb",
            Channel::Sideload => "sideload",
            Channel::Unknown => "unknown",
        }
    }
}

/// Who signed a file. "Not reported" is the absent field, not a value of this.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Signer {
    Unsigned,
    /// Publisher, package signing key or certificate SHA-256.
    By(String),
}

impl Signer {
    fn value(&self) -> String {
        match self {
            Signer::Unsigned => "unsigned".into(),
            Signer::By(s) => format!("by {}", clean(s)),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Installer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<Signer>,
    /// The programs that started it, nearest first (file names only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parents: Vec<String>,
}

/// Something an install changed in a place that gives a program lasting power.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Touched {
    /// `service`, `scheduled_task`, `run_key`, `root_certificate`, `sudoers`, …
    pub area: String,
    pub item: String,
    /// `added`, `changed` or `removed`.
    pub change: String,
}

/// The setting that had the agent install the app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySource {
    pub policy_id: Uuid,
    pub version: i64,
    /// `desktop.applications@1`
    pub setting: String,
}

/// What the device's own anti-malware said about a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileScan {
    pub at: chrono::DateTime<chrono::Utc>,
    /// When its signatures were last updated.
    pub signatures: chrono::DateTime<chrono::Utc>,
    /// The name of what it found; absent: nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub found: Option<String>,
}

impl FileScan {
    /// Signatures older than this at the time of the scan say nothing about new malware.
    pub const MAX_SIGNATURE_DAYS: i64 = 3;

    /// A clean result that counts for a file whose quarantine ended at `after`.
    pub fn clean_since(
        &self,
        after: chrono::DateTime<chrono::Utc>,
        now: chrono::DateTime<chrono::Utc>,
    ) -> bool {
        self.found.is_none()
            && self.at >= after
            && self.at <= now + chrono::Duration::hours(1)
            && self.at - self.signatures <= chrono::Duration::days(Self::MAX_SIGNATURE_DAYS)
    }
}

/// A program of the app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Program {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Added to the app's folder, or changed there, after the agent installed it: the approval of
    /// the app doesn't cover it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub later: bool,
    /// Windows, for files the app's approval doesn't cover; absent: not scanned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan: Option<FileScan>,
    /// Windows, for programs of apps this agent installed; absent: not reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed: Option<Signed>,
}

/// Who signed a program, and the product name in it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signed {
    /// Absent: unsigned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
}

/// Windows: where app control finds the programs of an app this agent installed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Places {
    /// The app's own folders: every program in them counts as the app's, unless `hashed`.
    #[serde(default)]
    pub folders: Vec<String>,
    /// Only the programs that were in the folders right after the install count, by their hashes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hashed: bool,
    /// Files its installer wrote outside those folders, each recognised by path and hash.
    #[serde(default)]
    pub files: u32,
}

/// What the agent installed before something else (the app's own updater, or a person) updated it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirstInstall {
    pub app_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<chrono::DateTime<chrono::Utc>>,
    /// The package.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PolicySource>,
}

/// One change of an app's version that MyDM didn't make.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Update {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    pub to: String,
    /// When the agent saw it.
    pub at: chrono::DateTime<chrono::Utc>,
    /// Whether only publishers of the version before signed it; absent: not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub same_signer: Option<bool>,
    /// Who signed the new version's programs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signers: Vec<String>,
}

/// How one app got onto a device.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trace {
    pub app_key: String,
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The catalog app, where the agent installed it for one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<Uuid>,
    #[serde(default)]
    pub channel: Channel,
    /// Download host, repository or installing app.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installer: Option<Installer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_signer: Option<Signer>,
    /// The account that installed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_at: Option<chrono::DateTime<chrono::Utc>>,
    /// What changed in sensitive places with the install. Absent: the agent didn't see the install
    /// happen, which is not the same as "nothing changed".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub touched: Option<Vec<Touched>>,
    /// For what the agent installed: the policy version it did so for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PolicySource>,
    /// Programs the install wrote, or the app's own program; at most [`MAX_PROGRAMS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub programs: Option<Vec<Program>>,
    /// How many there are, when that is more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub programs_total: Option<u32>,
    /// Windows, for what the agent installed: what makes a program the app's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub places: Option<Places>,
    /// The agent installed it, and something else updated it since.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first: Option<FirstInstall>,
    /// Updates MyDM didn't make, oldest first; at most [`MAX_UPDATES`], the newest.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub updates: Vec<Update>,
}

impl Trace {
    /// The catalog app MyDM installed, also after something else updated it.
    pub fn catalog_app(&self) -> Option<Uuid> {
        self.app_id.or(self.first.as_ref().map(|f| f.app_id))
    }

    /// The trace as its install is compared: an app MyDM installed and something else updated
    /// since (usually its own updater) still came from MyDM. Who signed it stays today's.
    pub fn as_installed(mut self) -> Trace {
        if self.first.is_some() {
            self.channel = Channel::Mdm;
            self.origin = None;
            self.installer = None;
        }
        self
    }
}

/// The inventory section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Section {
    #[serde(default)]
    pub apps: Vec<Trace>,
}

/// Reads the section: one trace per app (the last wins), within the limits.
pub fn parse(value: &serde_json::Value) -> Result<Section, String> {
    let s: Section = serde_json::from_value(value.clone())
        .map_err(|e| format!("section `{SECTION}` can't be read: {e}"))?;
    if s.apps.len() > MAX_TRACES {
        return Err(format!(
            "section `{SECTION}` has more than {MAX_TRACES} apps"
        ));
    }
    let mut by_key = BTreeMap::new();
    for mut t in s.apps {
        if t.app_key.trim().is_empty() {
            return Err("every trace needs a non-empty `app_key`".into());
        }
        if let Some(c) = &mut t.touched {
            c.truncate(MAX_CHANGES);
        }
        if let Some(p) = &mut t.programs {
            p.truncate(MAX_PROGRAMS);
        }
        t.updates.truncate(MAX_UPDATES);
        by_key.insert(t.app_key.clone(), t);
    }
    Ok(Section {
        apps: by_key.into_values().collect(),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FactKind {
    AppSigner,
    InstallerSigner,
    Origin,
    Channel,
    /// The program that started the installer.
    StartedBy,
    Change,
    #[serde(other)]
    Unknown,
}

/// One thing a trace says, as it is counted and compared.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Fact {
    pub kind: FactKind,
    pub value: String,
}

fn clean(s: &str) -> String {
    let s: String = s
        .trim()
        .to_lowercase()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_VALUE)
        .collect();
    s
}

/// An item's name without what differs on every device: IDs in braces, account SIDs and long
/// runs of digits or hexadecimal digits.
fn general(item: &str) -> String {
    let item = clean(item);
    let mut out = String::new();
    let mut word = String::new();
    let flush = |w: &mut String, out: &mut String| {
        let long_hex = w.len() >= 8
            && w.chars().all(|c| c.is_ascii_hexdigit())
            && w.chars().any(|c| c.is_ascii_digit());
        let digits = w.len() >= 4 && w.chars().all(|c| c.is_ascii_digit());
        // The next part of a GUID whose first part is gone ("*" only stays at the end across a dash).
        let guid_part = out.ends_with('*')
            && matches!(w.len(), 4 | 12)
            && w.chars().all(|c| c.is_ascii_hexdigit());
        if long_hex || digits || guid_part {
            if !out.ends_with('*') {
                out.push('*');
            }
        } else {
            out.push_str(w);
        }
        w.clear();
    };
    for c in item.chars() {
        if c.is_alphanumeric() {
            word.push(c);
        } else {
            flush(&mut word, &mut out);
            // "*-*-*" is one unknown part.
            if c == '-' && out.ends_with('*') {
                continue;
            }
            out.push(c);
        }
    }
    flush(&mut word, &mut out);
    out
}

impl Trace {
    /// What is counted and compared. Nothing for a field that wasn't reported.
    pub fn facts(&self) -> BTreeSet<Fact> {
        let mut out = BTreeSet::new();
        let mut add = |kind, value: String| {
            if !value.is_empty() {
                out.insert(Fact { kind, value });
            }
        };
        if self.channel != Channel::Unknown {
            add(FactKind::Channel, self.channel.as_str().into());
        }
        if let Some(o) = &self.origin {
            add(FactKind::Origin, clean(o));
        }
        if let Some(s) = &self.app_signer {
            add(FactKind::AppSigner, s.value());
        }
        if let Some(i) = &self.installer {
            if let Some(s) = &i.signer {
                add(FactKind::InstallerSigner, s.value());
            }
            if let Some(p) = i.parents.first() {
                add(FactKind::StartedBy, clean(p));
            }
        }
        for t in self.touched.iter().flatten().take(MAX_CHANGES) {
            add(
                FactKind::Change,
                format!(
                    "{} {} {}",
                    clean(&t.change),
                    clean(&t.area),
                    general(&t.item)
                ),
            );
        }
        out
    }
}

/// Counters of the devices sampled for an app; their traces aren't kept.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sample {
    pub clients: u32,
    /// Devices that saw the install happen: the share of a change is of these.
    #[serde(default)]
    pub watched: u32,
    /// Devices that reported anything of that kind: the share of any other value is of these.
    #[serde(default)]
    pub reported: BTreeMap<FactKind, u32>,
    #[serde(default)]
    pub counts: Vec<(Fact, u32)>,
}

impl Sample {
    pub fn add(&mut self, t: &Trace) {
        self.clients += 1;
        self.watched += u32::from(t.touched.is_some());
        let facts = t.facts();
        let kinds: BTreeSet<FactKind> = facts.iter().map(|f| f.kind).collect();
        for k in kinds {
            *self.reported.entry(k).or_default() += 1;
        }
        for f in facts {
            match self.counts.iter_mut().find(|(x, _)| *x == f) {
                Some((_, n)) => *n += 1,
                None => self.counts.push((f, 1)),
            }
        }
    }

    /// Values that at least `percent` of the devices share are usual.
    pub fn typical(&self, percent: u32) -> Typical {
        let enough = |f: &Fact, n: u32| {
            let of = match f.kind {
                FactKind::Change => self.watched,
                k => self.reported.get(&k).copied().unwrap_or(0),
            };
            of > 0 && u64::from(n) * 100 >= u64::from(of) * u64::from(percent)
        };
        let mut values: Vec<(Fact, u32)> = self
            .counts
            .iter()
            .filter(|(f, n)| enough(f, *n))
            .cloned()
            .collect();
        values.sort();
        Typical {
            clients: self.clients,
            watched: self.watched,
            values,
        }
    }
}

/// What is usual for an app, with the number of sampled devices that showed each value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Typical {
    pub clients: u32,
    /// How many of them saw the install happen; 0: nothing is known about its changes.
    #[serde(default)]
    pub watched: u32,
    pub values: Vec<(Fact, u32)>,
}

/// What the catalog says about an app's install before any device is sampled.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Expectation {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<Fact>,
}

/// One value that isn't usual for the app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Difference {
    pub kind: FactKind,
    pub found: String,
    /// What is usual; empty for a sensitive change nobody else has.
    #[serde(default)]
    pub usual: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum Verdict {
    Matches,
    /// Nothing is known about the app yet.
    NotKnown,
    /// Shown on the app's and the device's page.
    Differs {
        differences: Vec<Difference>,
    },
    /// It came from somewhere unusual **and** changed a sensitive place in an unusual way.
    Alert {
        differences: Vec<Difference>,
        severity: Severity,
    },
}

/// Compares an install with what is usual for the app.
pub fn compare(t: &Trace, usual: Option<&Typical>, catalog: Option<&Expectation>) -> Verdict {
    let usual_of = |kind: FactKind| -> Vec<String> {
        let from_catalog: Vec<String> = catalog
            .iter()
            .flat_map(|c| &c.values)
            .filter(|f| f.kind == kind)
            .map(|f| f.value.clone())
            .collect();
        // The catalog decides where it says anything.
        if !from_catalog.is_empty() && kind != FactKind::Change {
            return from_catalog;
        }
        let mut v = from_catalog;
        v.extend(
            usual
                .iter()
                .flat_map(|u| &u.values)
                .filter(|(f, _)| f.kind == kind)
                .map(|(f, _)| f.value.clone()),
        );
        v
    };
    let known = usual.is_some_and(|u| u.clients > 0);
    let changes_known = usual.is_some_and(|u| u.watched > 0);
    if !known && catalog.is_none_or(|c| c.values.is_empty()) {
        return Verdict::NotKnown;
    }
    let mut differences = vec![];
    for f in t.facts() {
        let expected = usual_of(f.kind);
        let differs = match f.kind {
            // Only a sample knows which changes an install normally makes.
            FactKind::Change => changes_known && !expected.contains(&f.value),
            // Nothing agreed on (or nothing reported): nothing to differ from.
            _ => !expected.is_empty() && !expected.contains(&f.value),
        };
        if differs {
            differences.push(Difference {
                kind: f.kind,
                found: f.value,
                usual: if f.kind == FactKind::Change {
                    vec![]
                } else {
                    expected
                },
            });
        }
    }
    if differences.is_empty() {
        return Verdict::Matches;
    }
    let has = |k: FactKind| differences.iter().any(|d| d.kind == k);
    let elsewhere = differences.iter().any(|d| d.kind != FactKind::Change);
    if !(elsewhere && has(FactKind::Change)) {
        return Verdict::Differs { differences };
    }
    let severity = if has(FactKind::AppSigner) || has(FactKind::InstallerSigner) {
        Severity::High
    } else if has(FactKind::Origin) {
        Severity::Medium
    } else {
        Severity::Low
    };
    Verdict::Alert {
        differences,
        severity,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zip(origin: &str, signer: Signer, touched: &[(&str, &str)]) -> Trace {
        Trace {
            app_key: "7-zip".into(),
            channel: Channel::UserInstaller,
            origin: Some(origin.into()),
            app_signer: Some(signer),
            touched: Some(
                touched
                    .iter()
                    .map(|(area, item)| Touched {
                        area: (*area).into(),
                        item: (*item).into(),
                        change: "added".into(),
                    })
                    .collect(),
            ),
            ..Default::default()
        }
    }

    fn igor() -> Signer {
        Signer::By("Igor Pavlov".into())
    }

    fn sampled() -> Typical {
        let mut s = Sample::default();
        for i in 0..10 {
            let from = if i == 0 {
                "mirror.example"
            } else {
                "7-zip.org"
            };
            s.add(&zip(from, igor(), &[("shell_extension", "7-Zip")]));
        }
        s.typical(80)
    }

    #[test]
    fn a_usual_install_matches() {
        let u = sampled();
        let t = zip("7-ZIP.org", igor(), &[("shell_extension", "7-zip")]);
        assert_eq!(compare(&t, Some(&u), None), Verdict::Matches);
        // Nine of ten are the usual origin; the tenth isn't.
        assert!(u
            .values
            .iter()
            .any(|(f, n)| f.value == "7-zip.org" && *n == 9));
        assert!(!u.values.iter().any(|(f, _)| f.value == "mirror.example"));
    }

    #[test]
    fn unusual_origin_and_a_new_service_are_an_alert_only_together() {
        let u = sampled();
        let only = |t: Trace| compare(&t, Some(&u), None);
        assert!(matches!(
            only(zip("evil.example", igor(), &[])),
            Verdict::Differs { .. }
        ));
        assert!(matches!(
            only(zip("7-zip.org", igor(), &[("service", "updater")])),
            Verdict::Differs { .. }
        ));
        let Verdict::Alert {
            differences,
            severity,
        } = only(zip("evil.example", igor(), &[("service", "updater")]))
        else {
            panic!("no alert")
        };
        assert_eq!(severity, Severity::Medium);
        assert_eq!(differences.len(), 2);
        assert!(matches!(
            only(zip(
                "7-zip.org",
                Signer::Unsigned,
                &[("service", "updater")]
            )),
            Verdict::Alert {
                severity: Severity::High,
                ..
            }
        ));
    }

    #[test]
    fn what_is_not_reported_is_no_difference() {
        let u = sampled();
        let t = Trace {
            app_key: "7-zip".into(),
            ..Default::default()
        };
        assert_eq!(compare(&t, Some(&u), None), Verdict::Matches);
        // Nor is anything an anomaly for an app nobody was sampled for.
        let t = zip("evil.example", Signer::Unsigned, &[("service", "x")]);
        assert_eq!(compare(&t, None, None), Verdict::NotKnown);
        assert_eq!(
            compare(&t, Some(&Typical::default()), None),
            Verdict::NotKnown
        );
    }

    #[test]
    fn devices_that_report_less_do_not_thin_the_sample() {
        let mut s = Sample::default();
        s.add(&zip("7-zip.org", igor(), &[]));
        for _ in 0..9 {
            s.add(&Trace::default());
        }
        let u = s.typical(80);
        assert!(u.values.iter().any(|(f, _)| f.kind == FactKind::AppSigner));
    }

    #[test]
    fn installs_nobody_watched_say_nothing_about_changes() {
        let before = Trace {
            touched: None,
            ..zip("7-zip.org", igor(), &[])
        };
        let service = zip("evil.example", igor(), &[("service", "x")]);
        // Only apps that were there before the agent: a service is no difference yet.
        let mut s = Sample::default();
        s.add(&before);
        let Verdict::Differs { differences } = compare(&service, Some(&s.typical(80)), None) else {
            panic!("the origin alone differs")
        };
        assert_eq!(differences.len(), 1);
        // They don't thin out the changes of watched installs either.
        s.add(&service);
        let change = |f: &Fact| f.kind == FactKind::Change;
        assert!(s.typical(80).values.iter().any(|(f, _)| change(f)));
    }

    #[test]
    fn the_catalog_wins_over_the_sample() {
        let mut s = Sample::default();
        for _ in 0..20 {
            s.add(&zip("evil.example", Signer::By("Mallory".into()), &[]));
        }
        let catalog = Expectation {
            values: vec![Fact {
                kind: FactKind::AppSigner,
                value: igor().value(),
            }],
        };
        let t = zip("evil.example", Signer::By("Mallory".into()), &[]);
        let Verdict::Differs { differences } = compare(&t, Some(&s.typical(80)), Some(&catalog))
        else {
            panic!("the sample overruled the catalog")
        };
        assert_eq!(differences.len(), 1);
        assert_eq!(differences[0].kind, FactKind::AppSigner);
        // Without a sample the catalog says nothing about changes, so they are no difference.
        let t = zip("7-zip.org", igor(), &[("service", "x")]);
        assert_eq!(compare(&t, None, Some(&catalog)), Verdict::Matches);
    }

    #[test]
    fn items_are_compared_without_what_differs_per_device() {
        let a =
            general(r"\Update {6D79444D-4170-7043-6F6E-74726F6C0001} S-1-5-21-40755945-196-1000");
        let b =
            general(r"\Update {11111111-2222-3333-4444-555555555555} S-1-5-21-11111111-196-1001");
        assert_eq!(a, b);
        assert_eq!(general("OneDrive Updater"), "onedrive updater");
        assert_ne!(general("app1"), general("app2"));
        assert_eq!(general("deadbeef"), "deadbeef");
    }

    #[test]
    fn newer_values_are_read_as_unknown() {
        let t: Trace =
            serde_json::from_str(r#"{"app_key":"x","channel":"carrier_pigeon","something_new":1}"#)
                .unwrap();
        assert_eq!(t.channel, Channel::Unknown);
        assert!(t.facts().is_empty());
        let s = parse(&serde_json::json!({"apps": [{"app_key": "x"}, {"app_key": "x", "name": "n"}], "new": 1})).unwrap();
        assert_eq!(s.apps.len(), 1);
        assert_eq!(s.apps[0].name, "n");
        assert!(parse(&serde_json::json!({"apps": [{"app_key": " "}]})).is_err());
    }
}
