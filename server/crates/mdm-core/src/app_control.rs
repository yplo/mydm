// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Application allow and block lists (PLAN.md, "Application allow and block lists (app control)").
//!
//! Shared by the server and the agents:
//! - the setting payloads `desktop.app_control@1` and `android.app_control@1` (entries are filled
//!   in by the server at publish from the named app lists; a device never trusts a list it didn't
//!   receive inside a signed policy),
//! - [`ProgramIdentity`]: what an agent knows about a program it saw start (or an installed app),
//! - [`Rule`] matching, the merge of several settings into one [`Effective`] list, and the
//!   decision for one program ([`Effective::decide`]),
//! - built-in programs that are never blocked ([`ProgramIdentity::system`], the agent's own files,
//!   [`refuse_block_rule`]),
//! - training: observations, the suggested list ([`suggest`]) and auto-approve rules
//!   ([`AutoRule`]),
//! - the wire types of `POST /device/v1/app-control/observations` and `…/events`, and the
//!   commands `app_control_train`, `app_control_allow` and `app_control_suspend`.
//!
//! Compatibility (AGENTS.md rule 5): both setting types are new, so an older agent reports them
//! `unsupported` (compliant). Every field here is optional on the wire except the few identity
//! keys, and unknown enum values map to `Unknown`.

use chrono::{DateTime, Duration, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

/// Setting type for Windows and Linux.
pub const DESKTOP_SETTING: &str = "desktop.app_control@1";
/// Setting type for Android.
pub const ANDROID_SETTING: &str = "android.app_control@1";
/// Command: train for a while on this device (`duration_minutes` 0 = stop).
pub const CMD_TRAIN: &str = "app_control_train";
/// Command: allow one program on this device until a time (an approved request).
pub const CMD_ALLOW: &str = "app_control_allow";
/// Command: turn enforcement into audit for a while (emergency off).
pub const CMD_SUSPEND: &str = "app_control_suspend";
/// Capability names an agent lists in the `mdm` inventory section's `capabilities`.
pub const CAP_APP_CONTROL: &str = "app_control";
pub const CAP_TRAIN: &str = CMD_TRAIN;
pub const CAP_ALLOW: &str = CMD_ALLOW;
pub const CAP_SUSPEND: &str = CMD_SUSPEND;

/// Bounds.
pub const MAX_ENTRIES: usize = 5_000;
pub const MAX_OBSERVATIONS: usize = 2_000;
pub const MAX_EVENTS: usize = 500;
pub const MAX_NAME: usize = 200;
pub const MAX_MESSAGE: usize = 500;
/// Per-device training: default and longest (owner's defaults, 2 Dec 2026).
pub const TRAIN_DEFAULT_MINUTES: u32 = 7 * 1440;
pub const TRAIN_MAX_MINUTES: u32 = 30 * 1440;
pub const TRAIN_MIN_MINUTES: u32 = 60;
/// Policy training: default and longest days.
pub const POLICY_TRAIN_DEFAULT_DAYS: u32 = 14;
pub const POLICY_TRAIN_MAX_DAYS: u32 = 90;
/// Longest emergency suspension and device exception.
pub const SUSPEND_MAX_MINUTES: u32 = 7 * 1440;
pub const ALLOW_MAX_MINUTES: u32 = 90 * 1440;
/// Collapse repeats of one program into one event per this many minutes (default).
pub const DEFAULT_MIN_INTERVAL_MINUTES: u32 = 10;
/// How many recent blocks the agent keeps for the tray.
pub const RECENT_BLOCKS: usize = 50;

// ---------------------------------------------------------------------------------------------
// Setting payloads
// ---------------------------------------------------------------------------------------------

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Nothing recorded, nothing blocked.
    #[default]
    Off,
    /// Record what runs; block nothing.
    Train,
    /// Report what would be blocked; block nothing.
    Audit,
    /// Block what the list doesn't allow.
    Enforce,
    #[serde(other)]
    Unknown,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Off => "off",
            Mode::Train => "train",
            Mode::Audit => "audit",
            Mode::Enforce => "enforce",
            Mode::Unknown => "unknown",
        }
    }
    /// Strictness for the merge: off < train < audit < enforce. Unknown counts as off, so an
    /// agent never enforces a mode it doesn't understand.
    fn rank(self) -> u8 {
        match self {
            Mode::Off | Mode::Unknown => 0,
            Mode::Train => 1,
            Mode::Audit => 2,
            Mode::Enforce => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ListKind {
    /// Only listed programs run.
    Allow,
    /// Listed programs are stopped; everything else runs.
    #[default]
    Block,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    #[default]
    Allow,
    Block,
    #[serde(other)]
    Unknown,
}

/// How a block is shown to the user (`notify.user_style`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserStyle {
    Notification,
    Dialog,
    Tray,
    #[serde(other)]
    Unknown,
}

/// A reference to an app list version (`version` absent = the latest published version when the
/// policy is published).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListRef {
    pub id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<i32>,
}

/// User and admin messages (`notify`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Notify {
    /// How users are told about a block; empty = not at all.
    #[serde(default = "default_styles")]
    pub user_style: Vec<UserStyle>,
    /// Shown to the user with every block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Events sent to admins name the signed-in user.
    #[serde(default = "yes")]
    pub include_user: bool,
    /// Repeats of one program within this many minutes become one event and one message.
    #[serde(default = "default_interval")]
    pub min_interval_minutes: u32,
    /// Push a block to the server at once (MQTT status) instead of with the next batch.
    #[serde(default = "yes")]
    pub admin_on_block: bool,
}

impl Default for Notify {
    fn default() -> Self {
        Notify {
            user_style: default_styles(),
            message: None,
            include_user: true,
            min_interval_minutes: DEFAULT_MIN_INTERVAL_MINUTES,
            admin_on_block: true,
        }
    }
}

fn default_styles() -> Vec<UserStyle> {
    vec![UserStyle::Notification, UserStyle::Tray]
}
fn default_interval() -> u32 {
    DEFAULT_MIN_INTERVAL_MINUTES
}
fn yes() -> bool {
    true
}
fn default_train_days() -> u32 {
    POLICY_TRAIN_DEFAULT_DAYS
}
fn default_durations() -> Vec<u32> {
    vec![60, 1440, 7 * 1440]
}

/// Policy training (`training`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Training {
    #[serde(default = "default_train_days")]
    pub duration_days: u32,
    /// Mode after training ends: `audit` (default) or `off`.
    #[serde(default = "default_then")]
    pub then: Mode,
    /// Stamped by the server when the policy version is published (never trusted from the
    /// request); training runs from here for `duration_days`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<DateTime<Utc>>,
}

fn default_then() -> Mode {
    Mode::Audit
}

impl Default for Training {
    fn default() -> Self {
        Training {
            duration_days: POLICY_TRAIN_DEFAULT_DAYS,
            then: Mode::Audit,
            started_at: None,
        }
    }
}

impl Training {
    pub fn until(&self) -> Option<DateTime<Utc>> {
        let days = self.duration_days.clamp(1, POLICY_TRAIN_MAX_DAYS);
        self.started_at.map(|s| s + Duration::days(days as i64))
    }
}

/// Which mechanism enforces on each desktop OS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Enforcement {
    #[serde(default)]
    pub windows: WindowsMechanism,
    #[serde(default)]
    pub linux: LinuxMechanism,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WindowsMechanism {
    #[default]
    Auto,
    Wdac,
    Applocker,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LinuxMechanism {
    #[default]
    /// eBPF where the kernel runs it, as `ebpf`; fanotify elsewhere (owner, 22 Dec 2026).
    /// Older agents use fanotify.
    Auto,
    /// BPF LSM programs refuse what app control decided; fanotify decides files they haven't seen
    /// (docs/design/linux-enforcement-with-ebpf.md).
    Ebpf,
    Fanotify,
    PackagesOnly,
    /// BPF LSM alone: in allow-list mode a file not decided yet is refused until the agent has
    /// decided it. Older agents read it as `Unknown` and use fanotify.
    EbpfOnly,
    #[serde(other)]
    Unknown,
}

/// Linux options (`linux`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxOptions {
    /// An allow list also allows every package from the distribution's signed repositories
    /// (owner's default, 2 Dec 2026: yes).
    #[serde(default = "yes")]
    pub trust_distribution_packages: bool,
    /// fanotify: deny when the agent doesn't answer in time (allow lists only). Default allow, so
    /// a crashed agent never stops the machine.
    #[serde(default)]
    pub fail_closed: bool,
    /// A blocked package is removed as well as pinned.
    #[serde(default)]
    pub remove_blocked_packages: bool,
    /// Add `bpf` to the kernel's `lsm=` list (kept order) so BPF LSM runs after the next allowed
    /// restart; taken out again when no setting asks (docs/design/linux-enforcement-with-ebpf.md).
    #[serde(default)]
    pub ebpf_boot: bool,
}

impl Default for LinuxOptions {
    fn default() -> Self {
        LinuxOptions {
            trust_distribution_packages: true,
            fail_closed: false,
            remove_blocked_packages: false,
            ebpf_boot: false,
        }
    }
}

/// Windows options (`windows`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct WindowsOptions {
    /// A blocked app the agent finds installed is uninstalled as well as stopped.
    #[serde(default)]
    pub uninstall_blocked: bool,
}

/// `desktop.app_control@1`. `Default` matches what an empty value deserialises to.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DesktopSetting {
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub list_kind: ListKind,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lists: Vec<ListRef>,
    /// Filled by the server at publish from `lists`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<Entry>,
    /// Extra entries written into the policy itself.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub always_allow: Vec<Entry>,
    #[serde(default)]
    pub training: Training,
    #[serde(default)]
    pub notify: Notify,
    #[serde(default = "yes")]
    pub exceptions_allowed: bool,
    /// Durations (minutes) a user may ask for.
    #[serde(default = "default_durations")]
    pub request_durations_minutes: Vec<u32>,
    #[serde(default)]
    pub enforcement: Enforcement,
    #[serde(default)]
    pub linux: LinuxOptions,
    #[serde(default)]
    pub windows: WindowsOptions,
    /// Quiet reporting of noisy programs (developer builds and similar; `crate::quiet`).
    /// Optional: absent means the presets are on, which only reduces what is reported.
    #[serde(default)]
    pub report_handling: crate::quiet::ReportHandling,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BlockAction {
    /// The app stays installed but can't be opened (the user sees the IT dialog).
    #[default]
    Suspend,
    Hide,
    Uninstall,
    #[serde(other)]
    Unknown,
}

/// `android.app_control@1`. `Default` matches what an empty value deserialises to.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AndroidSetting {
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub list_kind: ListKind,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lists: Vec<ListRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<Entry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub always_allow: Vec<Entry>,
    #[serde(default)]
    pub block_action: BlockAction,
    /// Allow lists: leave installs from other sources (and the Play Store) as they are.
    #[serde(default)]
    pub allow_install_sources: bool,
    #[serde(default)]
    pub training: Training,
    #[serde(default)]
    pub notify: Notify,
    #[serde(default = "yes")]
    pub exceptions_allowed: bool,
    #[serde(default = "default_durations")]
    pub request_durations_minutes: Vec<u32>,
}

impl Default for DesktopSetting {
    fn default() -> Self {
        serde_json::from_value(serde_json::json!({})).expect("every field has a default")
    }
}

impl Default for AndroidSetting {
    fn default() -> Self {
        serde_json::from_value(serde_json::json!({})).expect("every field has a default")
    }
}

// ---------------------------------------------------------------------------------------------
// Entries and rules
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    /// Windows: signer + product (+ file name, minimum version).
    Publisher,
    /// Windows: MSIX / Store package family name.
    PackageFamily,
    /// Any OS: SHA-256 of the file.
    Hash,
    /// Windows and Linux: a protected path (file, or folder ending in `/` or `\`, or `*`).
    Path,
    /// Linux: a package (+ the repository key it came from).
    Package,
    /// Android: package name + signing certificate.
    AndroidPackage,
    /// Where the program came from: installed by the MDM for a catalog app (`app_id`), or on
    /// Android a named package from the store (`channel`). Allow entries only; older agents read
    /// it as `Unknown` and skip the entry.
    Origin,
    #[serde(other)]
    Unknown,
}

impl RuleKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RuleKind::Publisher => "publisher",
            RuleKind::PackageFamily => "package_family",
            RuleKind::Hash => "hash",
            RuleKind::Path => "path",
            RuleKind::Package => "package",
            RuleKind::AndroidPackage => "android_package",
            RuleKind::Origin => "origin",
            RuleKind::Unknown => "unknown",
        }
    }
}

/// How an entry identifies programs. Only the fields of its `kind` are used.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Rule {
    pub kind: RuleKind,
    /// Publisher: the signer, as the leaf certificate's organisation or common name
    /// (`Microsoft Corporation`, `Mozilla Corporation`). Compared case-insensitively.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Publisher: product name from the version resource; absent = any product of the signer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// Publisher: original file name; absent = any file of the product.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    /// Lowest version allowed or blocked (dotted numbers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_family: Option<String>,
    /// Hash: lower-case hex SHA-256.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Package (Linux) or package name (Android).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    /// Linux: fingerprint of the repository signing key; absent = from any repository.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_key: Option<String>,
    /// Android: SHA-256 of the signing certificate, lower-case hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_cert_sha256: Option<String>,
    /// The catalog app. Origin: what the program must have been installed for. Other kinds: only
    /// says which app the entry was made for, and is not compared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<Uuid>,
    /// Origin: how the program must have got onto the device; absent = `mdm`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<InstallChannel>,
    /// Publisher, allow only: the app updates itself. Windows' own policies then also allow new
    /// files of the product and the protected folder its programs run from. Older agents ignore
    /// it and go by the publisher alone.
    #[serde(default, skip_serializing_if = "is_false")]
    pub self_update: bool,
}

/// How a program got onto the device, as far as the agent can tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallChannel {
    /// This agent installed it from the MDM's content store.
    Mdm,
    /// Linux: the package comes from a repository configured on the device (or is signed, rpm).
    Repository,
    /// Android: the Google Play Store.
    Store,
    /// Something else: an installer a person ran, a local package file, a sideloaded app.
    Other,
    #[serde(other)]
    Unknown,
}

impl InstallChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            InstallChannel::Mdm => "mdm",
            InstallChannel::Repository => "repository",
            InstallChannel::Store => "store",
            InstallChannel::Other => "other",
            InstallChannel::Unknown => "unknown",
        }
    }
}

/// Where a program came from (docs/design/app-provenance-tracing.md, "Step 1"). Absent on a
/// [`ProgramIdentity`]: not reported (an older agent) or not known.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Origin {
    pub channel: InstallChannel,
    /// The catalog app the agent installed it for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<Uuid>,
}

impl Rule {
    fn empty(kind: RuleKind) -> Rule {
        Rule {
            kind,
            publisher: None,
            product: None,
            file_name: None,
            min_version: None,
            package_family: None,
            sha256: None,
            path: None,
            package: None,
            repo_key: None,
            signing_cert_sha256: None,
            app_id: None,
            channel: None,
            self_update: false,
        }
    }
    pub fn publisher(publisher: &str, product: Option<&str>) -> Rule {
        Rule {
            publisher: Some(publisher.into()),
            product: product.map(Into::into),
            ..Rule::empty(RuleKind::Publisher)
        }
    }
    pub fn hash(sha256: &str) -> Rule {
        Rule {
            sha256: Some(sha256.to_ascii_lowercase()),
            ..Rule::empty(RuleKind::Hash)
        }
    }
    pub fn path(path: &str) -> Rule {
        Rule {
            path: Some(path.into()),
            ..Rule::empty(RuleKind::Path)
        }
    }
    pub fn package(name: &str, repo_key: Option<&str>) -> Rule {
        Rule {
            package: Some(name.into()),
            repo_key: repo_key.map(Into::into),
            ..Rule::empty(RuleKind::Package)
        }
    }
    pub fn package_family(family: &str) -> Rule {
        Rule {
            package_family: Some(family.into()),
            ..Rule::empty(RuleKind::PackageFamily)
        }
    }
    pub fn android(package: &str, cert: &str) -> Rule {
        Rule {
            package: Some(package.into()),
            signing_cert_sha256: Some(cert.to_ascii_lowercase()),
            ..Rule::empty(RuleKind::AndroidPackage)
        }
    }
    /// Whatever the MDM itself installed for this catalog app.
    pub fn origin(app_id: Uuid) -> Rule {
        Rule {
            app_id: Some(app_id),
            ..Rule::empty(RuleKind::Origin)
        }
    }
    /// Android: this package as long as the Play Store installed it.
    pub fn store_app(app_id: Uuid, package: &str) -> Rule {
        Rule {
            package: Some(package.into()),
            channel: Some(InstallChannel::Store),
            ..Rule::origin(app_id)
        }
    }

    /// Checks the fields its kind needs. `for_allow`: allow entries need stronger identity
    /// (an Android package name without its certificate is refused).
    pub fn validate(&self, for_allow: bool) -> Result<(), String> {
        let need = |v: &Option<String>, what: &str| -> Result<(), String> {
            match v {
                Some(s) if !s.trim().is_empty() && s.len() <= 1024 => Ok(()),
                _ => Err(format!("{} rule needs {what}", self.kind.as_str())),
            }
        };
        if let Some(v) = &self.min_version {
            if parse_version(v).is_none() {
                return Err(format!("min_version {v:?} is not a dotted version"));
            }
        }
        if self.self_update && !(for_allow && self.kind == RuleKind::Publisher) {
            return Err("self_update is for allowed publishers only".into());
        }
        match self.kind {
            RuleKind::Publisher => need(&self.publisher, "publisher"),
            RuleKind::PackageFamily => need(&self.package_family, "package_family"),
            RuleKind::Hash => {
                need(&self.sha256, "sha256")?;
                let h = self.sha256.as_deref().unwrap_or_default();
                if h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()) {
                    Ok(())
                } else {
                    Err("sha256 must be 64 hex digits".into())
                }
            }
            RuleKind::Path => {
                need(&self.path, "path")?;
                let p = self.path.as_deref().unwrap_or_default();
                if p.contains("..") {
                    return Err("path must not contain ..".into());
                }
                if !(p.starts_with('/') || is_windows_absolute(p)) {
                    return Err("path must be absolute".into());
                }
                Ok(())
            }
            RuleKind::Package => need(&self.package, "package"),
            RuleKind::AndroidPackage => {
                need(&self.package, "package")?;
                if for_allow || self.signing_cert_sha256.is_some() {
                    need(&self.signing_cert_sha256, "signing_cert_sha256")?;
                    let h = self.signing_cert_sha256.as_deref().unwrap_or_default();
                    if !(h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())) {
                        return Err("signing_cert_sha256 must be 64 hex digits".into());
                    }
                }
                Ok(())
            }
            RuleKind::Origin => {
                if !for_allow {
                    return Err("an origin rule only allows programs, it can't block them".into());
                }
                if self.app_id.is_none() {
                    return Err("origin rule needs app_id".into());
                }
                match self.channel {
                    None | Some(InstallChannel::Mdm) => Ok(()),
                    // Every Play app has this channel, so the package must be named.
                    Some(InstallChannel::Store) => need(&self.package, "package"),
                    Some(_) => Err("an origin rule's channel is mdm or store".into()),
                }
            }
            RuleKind::Unknown => Err("unknown rule kind".into()),
        }
    }

    /// Whether this rule matches a program.
    pub fn matches(&self, p: &ProgramIdentity) -> bool {
        let version_ok = || match (&self.min_version, p.version.as_deref()) {
            (None, _) => true,
            (Some(min), Some(v)) => compare_versions(v, min) != Ordering::Less,
            (Some(_), None) => false,
        };
        match self.kind {
            RuleKind::Publisher => {
                let Some(want) = &self.publisher else {
                    return false;
                };
                let Some(have) = &p.publisher else {
                    return false;
                };
                if !p.signed || !eq_ci(want, have) {
                    return false;
                }
                if let Some(prod) = &self.product {
                    if !p.product.as_deref().is_some_and(|x| eq_ci(x, prod)) {
                        return false;
                    }
                }
                if let Some(f) = &self.file_name {
                    if !p.file_name.as_deref().is_some_and(|x| eq_ci(x, f)) {
                        return false;
                    }
                }
                version_ok()
            }
            RuleKind::PackageFamily => {
                matches!((&self.package_family, &p.package_family), (Some(a), Some(b)) if eq_ci(a, b))
            }
            RuleKind::Hash => {
                matches!((&self.sha256, &p.sha256), (Some(a), Some(b)) if a.eq_ignore_ascii_case(b))
            }
            RuleKind::Path => match (&self.path, &p.path) {
                (Some(rule), Some(path)) => path_matches(rule, path),
                _ => false,
            },
            RuleKind::Package => {
                let (Some(want), Some(have)) = (&self.package, &p.package) else {
                    return false;
                };
                // A package rule only covers files the package database vouches for.
                if want != have || !p.package_verified {
                    return false;
                }
                if let Some(k) = &self.repo_key {
                    if !p.repo_key.as_deref().is_some_and(|x| eq_ci(x, k)) {
                        return false;
                    }
                }
                match (&self.min_version, p.package_version.as_deref()) {
                    (None, _) => true,
                    (Some(min), Some(v)) => compare_versions(v, min) != Ordering::Less,
                    (Some(_), None) => false,
                }
            }
            RuleKind::AndroidPackage => {
                let (Some(want), Some(have)) = (&self.package, &p.package) else {
                    return false;
                };
                if want != have {
                    return false;
                }
                match &self.signing_cert_sha256 {
                    None => true,
                    Some(c) => p
                        .signing_cert_sha256
                        .as_deref()
                        .is_some_and(|x| x.eq_ignore_ascii_case(c)),
                }
            }
            RuleKind::Origin => {
                let (Some(want), Some(o)) = (self.app_id, &p.origin) else {
                    return false;
                };
                match self.channel.unwrap_or(InstallChannel::Mdm) {
                    InstallChannel::Mdm => {
                        o.channel == InstallChannel::Mdm && o.app_id == Some(want)
                    }
                    InstallChannel::Store => {
                        o.channel == InstallChannel::Store
                            && self.package.is_some()
                            && self.package == p.package
                    }
                    _ => false,
                }
            }
            RuleKind::Unknown => false,
        }
    }

    /// A short, readable description for people (console, tray).
    pub fn describe(&self) -> String {
        let o = |v: &Option<String>| v.clone().unwrap_or_default();
        match self.kind {
            RuleKind::Publisher => match &self.product {
                Some(prod) => format!("{} – {}", o(&self.publisher), prod),
                None => format!("anything signed by {}", o(&self.publisher)),
            },
            RuleKind::PackageFamily => format!("Store app {}", o(&self.package_family)),
            RuleKind::Hash => format!(
                "file {}",
                o(&self.sha256).chars().take(16).collect::<String>()
            ),
            RuleKind::Path => format!("path {}", o(&self.path)),
            RuleKind::Package => format!("package {}", o(&self.package)),
            RuleKind::AndroidPackage => format!("app {}", o(&self.package)),
            RuleKind::Origin => match &self.package {
                Some(p) => format!("{p} installed by the Play Store"),
                None => "installed by MyDM from the app catalog".into(),
            },
            RuleKind::Unknown => "unknown rule".into(),
        }
    }
}

/// One line of a list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    /// Stable within its list (server-made); events name it.
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub action: Action,
    #[serde(rename = "match")]
    pub rule: Rule,
    /// Inventory app this entry came from, for people.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_key: Option<String>,
    #[serde(default)]
    pub notify_on_use: bool,
    #[serde(default = "yes")]
    pub notify_on_block: bool,
}

// ---------------------------------------------------------------------------------------------
// What an agent knows about a program
// ---------------------------------------------------------------------------------------------

/// A program (or an installed app) as an agent sees it. Every field is optional on the wire, so a
/// newer agent can add facts and an older one leaves them out.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Default)]
pub struct ProgramIdentity {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    /// Windows: the file carries a valid Authenticode signature (or catalog signature).
    #[serde(default, skip_serializing_if = "is_false")]
    pub signed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_family: Option<String>,
    /// Linux package or Android package name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_version: Option<String>,
    /// Linux: the file's digest matched the package database.
    #[serde(default, skip_serializing_if = "is_false")]
    pub package_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_key: Option<String>,
    /// Linux: the package came from the distribution's own signed repositories.
    #[serde(default, skip_serializing_if = "is_false")]
    pub distribution: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_cert_sha256: Option<String>,
    /// An OS component the agent never blocks: Windows components signed by Microsoft Windows,
    /// Linux packages of required/essential priority, Android system packages.
    #[serde(default, skip_serializing_if = "is_false")]
    pub system: bool,
    /// The agent's own files (agent, tray, sign-in tile, updater).
    #[serde(default, skip_serializing_if = "is_false")]
    pub mydm: bool,
    /// It ran from a folder standard users can write.
    #[serde(default, skip_serializing_if = "is_false")]
    pub user_writable: bool,
    /// For scripts: the interpreter that ran it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interpreter: Option<String>,
    /// Where it came from; absent = not reported or not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl ProgramIdentity {
    /// A display name for people.
    pub fn display_name(&self) -> String {
        if let Some(p) = &self.product {
            return p.clone();
        }
        if let Some(p) = &self.package {
            return p.clone();
        }
        if let Some(f) = &self.file_name {
            return f.clone();
        }
        if let Some(p) = &self.path {
            return p.rsplit(['/', '\\']).next().unwrap_or(p).to_string();
        }
        "unknown program".into()
    }

    /// The strongest rule this identity supports (picker, suggestions).
    pub fn strongest_rule(&self) -> Option<Rule> {
        if let (Some(pkg), Some(cert)) = (&self.package, &self.signing_cert_sha256) {
            return Some(Rule::android(pkg, cert));
        }
        if let Some(f) = &self.package_family {
            return Some(Rule::package_family(f));
        }
        if self.signed {
            if let Some(publ) = &self.publisher {
                return Some(Rule::publisher(publ, self.product.as_deref()));
            }
        }
        if self.package_verified {
            if let Some(pkg) = &self.package {
                return Some(Rule::package(pkg, self.repo_key.as_deref()));
            }
        }
        self.sha256.as_deref().map(Rule::hash)
    }

    /// The key that groups observations of "the same program" across devices.
    pub fn group_key(&self) -> String {
        match self.strongest_rule() {
            Some(r) => {
                let v = serde_json::to_string(&r).unwrap_or_default();
                format!("{}:{v}", r.kind.as_str())
            }
            None => format!("path:{}", self.path.clone().unwrap_or_default()),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Built-ins and the merge
// ---------------------------------------------------------------------------------------------

/// Programs a block entry may never name: a reason, or `None` when the rule is fine.
/// (The agent additionally never blocks anything flagged `system` or `mydm`.)
pub fn refuse_block_rule(rule: &Rule) -> Option<&'static str> {
    const LINUX_CORE: &[&str] = &[
        "bash",
        "dash",
        "sh",
        "coreutils",
        "util-linux",
        "systemd",
        "systemd-sysv",
        "libc6",
        "glibc",
        "libc-bin",
        "dpkg",
        "rpm",
        "apt",
        "dnf",
        "yum",
        "sudo",
        "login",
        "shadow-utils",
        "passwd",
        "openssh-server",
        "mydm-agent",
        "mydm-agent-desktop",
        "mydm-agent-gnome",
        "mydm-agent-kde",
        "mydm-agent-xfce",
        "mdm-agent",
        "mdm-agent-desktop",
        "kmod",
        "udev",
        "init",
        "busybox",
        "polkit",
        "dbus",
        "pam",
        "libpam-runtime",
        "libpam0g",
    ];
    const ANDROID_CORE: &[&str] = &[
        "android",
        "com.android.systemui",
        "com.android.settings",
        "com.android.phone",
        "com.google.android.permissioncontroller",
        "com.android.permissioncontroller",
        "com.android.packageinstaller",
        "com.google.android.packageinstaller",
    ];
    let lc = |v: &Option<String>| v.as_deref().unwrap_or_default().to_ascii_lowercase();
    match rule.kind {
        RuleKind::Publisher => {
            let p = lc(&rule.publisher);
            if p == "microsoft windows" || (p.contains("microsoft") && rule.product.is_none()) {
                return Some("would block Windows itself");
            }
            if lc(&rule.product).contains("mydm") {
                return Some("would block the MyDM agent");
            }
            None
        }
        RuleKind::Package => {
            let p = lc(&rule.package);
            if LINUX_CORE.contains(&p.as_str())
                || p.starts_with("mydm-agent")
                || p.starts_with("mdm-agent")
                || p.starts_with("linux-image")
            {
                return Some("would block a package the system or the agent needs");
            }
            None
        }
        RuleKind::AndroidPackage => {
            let p = lc(&rule.package);
            if ANDROID_CORE.contains(&p.as_str())
                || p.starts_with("net.mydm")
                || p.starts_with("com.mydm")
            {
                return Some("would block an Android system app or the MyDM agent");
            }
            None
        }
        RuleKind::Path => {
            let p = lc(&rule.path).replace('\\', "/");
            let bad = [
                "c:/windows/",
                "/usr/bin/",
                "/bin/",
                "/sbin/",
                "/usr/sbin/",
                "/usr/lib/",
                "/lib/",
                "/usr/libexec/",
            ];
            if bad.iter().any(|b| {
                p == *b || p == b.trim_end_matches('/') || (b.starts_with(&p) && p.ends_with('/'))
            }) {
                return Some("would block a whole system folder");
            }
            if p.contains("mydm") || p.contains("/mdm/") {
                return Some("would block the MyDM agent");
            }
            None
        }
        _ => None,
    }
}

/// The merged result of every app control setting a device holds.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Effective {
    pub mode: Mode,
    /// Some allow list is active: unlisted programs are blocked (or would be).
    pub allow_list: bool,
    /// Allow entries, then block entries (block always wins).
    pub allow: Vec<Entry>,
    pub block: Vec<Entry>,
    pub notify: Notify,
    pub exceptions_allowed: bool,
    pub request_durations_minutes: Vec<u32>,
    pub trust_distribution_packages: bool,
    pub fail_closed: bool,
    pub remove_blocked_packages: bool,
    pub ebpf_boot: bool,
    pub uninstall_blocked: bool,
    pub windows: WindowsMechanism,
    pub linux: LinuxMechanism,
    pub block_action: BlockAction,
    pub allow_install_sources: bool,
    /// Policy training end (latest of the settings in train mode) and the mode after it.
    pub training_until: Option<DateTime<Utc>>,
    pub after_training: Mode,
    /// Quiet reporting, merged so the device reports at least as much as any setting asks.
    pub report_handling: crate::quiet::ReportHandling,
}

/// Why a program was allowed or blocked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum Reason {
    /// OS component or the agent itself.
    BuiltIn,
    /// An allow entry matched.
    Allowed {
        #[serde(default)]
        entry: String,
    },
    /// A block entry matched (`entry` may be missing: Android reports the list's block).
    Blocked {
        #[serde(default)]
        entry: String,
    },
    /// Not on the allow list.
    NotListed,
    /// A distribution package, trusted by the allow list's default.
    Distribution,
    /// A device exception (`app_control_allow`) covers it.
    Exception,
    /// No list stops it.
    Unrestricted,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// The list (in enforce mode) stops it.
    pub block: bool,
    pub reason: Reason,
}

impl Effective {
    /// Merges the held settings: strictest mode wins, entries are unioned, a block entry always
    /// beats an allow entry, user and admin messages follow the strictest setting.
    pub fn merge(
        desktop: &[DesktopSetting],
        android: &[AndroidSetting],
        now: DateTime<Utc>,
    ) -> Effective {
        let mut e = Effective {
            exceptions_allowed: true,
            trust_distribution_packages: true,
            after_training: Mode::Off,
            ..Effective::default()
        };
        let mut styles = BTreeSet::new();
        let mut durations = BTreeSet::new();
        let mut first = true;
        let mut seen_allow = BTreeSet::new();
        let mut seen_block = BTreeSet::new();
        type Common<'a> = (
            Mode,
            ListKind,
            &'a [Entry],
            &'a [Entry],
            &'a Training,
            &'a Notify,
            bool,
            &'a [u32],
        );
        let mut all: Vec<Common> = Vec::new();
        for s in desktop {
            all.push((
                s.mode,
                s.list_kind,
                &s.entries,
                &s.always_allow,
                &s.training,
                &s.notify,
                s.exceptions_allowed,
                &s.request_durations_minutes,
            ));
            e.trust_distribution_packages &= s.linux.trust_distribution_packages;
            e.fail_closed |= s.linux.fail_closed;
            e.remove_blocked_packages |= s.linux.remove_blocked_packages;
            e.ebpf_boot |= s.linux.ebpf_boot;
            e.uninstall_blocked |= s.windows.uninstall_blocked;
            if s.enforcement.windows != WindowsMechanism::Auto {
                e.windows = s.enforcement.windows;
            }
            if s.enforcement.linux != LinuxMechanism::Auto {
                e.linux = s.enforcement.linux;
            }
        }
        if !desktop.is_empty() {
            e.report_handling = crate::quiet::merge(desktop.iter().map(|s| &s.report_handling));
        }
        for s in android {
            all.push((
                s.mode,
                s.list_kind,
                &s.entries,
                &s.always_allow,
                &s.training,
                &s.notify,
                s.exceptions_allowed,
                &s.request_durations_minutes,
            ));
            if s.block_action != BlockAction::Suspend {
                e.block_action = s.block_action;
            }
            e.allow_install_sources |= s.allow_install_sources;
        }
        for (mode, kind, entries, always, training, notify, exceptions, durs) in all {
            let mode = effective_mode(mode, training, now);
            if mode == Mode::Train {
                let until = training.until();
                if until > e.training_until {
                    e.training_until = until;
                    e.after_training = training.then;
                }
            }
            if mode.rank() > e.mode.rank() {
                e.mode = mode;
            }
            if mode.rank() >= Mode::Train.rank() && kind == ListKind::Allow {
                e.allow_list = true;
            }
            if mode.rank() == 0 {
                // A setting that is off (or in a mode this agent doesn't know) contributes nothing.
                continue;
            }
            let always_allowed = always.iter().map(|en| (en, Action::Allow));
            for (en, action) in entries
                .iter()
                .map(|en| (en, en.action))
                .chain(always_allowed)
            {
                if en.rule.kind == RuleKind::Unknown {
                    continue;
                }
                match action {
                    Action::Block => {
                        if seen_block.insert((en.rule.clone(), en.id.clone())) {
                            e.block.push(en.clone());
                        }
                    }
                    Action::Allow => {
                        if seen_allow.insert((en.rule.clone(), en.id.clone())) {
                            e.allow.push(en.clone());
                        }
                    }
                    Action::Unknown => {}
                }
            }
            if first {
                e.notify = notify.clone();
                first = false;
            } else {
                e.notify.include_user &= notify.include_user;
                e.notify.admin_on_block |= notify.admin_on_block;
                e.notify.min_interval_minutes = e
                    .notify
                    .min_interval_minutes
                    .min(notify.min_interval_minutes);
                if e.notify.message.is_none() {
                    e.notify.message = notify.message.clone();
                }
            }
            styles.extend(
                notify
                    .user_style
                    .iter()
                    .copied()
                    .filter(|s| *s != UserStyle::Unknown),
            );
            e.exceptions_allowed &= exceptions;
            durations.extend(
                durs.iter()
                    .copied()
                    .filter(|d| *d > 0 && *d <= ALLOW_MAX_MINUTES),
            );
        }
        if !first {
            e.notify.user_style = styles.into_iter().collect();
        }
        e.request_durations_minutes = durations.into_iter().collect();
        e
    }

    /// The decision for one program, ignoring the mode (the caller enforces only in `Enforce`).
    pub fn decide(&self, p: &ProgramIdentity) -> Verdict {
        if p.system || p.mydm {
            return Verdict {
                block: false,
                reason: Reason::BuiltIn,
            };
        }
        if let Some(b) = self.block.iter().find(|en| en.rule.matches(p)) {
            return Verdict {
                block: true,
                reason: Reason::Blocked {
                    entry: b.id.clone(),
                },
            };
        }
        if let Some(a) = self.allow.iter().find(|en| en.rule.matches(p)) {
            return Verdict {
                block: false,
                reason: Reason::Allowed {
                    entry: a.id.clone(),
                },
            };
        }
        if !self.allow_list {
            return Verdict {
                block: false,
                reason: Reason::Unrestricted,
            };
        }
        if self.trust_distribution_packages && p.distribution && p.package_verified {
            return Verdict {
                block: false,
                reason: Reason::Distribution,
            };
        }
        Verdict {
            block: true,
            reason: Reason::NotListed,
        }
    }

    /// The entry that asks for a "used" notification for this program, if any.
    pub fn watched(&self, p: &ProgramIdentity) -> Option<&Entry> {
        self.allow
            .iter()
            .find(|en| en.notify_on_use && en.rule.matches(p))
    }
}

/// The mode a setting is in at `now`: a policy training run ends by itself.
pub fn effective_mode(mode: Mode, training: &Training, now: DateTime<Utc>) -> Mode {
    match (mode, training.until()) {
        (Mode::Train, Some(until)) if now >= until => match training.then {
            Mode::Audit => Mode::Audit,
            _ => Mode::Off,
        },
        (m, _) => m,
    }
}

// ---------------------------------------------------------------------------------------------
// Paths and versions
// ---------------------------------------------------------------------------------------------

fn eq_ci(a: &str, b: &str) -> bool {
    a.trim().eq_ignore_ascii_case(b.trim())
}

fn is_windows_absolute(p: &str) -> bool {
    let b = p.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/'))
        || p.starts_with("%")
}

/// `rule` is a file (exact), a folder ending in `/` or `\` (anything below it), or ends in `*`
/// (prefix). Windows paths compare case-insensitively with either slash.
pub fn path_matches(rule: &str, path: &str) -> bool {
    let windows = is_windows_absolute(rule) || is_windows_absolute(path);
    let norm = |s: &str| {
        if windows {
            s.replace('/', "\\").to_ascii_lowercase()
        } else {
            s.to_string()
        }
    };
    let (r, p) = (norm(rule), norm(path));
    if let Some(prefix) = r.strip_suffix('*') {
        return p.starts_with(prefix);
    }
    if r.ends_with('/') || r.ends_with('\\') {
        return p.starts_with(&r);
    }
    r == p
}

/// Parses `1.2.3`, `v10.0.19041.1`, `2:1.4-3ubuntu1` (epoch and suffixes ignored) into numbers.
pub fn parse_version(v: &str) -> Option<Vec<u64>> {
    let v = v.trim().trim_start_matches(['v', 'V']);
    let v = v.split_once(':').map(|(_, r)| r).unwrap_or(v);
    let mut out = Vec::new();
    for part in v.split(['.', '-', '+', '~', '_']) {
        let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            if out.is_empty() {
                return None;
            }
            break;
        }
        out.push(digits.parse().ok()?);
        if digits.len() != part.len() {
            break;
        }
    }
    (!out.is_empty()).then_some(out)
}

pub fn compare_versions(a: &str, b: &str) -> Ordering {
    match (parse_version(a), parse_version(b)) {
        (Some(x), Some(y)) => {
            let n = x.len().max(y.len());
            for i in 0..n {
                let (p, q) = (
                    x.get(i).copied().unwrap_or(0),
                    y.get(i).copied().unwrap_or(0),
                );
                match p.cmp(&q) {
                    Ordering::Equal => continue,
                    o => return o,
                }
            }
            Ordering::Equal
        }
        (Some(_), None) => Ordering::Greater,
        (None, Some(_)) => Ordering::Less,
        (None, None) => a.cmp(b),
    }
}

// ---------------------------------------------------------------------------------------------
// Device API wire types
// ---------------------------------------------------------------------------------------------

/// One program's runs on one day (`POST /device/v1/app-control/observations`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Observation {
    /// UTC day, `YYYY-MM-DD`.
    pub day: NaiveDate,
    pub program: ProgramIdentity,
    #[serde(default)]
    pub runs: u32,
    /// Runs the list blocked (enforce) or would have blocked (audit).
    #[serde(default)]
    pub blocked: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<DateTime<Utc>>,
    /// Installed but not seen running (Android without usage access, installed-app scans).
    #[serde(default, skip_serializing_if = "is_false")]
    pub installed_only: bool,
    /// A quiet group (`crate::quiet`): counts across its files and why it is reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiet: Option<crate::quiet::QuietInfo>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct ObservationBatch {
    #[serde(default = "one")]
    pub v: u32,
    pub observations: Vec<Observation>,
    /// What quiet reporting counted and did not report, per day and rule.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quiet_summary: Vec<crate::quiet::QuietSummary>,
}

fn one() -> u32 {
    1
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Blocked,
    WouldBlock,
    Used,
    #[serde(other)]
    Unknown,
}

impl EventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EventKind::Blocked => "blocked",
            EventKind::WouldBlock => "would_block",
            EventKind::Used => "used",
            EventKind::Unknown => "unknown",
        }
    }
}

/// One block, would-block or watched use (`POST /device/v1/app-control/events`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    /// Made by the device; the server ignores a repeated id.
    pub id: Uuid,
    pub at: DateTime<Utc>,
    pub kind: EventKind,
    pub program: ProgramIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<String>,
    pub reason: Reason,
    /// Repeats collapsed into this event.
    #[serde(default = "one")]
    pub count: u32,
    pub mode: Mode,
    /// Signed-in user (only when the policy's `notify.include_user` allows).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Enforcement mechanism that acted (`wdac`, `applocker`, `ebpf`, `fanotify`, `packages`,
    /// `dpc`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mechanism: Option<String>,
    /// The quiet group a block belongs to (one event per group and day).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiet: Option<crate::quiet::QuietInfo>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct EventBatch {
    #[serde(default = "one")]
    pub v: u32,
    pub events: Vec<Event>,
    /// A user's approval requests made on the device (`request_approval` on the local socket).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requests: Vec<DeviceRequest>,
}

/// An approval request a user made on the device.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceRequest {
    pub id: Uuid,
    pub at: DateTime<Utc>,
    pub program: ProgramIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub minutes: u32,
    /// The requesting account, from the local socket connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

/// The server's answer to an event batch: decisions on earlier requests.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct EventAnswer {
    #[serde(default)]
    pub accepted: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decisions: Vec<RequestDecision>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestState {
    Pending,
    Approved,
    Denied,
    Expired,
    #[serde(other)]
    Unknown,
}

impl RequestState {
    pub fn as_str(self) -> &'static str {
        match self {
            RequestState::Pending => "pending",
            RequestState::Approved => "approved",
            RequestState::Denied => "denied",
            RequestState::Expired => "expired",
            RequestState::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestDecision {
    pub id: Uuid,
    pub state: RequestState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// `app_control_train` params.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrainParams {
    /// 0 stops a running per-device training.
    pub duration_minutes: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// `app_control_allow` params: a device exception for one program.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AllowParams {
    #[serde(rename = "match")]
    pub rule: Rule,
    pub name: String,
    pub until: DateTime<Utc>,
    /// The request this answers, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<Uuid>,
}

/// `app_control_suspend` params: enforcement becomes audit for a while (0 ends it).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SuspendParams {
    pub minutes: u32,
}

/// Clamp of a per-device training duration (0 = stop).
pub fn clamp_train_minutes(m: u32) -> u32 {
    if m == 0 {
        0
    } else {
        m.clamp(TRAIN_MIN_MINUTES, TRAIN_MAX_MINUTES)
    }
}

// ---------------------------------------------------------------------------------------------
// Local socket: what the tray shows (`agent_local@1`, `Status::blocked`, `request_approval`)
// ---------------------------------------------------------------------------------------------

/// What became of a user's request, for the tray.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestStatus {
    pub state: RequestState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// One block as the tray shows it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlockedItem {
    pub id: String,
    pub at: DateTime<Utc>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// `blocked` (on a block list) or `not_listed` (not on the allow list).
    pub reason: String,
    #[serde(default = "one")]
    pub count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<RequestStatus>,
    /// `usb` for a USB device (contract §59.6); absent = a program.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// The USB device, for `kind` `usb`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<crate::usb_control::UsbDevice>,
}

/// The caller's recent blocks and how the policy wants users told about them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct BlockedList {
    #[serde(default)]
    pub items: Vec<BlockedItem>,
    #[serde(default)]
    pub styles: Vec<UserStyle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default)]
    pub can_request: bool,
    #[serde(default)]
    pub durations_minutes: Vec<u32>,
}

// ---------------------------------------------------------------------------------------------
// Suggestions and auto-approve rules (server side; pure, so tests stay simple)
// ---------------------------------------------------------------------------------------------

/// Flags that ask for a human look.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Flag {
    Unsigned,
    UserWritable,
    SingleDevice,
    RemoteAccess,
    BlockedElsewhere,
    /// Its name is in the catalog, but a device got it from somewhere else than the MDM, a
    /// repository or the store.
    InstalledElsewhere,
    #[serde(other)]
    Unknown,
}

/// Names that mark a remote-access tool (lower case substrings of product, package or file).
pub const REMOTE_ACCESS: &[&str] = &[
    "teamviewer",
    "anydesk",
    "rustdesk",
    "splashtop",
    "logmein",
    "screenconnect",
    "connectwise control",
    "remote utilities",
    "rutserv",
    "ultravnc",
    "tightvnc",
    "realvnc",
    "vncserver",
    "x11vnc",
    "chrome remote desktop",
    "remoting_host",
    "ammyy",
    "supremo",
    "dwservice",
    "dwagent",
    "meshagent",
    "netsupport",
    "radmin",
    "zoho assist",
    "parsec",
    "getscreen",
    "action1",
    "atera",
    "bomgar",
    "beyondtrust",
    "nomachine",
    "nxserver",
];

pub fn is_remote_access(p: &ProgramIdentity) -> bool {
    let hay = [&p.product, &p.package, &p.file_name, &p.publisher]
        .iter()
        .filter_map(|v| v.as_deref())
        .map(|s| s.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(" ");
    REMOTE_ACCESS.iter().any(|n| hay.contains(n))
}

/// Observations of one program across devices, as the server aggregates them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Seen {
    pub program: ProgramIdentity,
    pub device: Uuid,
    pub runs: u64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

/// One proposed list line.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Suggestion {
    pub key: String,
    pub name: String,
    #[serde(rename = "match")]
    pub rule: Rule,
    pub devices: usize,
    pub runs: u64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub flags: Vec<Flag>,
    /// A sample identity (for the picker and for linking to feeds).
    pub sample: ProgramIdentity,
    /// Paths seen (up to 5).
    pub paths: Vec<String>,
    /// How devices got it (empty: no device reported an origin).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub channels: Vec<InstallChannel>,
    /// Some device didn't report an origin (an older agent, or not known there).
    #[serde(default, skip_serializing_if = "is_false")]
    pub origin_missing: bool,
}

impl Suggestion {
    /// Some device got it outside the MDM, a repository and the store.
    pub fn installed_elsewhere(&self) -> bool {
        self.channels
            .iter()
            .any(|c| matches!(c, InstallChannel::Other | InstallChannel::Unknown))
    }
    /// Every device got it from the MDM: the catalog app's own origin entry covers it.
    pub fn only_from_mdm(&self) -> bool {
        !self.origin_missing && self.channels == [InstallChannel::Mdm]
    }
}

/// Groups what training saw into the fewest, strongest rules. Built-in programs are left out.
pub fn suggest(seen: &[Seen]) -> Vec<Suggestion> {
    struct Acc {
        rule: Rule,
        name: String,
        devices: BTreeSet<Uuid>,
        runs: u64,
        first: DateTime<Utc>,
        last: DateTime<Utc>,
        flags: BTreeSet<Flag>,
        sample: ProgramIdentity,
        paths: BTreeSet<String>,
        channels: BTreeSet<InstallChannel>,
        origin_missing: bool,
    }
    let mut groups: BTreeMap<String, Acc> = BTreeMap::new();
    for s in seen {
        let p = &s.program;
        if p.system || p.mydm {
            continue;
        }
        let Some(rule) = p.strongest_rule() else {
            continue;
        };
        let key = p.group_key();
        let acc = groups.entry(key).or_insert_with(|| Acc {
            rule,
            name: p.display_name(),
            devices: BTreeSet::new(),
            runs: 0,
            first: s.first_seen,
            last: s.last_seen,
            flags: BTreeSet::new(),
            sample: p.clone(),
            paths: BTreeSet::new(),
            channels: BTreeSet::new(),
            origin_missing: false,
        });
        match &p.origin {
            Some(o) => {
                acc.channels.insert(o.channel);
            }
            None => acc.origin_missing = true,
        }
        acc.devices.insert(s.device);
        acc.runs += s.runs;
        acc.first = acc.first.min(s.first_seen);
        acc.last = acc.last.max(s.last_seen);
        if !p.signed
            && !p.package_verified
            && p.signing_cert_sha256.is_none()
            && p.package_family.is_none()
        {
            acc.flags.insert(Flag::Unsigned);
        }
        if p.user_writable {
            acc.flags.insert(Flag::UserWritable);
        }
        if is_remote_access(p) {
            acc.flags.insert(Flag::RemoteAccess);
        }
        if let Some(path) = &p.path {
            if acc.paths.len() < 5 {
                acc.paths.insert(path.clone());
            }
        }
    }
    let mut out: Vec<Suggestion> = groups
        .into_iter()
        .map(|(key, mut a)| {
            if a.devices.len() == 1 {
                a.flags.insert(Flag::SingleDevice);
            }
            Suggestion {
                key,
                name: a.name,
                rule: a.rule,
                devices: a.devices.len(),
                runs: a.runs,
                first_seen: a.first,
                last_seen: a.last,
                flags: a.flags.into_iter().collect(),
                sample: a.sample,
                paths: a.paths.into_iter().collect(),
                channels: a.channels.into_iter().collect(),
                origin_missing: a.origin_missing,
            }
        })
        .collect();
    out.sort_by(|a, b| {
        b.devices
            .cmp(&a.devices)
            .then(b.runs.cmp(&a.runs))
            .then(a.name.cmp(&b.name))
    });
    out
}

/// Auto-approve rule of a list (PLAN.md, "Approving apps").
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum AutoRule {
    /// Apps of the MDM's catalog and tracked feed packages. Each gets an entry when it is added
    /// (`mdm_api::app_approve`); beyond that, a program seen with a catalog app's name is approved
    /// unless a device reports that it was installed some other way.
    Catalog,
    /// Signed by one of these publishers (optionally only these products).
    Publisher {
        publishers: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        products: Vec<String>,
    },
    /// Linux packages from repositories signed by these keys.
    Repository { keys: Vec<String> },
    /// Android apps signed by these certificates, or (`installed_by_agent`) installed by the
    /// agent whatever their certificate.
    AndroidSigner {
        #[serde(default)]
        certificates: Vec<String>,
        #[serde(default, skip_serializing_if = "is_false")]
        installed_by_agent: bool,
    },
    /// Seen on at least `min_devices` devices (or `min_percent` of the training devices) for at
    /// least `min_days`, signed or packaged, without warning flags.
    Spread {
        #[serde(default)]
        min_devices: usize,
        #[serde(default)]
        min_percent: u32,
        #[serde(default)]
        min_days: u32,
    },
    /// New versions of the list's catalog apps, from the install traces of devices
    /// (`mdm_api::trace_learning`): at least `min_devices` devices report the same programs,
    /// `min_percent` of those with the version agree, and the first report is `min_days` old.
    /// `platform_percent` instead of `min_devices`: that share of all devices of the platform.
    /// `update_policies`: the server publishes the list and signs the policies that use it.
    Trace {
        #[serde(default = "trace_devices")]
        min_devices: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        platform_percent: Option<u32>,
        #[serde(default = "trace_percent")]
        min_percent: u32,
        #[serde(default = "trace_days")]
        min_days: u32,
        /// Also approve a file, however few devices have it, this many days after the first
        /// report, once a malware scan after that is clean and none ever warned about it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scan_days: Option<u32>,
        /// The server installs the list's tracked apps on this device group by itself. One such
        /// install is enough to learn the files that came with it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        train_group: Option<uuid::Uuid>,
        #[serde(default, skip_serializing_if = "is_false")]
        update_policies: bool,
    },
    /// Apps that update themselves: what is signed like the programs their install brought stays
    /// allowed in every version. The server keeps the entries ([`self_update_rule`]) while the rule
    /// is there.
    SelfUpdate {
        /// Catalog apps on the list; empty = everything on it.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        apps: Vec<Uuid>,
    },
    #[serde(other)]
    Unknown,
}

/// Windows: the entry that keeps an app allowed when it updates itself, from the signer and product
/// name of one of its programs. `None` where the product names no app: none, or a part of Windows
/// that many programs bring along.
pub fn self_update_rule(app_id: Uuid, publisher: &str, product: &str) -> Option<Rule> {
    let (publisher, product) = (publisher.trim(), product.trim());
    let low = product.to_lowercase();
    if publisher.is_empty()
        || product.is_empty()
        || (low.contains("windows") && low.contains("operating system"))
    {
        return None;
    }
    Some(Rule {
        app_id: Some(app_id),
        self_update: true,
        ..Rule::publisher(publisher, Some(product))
    })
}

fn trace_devices() -> u32 {
    5
}
fn trace_percent() -> u32 {
    80
}
fn trace_days() -> u32 {
    3
}

impl AutoRule {
    pub fn name(&self) -> &'static str {
        match self {
            AutoRule::Catalog => "catalog",
            AutoRule::Publisher { .. } => "publisher",
            AutoRule::Repository { .. } => "repository",
            AutoRule::AndroidSigner { .. } => "android_signer",
            AutoRule::Spread { .. } => "spread",
            AutoRule::Trace { .. } => "trace",
            AutoRule::SelfUpdate { .. } => "self_update",
            AutoRule::Unknown => "unknown",
        }
    }
}

/// Facts the server knows about a suggestion beyond the device data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ApproveContext {
    /// The app is in the MDM's catalog or a tracked feed package.
    pub in_catalog: bool,
    /// Devices that trained (for `min_percent`).
    pub training_devices: usize,
    /// A block entry of any list matches it.
    pub blocked_elsewhere: bool,
}

/// The first auto-approve rule that approves this suggestion, if any. Never approves unsigned
/// programs, remote-access tools or anything a block list names.
pub fn auto_approve<'a>(
    rules: &'a [AutoRule],
    s: &Suggestion,
    ctx: ApproveContext,
) -> Option<&'a AutoRule> {
    if ctx.blocked_elsewhere
        || s.flags.contains(&Flag::Unsigned)
        || s.flags.contains(&Flag::RemoteAccess)
    {
        return None;
    }
    let p = &s.sample;
    rules.iter().find(|r| match r {
        AutoRule::Catalog => ctx.in_catalog && !s.installed_elsewhere() && !s.only_from_mdm(),
        AutoRule::Publisher {
            publishers,
            products,
        } => {
            p.signed
                && p.publisher
                    .as_deref()
                    .is_some_and(|x| publishers.iter().any(|w| eq_ci(w, x)))
                && (products.is_empty()
                    || p.product
                        .as_deref()
                        .is_some_and(|x| products.iter().any(|w| eq_ci(w, x))))
        }
        AutoRule::Repository { keys } => {
            p.package_verified
                && p.repo_key
                    .as_deref()
                    .is_some_and(|x| keys.iter().any(|k| eq_ci(k, x)))
        }
        AutoRule::AndroidSigner {
            certificates,
            installed_by_agent,
        } => p.signing_cert_sha256.as_deref().is_some_and(|x| {
            certificates.iter().any(|c| c.eq_ignore_ascii_case(x))
                || (*installed_by_agent && s.only_from_mdm())
        }),
        AutoRule::Spread {
            min_devices,
            min_percent,
            min_days,
        } => {
            if s.flags.contains(&Flag::UserWritable) {
                return false;
            }
            let enough_devices = s.devices >= (*min_devices).max(1)
                && (*min_percent == 0
                    || ctx.training_devices == 0
                    || s.devices * 100 >= ctx.training_devices * *min_percent as usize);
            let days = (s.last_seen - s.first_seen).num_days();
            enough_devices && days >= *min_days as i64
        }
        // Learnt from traces, or kept as entries, not from what programs were seen running.
        AutoRule::Trace { .. } | AutoRule::SelfUpdate { .. } | AutoRule::Unknown => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn t(d: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, d, 8, 0, 0).unwrap()
    }

    fn firefox() -> ProgramIdentity {
        ProgramIdentity {
            path: Some(r"C:\Program Files\Mozilla Firefox\firefox.exe".into()),
            sha256: Some("a".repeat(64)),
            file_name: Some("firefox.exe".into()),
            signed: true,
            publisher: Some("Mozilla Corporation".into()),
            product: Some("Firefox".into()),
            version: Some("133.0.3".into()),
            ..Default::default()
        }
    }

    fn entry(id: &str, action: Action, rule: Rule) -> Entry {
        Entry {
            id: id.into(),
            name: id.into(),
            action,
            rule,
            app_key: None,
            notify_on_use: false,
            notify_on_block: true,
        }
    }

    #[test]
    fn an_app_that_updates_itself_stays_allowed_by_signer_and_product() {
        let app = Uuid::from_u128(7);
        let r = self_update_rule(app, "Mozilla Corporation", " Firefox ").unwrap();
        r.validate(true).unwrap();
        assert!(r.validate(false).is_err(), "never to block");
        let mut p = firefox();
        p.version = Some("999.0".into());
        p.sha256 = Some("b".repeat(64));
        assert!(r.matches(&p), "a new version, however it got there");
        p.product = Some("Thunderbird".into());
        assert!(!r.matches(&p));
        p.product = Some("Firefox".into());
        p.signed = false;
        assert!(!r.matches(&p));
        let shared = "Microsoft\u{ae} Windows\u{ae} Operating System";
        assert_eq!(self_update_rule(app, "Microsoft Corporation", shared), None);
        assert_eq!(self_update_rule(app, "Microsoft Corporation", ""), None);
        // Agents and servers without the field read and write the same rule.
        let v = serde_json::to_value(Rule::publisher("A", None)).unwrap();
        assert!(v.get("self_update").is_none());
    }

    #[test]
    fn publisher_rules_match_signer_product_and_version() {
        let p = firefox();
        assert!(Rule::publisher("mozilla corporation", Some("FIREFOX")).matches(&p));
        assert!(Rule::publisher("Mozilla Corporation", None).matches(&p));
        assert!(!Rule::publisher("Mozilla Corporation", Some("Thunderbird")).matches(&p));
        let mut r = Rule::publisher("Mozilla Corporation", Some("Firefox"));
        r.min_version = Some("134".into());
        assert!(!r.matches(&p));
        r.min_version = Some("133.0".into());
        assert!(r.matches(&p));
        let mut unsigned = p.clone();
        unsigned.signed = false;
        assert!(
            !Rule::publisher("Mozilla Corporation", None).matches(&unsigned),
            "a signer name alone is not proof"
        );
    }

    #[test]
    fn origin_rules_match_only_what_the_mdm_installed_for_that_app() {
        let app = Uuid::from_u128(7);
        let from = |channel, app_id| ProgramIdentity {
            origin: Some(Origin { channel, app_id }),
            ..firefox()
        };
        let r = Rule::origin(app);
        assert!(r.matches(&from(InstallChannel::Mdm, Some(app))));
        assert!(!r.matches(&from(InstallChannel::Mdm, Some(Uuid::from_u128(8)))));
        assert!(!r.matches(&from(InstallChannel::Mdm, None)));
        assert!(!r.matches(&from(InstallChannel::Other, Some(app))));
        assert!(!r.matches(&firefox()), "no origin reported");
        assert!(r.validate(true).is_ok());
        assert!(r.validate(false).is_err(), "never a block rule");
        let mut no_app = r.clone();
        no_app.app_id = None;
        assert!(no_app.validate(true).is_err());

        let play = Rule::store_app(app, "com.example");
        assert!(play.validate(true).is_ok());
        let mut p = from(InstallChannel::Store, None);
        p.package = Some("com.example".into());
        assert!(play.matches(&p));
        p.package = Some("com.other".into());
        assert!(!play.matches(&p));
        let mut any = play.clone();
        any.package = None;
        assert!(any.validate(true).is_err(), "not the whole store");
        assert!(!any.matches(&p));
        // An older agent reads the kind as unknown and the merge skips the entry.
        let old: RuleKind = serde_json::from_str("\"some_later_kind\"").unwrap();
        assert_eq!(old, RuleKind::Unknown);
    }

    #[test]
    fn the_catalog_rule_looks_at_where_a_program_came_from() {
        let seen = |n: u128, channel: Option<InstallChannel>| Seen {
            program: ProgramIdentity {
                origin: channel.map(|channel| Origin {
                    channel,
                    app_id: None,
                }),
                ..firefox()
            },
            device: Uuid::from_u128(n),
            runs: 1,
            first_seen: t(1),
            last_seen: t(2),
        };
        let approves = |seen: &[Seen]| {
            let s = suggest(seen);
            assert_eq!(s.len(), 1, "one program whatever its origin");
            auto_approve(
                &[AutoRule::Catalog],
                &s[0],
                ApproveContext {
                    in_catalog: true,
                    ..Default::default()
                },
            )
            .is_some()
        };
        assert!(approves(&[seen(1, None)]), "older agents: by name");
        assert!(approves(&[seen(1, Some(InstallChannel::Repository))]));
        assert!(!approves(&[seen(1, Some(InstallChannel::Other))]));
        assert!(!approves(&[
            seen(1, None),
            seen(2, Some(InstallChannel::Other))
        ]));
        assert!(
            !approves(&[seen(1, Some(InstallChannel::Mdm))]),
            "the app's origin entry covers it: no wider signer rule"
        );
    }

    #[test]
    fn package_rules_need_a_verified_file() {
        let mut p = ProgramIdentity {
            package: Some("htop".into()),
            package_version: Some("3.3.0-4".into()),
            ..Default::default()
        };
        assert!(!Rule::package("htop", None).matches(&p));
        p.package_verified = true;
        p.repo_key = Some("ABCD".into());
        assert!(Rule::package("htop", None).matches(&p));
        assert!(Rule::package("htop", Some("abcd")).matches(&p));
        assert!(!Rule::package("htop", Some("ffff")).matches(&p));
    }

    #[test]
    fn paths_compare_like_the_os() {
        assert!(path_matches(r"C:\Tools\", r"c:/tools/x.exe"));
        assert!(path_matches(r"C:\Tools\x.exe", r"C:\TOOLS\X.EXE"));
        assert!(!path_matches("/opt/tools/", "/opt/Tools/x"));
        assert!(path_matches("/opt/tools/bin*", "/opt/tools/bin2/x"));
        assert!(Rule::path("/opt/x/../y").validate(true).is_err());
        assert!(Rule::path("relative").validate(true).is_err());
    }

    #[test]
    fn android_allow_entries_need_a_certificate() {
        let mut r = Rule::android("com.example", &"b".repeat(64));
        assert!(r.validate(true).is_ok());
        r.signing_cert_sha256 = None;
        assert!(r.validate(true).is_err());
        assert!(
            r.validate(false).is_ok(),
            "a block entry may name a package alone"
        );
    }

    #[test]
    fn versions_compare_numerically() {
        assert_eq!(compare_versions("10.0.2", "10.0.10"), Ordering::Less);
        assert_eq!(compare_versions("2:1.4-3ubuntu1", "1.4-3"), Ordering::Equal);
        assert_eq!(compare_versions("v1.2", "1.2.0"), Ordering::Equal);
        assert!(parse_version("abc").is_none());
    }

    #[test]
    fn block_wins_over_allow_and_built_ins_always_run() {
        let allow = DesktopSetting {
            mode: Mode::Enforce,
            list_kind: ListKind::Allow,
            entries: vec![entry(
                "ff",
                Action::Allow,
                Rule::publisher("Mozilla Corporation", None),
            )],
            ..Default::default()
        };
        let block = DesktopSetting {
            mode: Mode::Audit,
            list_kind: ListKind::Block,
            entries: vec![entry("ff-old", Action::Block, Rule::hash(&"a".repeat(64)))],
            ..Default::default()
        };
        let e = Effective::merge(&[allow, block], &[], t(2));
        assert_eq!(e.mode, Mode::Enforce);
        assert!(e.allow_list);
        assert_eq!(
            e.decide(&firefox()),
            Verdict {
                block: true,
                reason: Reason::Blocked {
                    entry: "ff-old".into()
                }
            }
        );
        let mut other = firefox();
        other.sha256 = Some("c".repeat(64));
        assert!(!e.decide(&other).block);
        let unknown = ProgramIdentity {
            path: Some("/tmp/x".into()),
            user_writable: true,
            ..Default::default()
        };
        assert_eq!(e.decide(&unknown).reason, Reason::NotListed);
        let sys = ProgramIdentity {
            system: true,
            ..unknown.clone()
        };
        assert_eq!(e.decide(&sys).reason, Reason::BuiltIn);
        let agent = ProgramIdentity {
            mydm: true,
            ..unknown
        };
        assert!(!e.decide(&agent).block);
    }

    #[test]
    fn block_lists_leave_everything_else_alone_and_distribution_packages_pass_allow_lists() {
        let block = DesktopSetting {
            mode: Mode::Enforce,
            list_kind: ListKind::Block,
            entries: vec![entry(
                "tv",
                Action::Block,
                Rule::package("teamviewer", None),
            )],
            ..Default::default()
        };
        let e = Effective::merge(&[block], &[], t(2));
        assert!(!e.allow_list);
        let vim = ProgramIdentity {
            package: Some("vim".into()),
            package_verified: true,
            distribution: true,
            ..Default::default()
        };
        assert_eq!(e.decide(&vim).reason, Reason::Unrestricted);
        let allow = DesktopSetting {
            mode: Mode::Enforce,
            list_kind: ListKind::Allow,
            ..Default::default()
        };
        let e = Effective::merge(std::slice::from_ref(&allow), &[], t(2));
        assert_eq!(e.decide(&vim).reason, Reason::Distribution);
        let mut strict = allow;
        strict.linux.trust_distribution_packages = false;
        let e = Effective::merge(&[strict], &[], t(2));
        assert_eq!(e.decide(&vim).reason, Reason::NotListed);
    }

    #[test]
    fn policy_training_ends_by_itself() {
        let mut s = DesktopSetting {
            mode: Mode::Train,
            list_kind: ListKind::Allow,
            ..Default::default()
        };
        s.training = Training {
            duration_days: 14,
            then: Mode::Audit,
            started_at: Some(t(1)),
        };
        let e = Effective::merge(std::slice::from_ref(&s), &[], t(10));
        assert_eq!(e.mode, Mode::Train);
        assert_eq!(e.training_until, Some(t(15)));
        let later = t(15) + Duration::hours(1);
        assert_eq!(
            Effective::merge(std::slice::from_ref(&s), &[], later).mode,
            Mode::Audit
        );
        s.training.then = Mode::Off;
        assert_eq!(Effective::merge(&[s], &[], later).mode, Mode::Off);
    }

    #[test]
    fn notify_merge_unions_styles_and_keeps_the_strictest_privacy() {
        let mut a = DesktopSetting {
            mode: Mode::Enforce,
            ..Default::default()
        };
        a.notify.user_style = vec![UserStyle::Dialog];
        a.notify.include_user = false;
        let mut b = DesktopSetting {
            mode: Mode::Audit,
            ..Default::default()
        };
        b.notify.min_interval_minutes = 3;
        b.exceptions_allowed = false;
        let e = Effective::merge(&[a, b], &[], t(2));
        assert_eq!(
            e.notify.user_style,
            vec![UserStyle::Notification, UserStyle::Dialog, UserStyle::Tray]
        );
        assert!(!e.notify.include_user);
        assert_eq!(e.notify.min_interval_minutes, 3);
        assert!(!e.exceptions_allowed);
    }

    #[test]
    fn unknown_values_never_enforce() {
        let s: DesktopSetting = serde_json::from_value(serde_json::json!({
            "mode": "lockdown", "list_kind": "allow", "future_field": 1,
            "entries": [{"id": "x", "name": "x", "action": "quarantine", "match": {"kind": "fingerprint"}}]
        }))
        .unwrap();
        assert_eq!(s.mode, Mode::Unknown);
        let e = Effective::merge(&[s], &[], t(2));
        assert_eq!(e.mode, Mode::Off);
        assert!(!e.allow_list);
        assert!(e.allow.is_empty() && e.block.is_empty());
    }

    #[test]
    fn block_entries_for_the_system_or_the_agent_are_refused() {
        assert!(refuse_block_rule(&Rule::publisher("Microsoft Windows", None)).is_some());
        assert!(
            refuse_block_rule(&Rule::publisher("Microsoft Corporation", Some("Teams"))).is_none()
        );
        assert!(refuse_block_rule(&Rule::package("systemd", None)).is_some());
        assert!(refuse_block_rule(&Rule::package("mdm-agent-desktop", None)).is_some());
        assert!(refuse_block_rule(&Rule::package("mydm-agent", None)).is_some());
        assert!(refuse_block_rule(&Rule::package("teamviewer", None)).is_none());
        assert!(
            refuse_block_rule(&Rule::android("com.android.systemui", &"a".repeat(64))).is_some()
        );
        assert!(refuse_block_rule(&Rule::path(r"C:\Windows\")).is_some());
        assert!(refuse_block_rule(&Rule::path("/usr/bin/")).is_some());
        assert!(refuse_block_rule(&Rule::path("/usr/")).is_some());
        assert!(refuse_block_rule(&Rule::path("/opt/games/")).is_none());
    }

    #[test]
    fn suggestions_group_by_the_strongest_rule_and_flag_what_needs_a_look() {
        let d1 = Uuid::from_u128(1);
        let d2 = Uuid::from_u128(2);
        let mut ff2 = firefox();
        ff2.sha256 = Some("d".repeat(64));
        ff2.version = Some("134.0".into());
        let tool = ProgramIdentity {
            path: Some(r"C:\Users\a\Downloads\tool.exe".into()),
            sha256: Some("e".repeat(64)),
            user_writable: true,
            ..Default::default()
        };
        let tv = ProgramIdentity {
            signed: true,
            publisher: Some("TeamViewer Germany GmbH".into()),
            product: Some("TeamViewer".into()),
            ..Default::default()
        };
        let sys = ProgramIdentity {
            system: true,
            sha256: Some("f".repeat(64)),
            ..Default::default()
        };
        let seen = vec![
            Seen {
                program: firefox(),
                device: d1,
                runs: 5,
                first_seen: t(1),
                last_seen: t(3),
            },
            Seen {
                program: ff2,
                device: d2,
                runs: 2,
                first_seen: t(2),
                last_seen: t(9),
            },
            Seen {
                program: tool,
                device: d1,
                runs: 1,
                first_seen: t(4),
                last_seen: t(4),
            },
            Seen {
                program: tv,
                device: d2,
                runs: 1,
                first_seen: t(4),
                last_seen: t(4),
            },
            Seen {
                program: sys,
                device: d2,
                runs: 100,
                first_seen: t(1),
                last_seen: t(9),
            },
        ];
        let s = suggest(&seen);
        assert_eq!(s.len(), 3, "{s:#?}");
        assert_eq!(s[0].name, "Firefox");
        assert_eq!(s[0].devices, 2);
        assert_eq!(s[0].runs, 7);
        assert_eq!(
            s[0].rule,
            Rule::publisher("Mozilla Corporation", Some("Firefox"))
        );
        assert!(s[0].flags.is_empty());
        let tool = s.iter().find(|x| x.name == "tool.exe").unwrap();
        assert_eq!(tool.rule.kind, RuleKind::Hash);
        assert_eq!(
            tool.flags,
            vec![Flag::Unsigned, Flag::UserWritable, Flag::SingleDevice]
        );
        let tv = s.iter().find(|x| x.name == "TeamViewer").unwrap();
        assert!(tv.flags.contains(&Flag::RemoteAccess));

        let rules = vec![
            AutoRule::Publisher {
                publishers: vec![
                    "mozilla corporation".into(),
                    "TeamViewer Germany GmbH".into(),
                ],
                products: vec![],
            },
            AutoRule::Spread {
                min_devices: 1,
                min_percent: 0,
                min_days: 0,
            },
        ];
        let ctx = ApproveContext {
            training_devices: 2,
            ..Default::default()
        };
        assert_eq!(
            auto_approve(&rules, &s[0], ctx).map(AutoRule::name),
            Some("publisher")
        );
        assert!(
            auto_approve(&rules, tv, ctx).is_none(),
            "remote-access tools never auto-approve"
        );
        assert!(
            auto_approve(&rules, tool, ctx).is_none(),
            "unsigned never auto-approves"
        );
        let blocked = ApproveContext {
            blocked_elsewhere: true,
            ..ctx
        };
        assert!(auto_approve(&rules, &s[0], blocked).is_none());
        let catalog = [AutoRule::Catalog];
        assert!(auto_approve(&catalog, &s[0], ctx).is_none());
        assert!(auto_approve(
            &catalog,
            &s[0],
            ApproveContext {
                in_catalog: true,
                ..ctx
            }
        )
        .is_some());
        let spread = [AutoRule::Spread {
            min_devices: 2,
            min_percent: 100,
            min_days: 7,
        }];
        assert!(auto_approve(&spread, &s[0], ctx).is_some());
        let spread = [AutoRule::Spread {
            min_devices: 2,
            min_percent: 100,
            min_days: 9,
        }];
        assert!(auto_approve(&spread, &s[0], ctx).is_none());
    }

    #[test]
    fn wire_types_round_trip_and_ignore_unknown_fields() {
        let ev: Event = serde_json::from_value(serde_json::json!({
            "id": Uuid::from_u128(9), "at": t(2), "kind": "blocked", "program": {"file_name": "x.exe", "new": 1},
            "reason": {"kind": "not_listed"}, "mode": "enforce", "extra": true
        }))
        .unwrap();
        assert_eq!(ev.count, 1);
        assert_eq!(ev.reason, Reason::NotListed);
        let ev: Event = serde_json::from_value(serde_json::json!({
            "id": Uuid::from_u128(9), "at": t(2), "kind": "teleported", "program": {},
            "reason": {"kind": "magic"}, "mode": "x"
        }))
        .unwrap();
        assert_eq!(
            (ev.kind, ev.reason, ev.mode),
            (EventKind::Unknown, Reason::Unknown, Mode::Unknown)
        );
        assert_eq!(clamp_train_minutes(5), TRAIN_MIN_MINUTES);
        assert_eq!(clamp_train_minutes(0), 0);
        assert_eq!(clamp_train_minutes(u32::MAX), TRAIN_MAX_MINUTES);
    }
}
