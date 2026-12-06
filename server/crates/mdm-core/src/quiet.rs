// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Quiet reporting (PLAN.md, "Quiet reporting: special handling for noisy apps"): programs that
//! change all the time in harmless ways (developer builds, self-updating per-user apps, helpers an
//! installer unpacks, package-manager tools) are grouped on the device and reported only when it
//! matters, so they don't flood the MDM with one "new program" per build or update.
//!
//! Shared by the agent (classifies each run, keeps the groups, decides what to send) and the
//! server (validates admin rules, stores the groups). Pure logic: the agent supplies what it reads
//! from the system through [`Context`] and the `exists` callback.
//!
//! The guard rails ([`guard`]) come first and no rule can turn them off: elevated runs, other
//! accounts, programs started at boot, as a service or as a task, and files from Downloads,
//! removable media or network shares are never quieted, and an unsigned program run from a
//! temporary folder is never quieted either. Quieting changes only what is reported, never what
//! is blocked.

use crate::app_control::ProgramIdentity;
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};

/// Report after this many days of continued use, unless a rule says otherwise.
pub const DEFAULT_REPORT_AFTER_DAYS: u32 = 3;
/// Groups reported per device per day; the rest only count in the summary.
pub const DEFAULT_MAX_GROUPS_PER_DAY: u32 = 50;
/// Admin rules per policy.
pub const MAX_RULES: usize = 50;

fn yes() -> bool {
    true
}
fn default_after() -> u32 {
    DEFAULT_REPORT_AFTER_DAYS
}
fn default_cap() -> u32 {
    DEFAULT_MAX_GROUPS_PER_DAY
}

/// The built-in kinds of noisy program.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Preset {
    DeveloperBuilds,
    SelfUpdatingApps,
    Installers,
    PackageManagerTools,
    InventoryChurn,
    #[serde(other)]
    Unknown,
}

impl Preset {
    pub fn as_str(self) -> &'static str {
        match self {
            Preset::DeveloperBuilds => "developer_builds",
            Preset::SelfUpdatingApps => "self_updating_apps",
            Preset::Installers => "installers",
            Preset::PackageManagerTools => "package_manager_tools",
            Preset::InventoryChurn => "inventory_churn",
            Preset::Unknown => "unknown",
        }
    }
}

/// Which presets are on (all by default: they only reduce what is sent).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Presets {
    #[serde(default = "yes")]
    pub developer_builds: bool,
    #[serde(default = "yes")]
    pub self_updating_apps: bool,
    #[serde(default = "yes")]
    pub installers: bool,
    #[serde(default = "yes")]
    pub package_manager_tools: bool,
    #[serde(default = "yes")]
    pub inventory_churn: bool,
}

impl Default for Presets {
    fn default() -> Self {
        Presets {
            developer_builds: true,
            self_updating_apps: true,
            installers: true,
            package_manager_tools: true,
            inventory_churn: true,
        }
    }
}

impl Presets {
    pub fn on(&self, p: Preset) -> bool {
        match p {
            Preset::DeveloperBuilds => self.developer_builds,
            Preset::SelfUpdatingApps => self.self_updating_apps,
            Preset::Installers => self.installers,
            Preset::PackageManagerTools => self.package_manager_tools,
            Preset::InventoryChurn => self.inventory_churn,
            Preset::Unknown => false,
        }
    }
}

/// How the programs a rule covers are grouped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupBy {
    /// Project folder + output file name (a trailing build hash dropped).
    ProjectFile,
    /// The path with its `{version}` and `{random}` parts dropped.
    FolderWithoutVersion,
    /// Signer and product.
    SignerProduct,
    /// File name (per user).
    FileName,
    /// Linux package name.
    Package,
    #[serde(other)]
    Unknown,
}

/// What an admin rule covers. Every given condition must hold.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleMatch {
    /// Path patterns (any may match): `/`-separated, case-insensitive on Windows, with the tokens
    /// `{profile}` (the user's profile or home), `{project}` (a folder holding a project marker),
    /// `{version}` (a segment of digits and dots, optionally with a prefix like `app-`),
    /// `{random}` (any one segment), `*` within a segment and `**` for any depth.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// Project markers for `{project}` (default the developer-builds list).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub markers: Vec<String>,
    /// The program's signer must contain this (case-insensitive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// File name pattern (`*` wildcards).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    /// Only programs that are not signed (and not a verified package file).
    #[serde(default)]
    pub unsigned_only: bool,
}

/// An admin's report-handling rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportRule {
    /// Shown in reports and the console (`a-z0-9_-`, at most 40).
    pub id: String,
    #[serde(rename = "match")]
    pub matcher: RuleMatch,
    pub group_by: GroupBy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_after_days: Option<u32>,
    /// Count only; report nothing but the daily summary (the guard rails still report).
    #[serde(default)]
    pub summary_only: bool,
}

/// Whether developer builds may run under an allow list (`dev_builds.allow`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DevBuildsAllow {
    /// Blocked like any unknown program (default).
    #[default]
    Never,
    /// Allowed, reported as `would_block` once per group per day.
    Audit,
    Allow,
    #[serde(other)]
    Unknown,
}

/// The `report_handling` object of `desktop.app_control@1` (all optional; absent = presets on).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportHandling {
    /// Off = report every program as before.
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub presets: Presets,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<ReportRule>,
    #[serde(default = "default_after")]
    pub report_after_days: u32,
    #[serde(default = "default_cap")]
    pub max_groups_per_day: u32,
    /// Developer builds under an allow list.
    #[serde(default)]
    pub dev_builds_allow: DevBuildsAllow,
}

impl Default for ReportHandling {
    fn default() -> Self {
        ReportHandling {
            enabled: true,
            presets: Presets::default(),
            rules: vec![],
            report_after_days: DEFAULT_REPORT_AFTER_DAYS,
            max_groups_per_day: DEFAULT_MAX_GROUPS_PER_DAY,
            dev_builds_allow: DevBuildsAllow::Never,
        }
    }
}

/// Project markers of the developer-builds preset (file or folder names; `*.ext` matches any
/// file with that extension).
pub const PROJECT_MARKERS: &[&str] = &[
    ".git",
    "Cargo.toml",
    "*.sln",
    "*.csproj",
    "package.json",
    "CMakeLists.txt",
    "go.mod",
    "pom.xml",
    "build.gradle",
    "meson.build",
    "Makefile",
];

/// Output folders of the developer-builds preset, relative to the project (lower case, `/`).
const OUTPUT_FOLDERS: &[&str] = &[
    "target/debug",
    "target/release",
    "target/*/debug",
    "target/*/release",
    "bin/debug",
    "bin/release",
    "obj",
    "build",
    "out",
    "dist",
    "cmake-build-*",
    "x64/debug",
    "x64/release",
];

/// Folders of the package-manager-tools preset, relative to the profile.
const TOOL_FOLDERS: &[&str] = &[
    ".local/bin",
    ".cargo/bin",
    "go/bin",
    ".dotnet/tools",
    "appdata/roaming/npm",
];

/// Where the file is, as the agent judges it (Downloads, temporary folders, removable media and
/// network shares are never quieted, except a signed installer's temporary helpers).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Location {
    #[default]
    Normal,
    Downloads,
    Temp,
    Removable,
    Network,
}

/// How the program was started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum StartedAs {
    #[default]
    Interactive,
    Service,
    Boot,
    Task,
}

/// What the agent knows about one run.
#[derive(Debug, Clone)]
pub struct Context<'a> {
    pub path: &'a str,
    pub windows: bool,
    pub identity: &'a ProgramIdentity,
    /// The running user's profile or home folder.
    pub profile: Option<&'a str>,
    pub location: Location,
    pub elevated: bool,
    /// Run by another account than the one that owns the file (or its profile).
    pub other_account: bool,
    pub started_as: StartedAs,
    /// The parent process (installers' helpers).
    pub parent: Option<&'a ProgramIdentity>,
}

/// Why a run is reported in full: a guard rail, or no rule covers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Guard {
    Elevated,
    OtherAccount,
    StartedAtBoot,
    Service,
    ScheduledTask,
    Downloads,
    RemovableMedia,
    NetworkShare,
    UnsignedInTemp,
    #[serde(other)]
    Unknown,
}

/// The guard rail that keeps this run from being quieted, if any.
pub fn guard(cx: &Context) -> Option<Guard> {
    if cx.elevated {
        return Some(Guard::Elevated);
    }
    if cx.other_account {
        return Some(Guard::OtherAccount);
    }
    match cx.started_as {
        StartedAs::Boot => return Some(Guard::StartedAtBoot),
        StartedAs::Service => return Some(Guard::Service),
        StartedAs::Task => return Some(Guard::ScheduledTask),
        StartedAs::Interactive => {}
    }
    match cx.location {
        Location::Downloads => Some(Guard::Downloads),
        Location::Removable => Some(Guard::RemovableMedia),
        Location::Network => Some(Guard::NetworkShare),
        Location::Temp if !trusted(cx.identity) && !installer_parent(cx) => {
            Some(Guard::UnsignedInTemp)
        }
        _ => None,
    }
}

/// The result of classifying a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Class {
    /// Report it as an ordinary program (no rule, or a guard rail).
    Ordinary(Option<Guard>),
    /// Quieted: counted in this group.
    Quiet {
        /// Preset name or admin rule id.
        rule: String,
        group: String,
        summary_only: bool,
        report_after_days: u32,
        /// A developer build (for `dev_builds_allow`).
        dev_build: bool,
    },
}

/// Classify a run. `exists(path)` says whether a file or folder exists (for project markers).
pub fn classify(h: &ReportHandling, cx: &Context, exists: &dyn Fn(&str) -> bool) -> Class {
    if !h.enabled {
        return Class::Ordinary(None);
    }
    if let Some(g) = guard(cx) {
        return Class::Ordinary(Some(g));
    }
    let path = norm(cx.path, cx.windows);
    let profile = cx.profile.map(|p| norm(p, cx.windows));
    let quiet = |rule: &str, group: String, after: Option<u32>, summary_only: bool, dev: bool| {
        Class::Quiet {
            rule: rule.to_string(),
            group,
            summary_only,
            report_after_days: after.unwrap_or(h.report_after_days),
            dev_build: dev,
        }
    };
    // Admin rules first: they are the most specific.
    for r in &h.rules {
        if let Some(group) = rule_matches(r, cx, &path, profile.as_deref(), exists) {
            return quiet(&r.id, group, r.report_after_days, r.summary_only, false);
        }
    }
    let p = &h.presets;
    if p.developer_builds {
        if let Some(group) = developer_build(cx, &path, profile.as_deref(), exists) {
            return quiet(Preset::DeveloperBuilds.as_str(), group, None, false, true);
        }
    }
    if p.self_updating_apps {
        if let Some(group) = self_updating(cx, &path, profile.as_deref()) {
            return quiet(Preset::SelfUpdatingApps.as_str(), group, None, false, false);
        }
    }
    if p.installers && cx.location == Location::Temp && installer_parent(cx) {
        let parent = cx.parent.expect("installer_parent checked it");
        let group = format!(
            "installer:{}|{}",
            parent.publisher.clone().unwrap_or_default().to_lowercase(),
            parent.product.clone().unwrap_or_default().to_lowercase()
        );
        return quiet(Preset::Installers.as_str(), group, None, true, false);
    }
    if p.package_manager_tools {
        if let Some(group) = package_tool(&path, profile.as_deref()) {
            return quiet(
                Preset::PackageManagerTools.as_str(),
                group,
                None,
                false,
                false,
            );
        }
    }
    Class::Ordinary(None)
}

/// Signed (Windows) or a verified package file (Linux).
fn trusted(p: &ProgramIdentity) -> bool {
    p.signed || p.package_verified
}

/// The parent is a signed installer (Inno Setup, NSIS, 7-Zip SFX, Windows Installer).
fn installer_parent(cx: &Context) -> bool {
    let Some(parent) = cx.parent else {
        return false;
    };
    if !parent.signed {
        return false;
    }
    let name = parent
        .file_name
        .clone()
        .or_else(|| {
            parent
                .path
                .as_deref()
                .map(|p| file_name(&norm(p, cx.windows)).to_string())
        })
        .unwrap_or_default()
        .to_lowercase();
    name == "msiexec.exe"
        || name.contains("setup")
        || name.contains("install")
        || name.ends_with(".tmp")
        || name.starts_with("7zs")
}

/// Lower case on Windows, `/` separators, no trailing slash.
pub fn norm(p: &str, windows: bool) -> String {
    let mut s = p.replace('\\', "/");
    if windows {
        s = s.to_lowercase();
    }
    while s.len() > 1 && s.ends_with('/') {
        s.pop();
    }
    s
}

fn file_name(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

fn parent_dir(p: &str) -> Option<&str> {
    p.rsplit_once('/').map(|(d, _)| d).filter(|d| !d.is_empty())
}

/// Whether `path` lies inside `dir` (both normalised).
fn inside(path: &str, dir: &str) -> bool {
    path.len() > dir.len() && path.starts_with(dir) && path.as_bytes()[dir.len()] == b'/'
}

/// The project folder holding `path`: the nearest ancestor, inside the profile, that has one of
/// the markers. `exists` gets real paths in the file's own form.
pub fn project_root(
    path: &str,
    profile: &str,
    markers: &[String],
    exists: &dyn Fn(&str) -> bool,
) -> Option<String> {
    let mut dir = parent_dir(path)?;
    while inside(dir, profile) {
        for m in markers {
            let hit = match m.strip_prefix("*.") {
                // `*.sln`: the agent's `exists` understands a `*.ext` pattern in the last segment.
                Some(ext) => exists(&format!("{dir}/*.{ext}")),
                None => exists(&format!("{dir}/{m}")),
            };
            if hit {
                return Some(dir.to_string());
            }
        }
        dir = parent_dir(dir)?;
    }
    None
}

fn default_markers() -> Vec<String> {
    PROJECT_MARKERS.iter().map(|m| m.to_string()).collect()
}

/// A trailing build hash dropped from a file name: `tool-3f2a9c81d0e4` -> `tool`, also before an
/// extension (`tests-0a1b2c3d4e5f.exe` -> `tests.exe`).
pub fn strip_build_hash(name: &str) -> String {
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && e.len() <= 4 => (s, Some(e)),
        _ => (name, None),
    };
    let stem = match stem.rsplit_once('-') {
        Some((base, h))
            if !base.is_empty() && h.len() >= 8 && h.chars().all(|c| c.is_ascii_hexdigit()) =>
        {
            base
        }
        _ => stem,
    };
    match ext {
        Some(e) => format!("{stem}.{e}"),
        None => stem.to_string(),
    }
}

/// Developer builds: unsigned, not a verified package file, below an output folder of a project
/// inside the user's profile.
fn developer_build(
    cx: &Context,
    path: &str,
    profile: Option<&str>,
    exists: &dyn Fn(&str) -> bool,
) -> Option<String> {
    if trusted(cx.identity) || cx.location != Location::Normal {
        return None;
    }
    let profile = profile?;
    let root = project_root(path, profile, &default_markers(), exists)?;
    let rel = &path[root.len() + 1..];
    let rel_dir = parent_dir(rel).unwrap_or("");
    let lower = rel_dir.to_lowercase();
    let in_output = OUTPUT_FOLDERS.iter().any(|o| {
        let pat: Vec<&str> = o.split('/').collect();
        let segs: Vec<&str> = lower.split('/').collect();
        // The output folder may be followed by more (`target/debug/deps`, `build/bin`).
        segs.len() >= pat.len() && pat.iter().zip(&segs).all(|(p, s)| seg_glob(p, s))
    });
    if !in_output {
        return None;
    }
    let file = strip_build_hash(file_name(path));
    Some(format!("project:{root}|{file}"))
}

/// Self-updating per-user apps: signed, in a version folder under the profile's local app data
/// (`app-1.2.3`, a browser's `Application/131.0.6778.86`).
fn self_updating(cx: &Context, path: &str, profile: Option<&str>) -> Option<String> {
    if !cx.identity.signed {
        return None;
    }
    let profile = profile?;
    let local = format!("{profile}/appdata/local");
    if !inside(path, &local) {
        return None;
    }
    let rel = &path[local.len() + 1..];
    let segs: Vec<&str> = rel.split('/').collect();
    let at = segs.iter().position(|s| is_version_segment(s))?;
    if at == 0 {
        return None;
    }
    let folder: Vec<&str> = segs[..at]
        .iter()
        .chain(segs[at + 1..].iter())
        .copied()
        .collect();
    Some(format!(
        "app:{}|{}|{}",
        cx.identity
            .publisher
            .clone()
            .unwrap_or_default()
            .to_lowercase(),
        cx.identity
            .product
            .clone()
            .unwrap_or_default()
            .to_lowercase(),
        folder.join("/").to_lowercase()
    ))
}

/// `1.2.3`, `131.0.6778.86`, `app-1.0.9031`, `v2.4`.
fn is_version_segment(s: &str) -> bool {
    let s = s
        .strip_prefix("app-")
        .or_else(|| s.strip_prefix('v'))
        .unwrap_or(s);
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() >= 2
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
}

/// Package-manager tools in the profile's tool folders (and any `node_modules/.bin`).
fn package_tool(path: &str, profile: Option<&str>) -> Option<String> {
    let profile = profile?;
    if !inside(path, profile) {
        return None;
    }
    let rel = path[profile.len() + 1..].to_lowercase();
    let dir = parent_dir(&rel).unwrap_or("");
    let hit = TOOL_FOLDERS.contains(&dir) || dir.ends_with("node_modules/.bin");
    hit.then(|| format!("tool:{}", file_name(path).to_lowercase()))
}

/// `*` within one segment.
fn seg_glob(pat: &str, s: &str) -> bool {
    match pat.split_once('*') {
        None => pat == s,
        Some((a, b)) => s.len() >= a.len() + b.len() && s.starts_with(a) && s.ends_with(b),
    }
}

/// Whether an admin rule covers the run; the group key if it does.
fn rule_matches(
    r: &ReportRule,
    cx: &Context,
    path: &str,
    profile: Option<&str>,
    exists: &dyn Fn(&str) -> bool,
) -> Option<String> {
    let m = &r.matcher;
    if m.unsigned_only && trusted(cx.identity) {
        return None;
    }
    let ci = |have: &Option<String>, want: &Option<String>| match want {
        None => true,
        Some(w) => have
            .as_deref()
            .is_some_and(|h| h.to_lowercase().contains(&w.to_lowercase())),
    };
    if !ci(&cx.identity.publisher, &m.signer) || !ci(&cx.identity.product, &m.product) {
        return None;
    }
    if let Some(f) = &m.file_name {
        if !seg_glob(&f.to_lowercase(), &file_name(path).to_lowercase()) {
            return None;
        }
    }
    let markers = if m.markers.is_empty() {
        default_markers()
    } else {
        m.markers.clone()
    };
    let mut project = None;
    let mut matched_path = m.paths.is_empty();
    for p in &m.paths {
        if let Some(proj) = path_pattern(p, cx.windows, path, profile, &markers, exists) {
            matched_path = true;
            project = proj;
            break;
        }
    }
    if !matched_path {
        return None;
    }
    let file = file_name(path);
    let id = &r.id;
    Some(match r.group_by {
        GroupBy::ProjectFile => format!(
            "{id}:{}|{}",
            project.unwrap_or_else(|| parent_dir(path).unwrap_or("").to_string()),
            strip_build_hash(file)
        ),
        GroupBy::FolderWithoutVersion => {
            let segs: Vec<&str> = path.split('/').filter(|s| !is_version_segment(s)).collect();
            format!("{id}:{}", segs.join("/"))
        }
        GroupBy::SignerProduct => format!(
            "{id}:{}|{}",
            cx.identity
                .publisher
                .clone()
                .unwrap_or_default()
                .to_lowercase(),
            cx.identity
                .product
                .clone()
                .unwrap_or_default()
                .to_lowercase()
        ),
        GroupBy::FileName | GroupBy::Unknown => format!("{id}:{}", file.to_lowercase()),
        GroupBy::Package => format!(
            "{id}:{}",
            cx.identity
                .package
                .clone()
                .unwrap_or_else(|| file.to_string())
        ),
    })
}

/// Match a rule path pattern; `Some(project folder if `{project}` was used)` on a match.
fn path_pattern(
    pattern: &str,
    windows: bool,
    path: &str,
    profile: Option<&str>,
    markers: &[String],
    exists: &dyn Fn(&str) -> bool,
) -> Option<Option<String>> {
    let pat = norm(pattern, windows);
    let mut project = None;
    let pat = if pat.contains("{project}") {
        let prof = profile?;
        let root = project_root(path, prof, markers, exists)?;
        let p = pat.replace("{project}", &root);
        project = Some(root);
        p
    } else {
        pat
    };
    let pat = if pat.contains("{profile}") {
        pat.replace("{profile}", profile?)
    } else {
        pat
    };
    let pat = if windows { pat.to_lowercase() } else { pat };
    let ps: Vec<&str> = pat.split('/').collect();
    let ss: Vec<&str> = path.split('/').collect();
    segs_match(&ps, &ss).then_some(project)
}

fn segs_match(p: &[&str], s: &[&str]) -> bool {
    match (p.first(), s.first()) {
        (None, None) => true,
        (Some(&"**"), _) => (0..=s.len()).any(|i| segs_match(&p[1..], &s[i..])),
        (Some(_), None) | (None, Some(_)) => false,
        (Some(&ph), Some(&sh)) => {
            let ok = match ph {
                "{random}" => true,
                "{version}" => is_version_segment(sh),
                _ => seg_glob(ph, sh),
            };
            ok && segs_match(&p[1..], &s[1..])
        }
    }
}

/// Merge the `report_handling` of several settings so the device reports at least as much as
/// any of them asks: on only if every setting has it on, a preset only if every setting has it,
/// every admin rule (first one of an id wins), the shortest report-after period, the highest
/// daily cap, and the most restrictive developer-builds option.
pub fn merge<'a>(all: impl IntoIterator<Item = &'a ReportHandling>) -> ReportHandling {
    let mut out: Option<ReportHandling> = None;
    for h in all {
        let Some(o) = out.as_mut() else {
            out = Some(h.clone());
            continue;
        };
        o.enabled &= h.enabled;
        let p = &mut o.presets;
        p.developer_builds &= h.presets.developer_builds;
        p.self_updating_apps &= h.presets.self_updating_apps;
        p.installers &= h.presets.installers;
        p.package_manager_tools &= h.presets.package_manager_tools;
        p.inventory_churn &= h.presets.inventory_churn;
        for r in &h.rules {
            if !o.rules.iter().any(|x| x.id == r.id) && o.rules.len() < MAX_RULES {
                o.rules.push(r.clone());
            }
        }
        o.report_after_days = o.report_after_days.min(h.report_after_days);
        o.max_groups_per_day = o.max_groups_per_day.max(h.max_groups_per_day);
        o.dev_builds_allow = strictest(o.dev_builds_allow, h.dev_builds_allow);
    }
    out.unwrap_or_default()
}

fn strictest(a: DevBuildsAllow, b: DevBuildsAllow) -> DevBuildsAllow {
    let rank = |x: DevBuildsAllow| match x {
        DevBuildsAllow::Never | DevBuildsAllow::Unknown => 0,
        DevBuildsAllow::Audit => 1,
        DevBuildsAllow::Allow => 2,
    };
    if rank(a) <= rank(b) {
        if a == DevBuildsAllow::Unknown {
            DevBuildsAllow::Never
        } else {
            a
        }
    } else {
        b
    }
}

/// Check an admin rule before it is published: id, sizes, and never a system folder, a program
/// folder or a whole drive.
pub fn validate_rule(r: &ReportRule) -> Result<(), String> {
    let id_ok = !r.id.is_empty()
        && r.id.len() <= 40
        && r.id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
    if !id_ok {
        return Err("rule id: 1 to 40 of a-z, 0-9, _ and -".into());
    }
    if r.matcher.paths.is_empty() && r.matcher.signer.is_none() && r.matcher.file_name.is_none() {
        return Err(format!(
            "rule {}: give a path, a signer or a file name",
            r.id
        ));
    }
    if r.matcher.paths.len() > 20 {
        return Err(format!("rule {}: at most 20 paths", r.id));
    }
    for p in &r.matcher.paths {
        if p.len() > 300 {
            return Err(format!(
                "rule {}: a path is longer than 300 characters",
                r.id
            ));
        }
        let n = norm(p, true);
        let anchored = n.starts_with("{profile}/") || n.starts_with("{project}/");
        let forbidden = [
            "c:/windows",
            "c:/program files",
            "c:/programdata",
            "/usr",
            "/bin",
            "/sbin",
            "/etc",
            "/lib",
            "/opt",
            "/boot",
        ];
        let whole_drive = n == "/"
            || n == "**"
            || n.starts_with("**/")
            || n.starts_with("/**")
            || (n.len() >= 2
                && n.as_bytes()[1] == b':'
                && (n.len() == 2 || n[2..].starts_with("/**")));
        if whole_drive
            || forbidden
                .iter()
                .any(|f| n == *f || n.starts_with(&format!("{f}/")))
        {
            return Err(format!(
                "rule {}: `{p}` covers system or program folders or a whole drive",
                r.id
            ));
        }
        if !anchored && !n.starts_with('/') && !(n.len() >= 3 && n.as_bytes()[1] == b':') {
            return Err(format!(
                "rule {}: `{p}` must start at {{profile}}, {{project}} or a full path",
                r.id
            ));
        }
    }
    if r.report_after_days.is_some_and(|d| d > 90) {
        return Err(format!("rule {}: report_after_days is 0 to 90", r.id));
    }
    Ok(())
}

/// Check the whole object (rule count, unique ids, each rule, the cap).
pub fn validate(h: &ReportHandling) -> Result<(), String> {
    if h.rules.len() > MAX_RULES {
        return Err(format!("at most {MAX_RULES} report-handling rules"));
    }
    let mut ids = std::collections::BTreeSet::new();
    for r in &h.rules {
        if !ids.insert(&r.id) {
            return Err(format!("rule id {} is used twice", r.id));
        }
        validate_rule(r)?;
    }
    if h.report_after_days > 90 {
        return Err("report_after_days is 0 to 90".into());
    }
    if !(1..=1000).contains(&h.max_groups_per_day) {
        return Err("max_groups_per_day is 1 to 1000".into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// When a quiet group is reported
// ---------------------------------------------------------------------------------------------

/// Why a quiet group's run is reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Why {
    FirstSeen,
    StillInUse,
    LeftLocation,
    Elevated,
    OtherAccount,
    Blocked,
    #[serde(other)]
    Unknown,
}

/// What the agent keeps per quiet group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupState {
    pub rule: String,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    /// The last day it was reported (any reason but `Blocked`).
    #[serde(default)]
    pub reported_on: Option<NaiveDate>,
    /// The last day a block of it was reported.
    #[serde(default)]
    pub blocked_reported_on: Option<NaiveDate>,
    /// Distinct files (builds) seen, and runs.
    #[serde(default)]
    pub files: u32,
    #[serde(default)]
    pub runs: u32,
    /// The newest file's hash and name (to recognise it outside its location).
    #[serde(default)]
    pub newest_sha256: Option<String>,
    #[serde(default)]
    pub file_name: Option<String>,
}

impl GroupState {
    pub fn new(rule: &str, now: DateTime<Utc>) -> Self {
        GroupState {
            rule: rule.to_string(),
            first_seen: now,
            last_seen: now,
            reported_on: None,
            blocked_reported_on: None,
            files: 0,
            runs: 0,
            newest_sha256: None,
            file_name: None,
        }
    }

    /// Count a run; `new_file` when its hash wasn't seen in this group before.
    pub fn count(&mut self, now: DateTime<Utc>, sha256: Option<&str>, file: &str, new_file: bool) {
        self.runs = self.runs.saturating_add(1);
        if new_file {
            self.files = self.files.saturating_add(1);
        }
        self.last_seen = now;
        if let Some(h) = sha256 {
            self.newest_sha256 = Some(h.to_string());
        }
        self.file_name = Some(file.to_string());
    }
}

/// Whether this run of a quiet group is reported, and why. `blocked`: app control blocked it.
/// Call after [`GroupState::count`] has counted the run, then [`mark_reported`] if it is sent.
pub fn report_now(
    s: &GroupState,
    now: DateTime<Utc>,
    report_after_days: u32,
    summary_only: bool,
    blocked: bool,
) -> Option<Why> {
    let today = now.date_naive();
    if blocked {
        return (s.blocked_reported_on != Some(today)).then_some(Why::Blocked);
    }
    if summary_only {
        return None;
    }
    if s.reported_on.is_none() {
        return Some(Why::FirstSeen);
    }
    let days = (now - s.first_seen).num_days();
    (days >= report_after_days as i64 && s.reported_on != Some(today)).then_some(Why::StillInUse)
}

/// Mark the group reported today for `why`.
pub fn mark_reported(s: &mut GroupState, now: DateTime<Utc>, why: Why) {
    let today = now.date_naive();
    if why == Why::Blocked {
        s.blocked_reported_on = Some(today);
    } else {
        s.reported_on = Some(today);
    }
}

/// An ordinary run whose file is a quiet group's newest build elsewhere (copied out of its
/// build tree or version folder): that group "left its location".
pub fn left_location(s: &GroupState, sha256: Option<&str>) -> bool {
    matches!((&s.newest_sha256, sha256), (Some(a), Some(b)) if a.eq_ignore_ascii_case(b))
}

/// Groups reported per device per day.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Budget {
    pub day: Option<NaiveDate>,
    pub used: u32,
}

impl Budget {
    /// Take one report from today's budget. Guard-rail reasons (left location, elevated, other
    /// account, blocked) always go through and don't count against it.
    pub fn take(&mut self, now: DateTime<Utc>, why: Why, cap: u32) -> bool {
        let today = now.date_naive();
        if self.day != Some(today) {
            self.day = Some(today);
            self.used = 0;
        }
        match why {
            Why::LeftLocation | Why::Elevated | Why::OtherAccount | Why::Blocked => true,
            _ if self.used < cap => {
                self.used += 1;
                true
            }
            _ => false,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Wire fields (additive in docs/contracts/v1.md §24)
// ---------------------------------------------------------------------------------------------

/// On an observation or event of a quiet group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuietInfo {
    pub rule: String,
    pub group: String,
    #[serde(default)]
    pub files: u32,
    #[serde(default)]
    pub runs: u32,
    pub why: Why,
}

/// What a device counted and did not report, per day and rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuietSummary {
    pub day: NaiveDate,
    pub rule: String,
    #[serde(default)]
    pub groups: u32,
    #[serde(default)]
    pub files: u32,
    #[serde(default)]
    pub runs: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, TimeZone};
    use std::collections::BTreeSet;

    fn id(signed: bool) -> ProgramIdentity {
        ProgramIdentity {
            signed,
            ..Default::default()
        }
    }

    fn cx<'a>(path: &'a str, ident: &'a ProgramIdentity) -> Context<'a> {
        Context {
            path,
            windows: true,
            identity: ident,
            profile: Some(r"C:\Users\ana"),
            location: Location::Normal,
            elevated: false,
            other_account: false,
            started_as: StartedAs::Interactive,
            parent: None,
        }
    }

    fn fs(entries: &[&str]) -> impl Fn(&str) -> bool {
        let set: BTreeSet<String> = entries.iter().map(|e| norm(e, true)).collect();
        move |p: &str| set.contains(&norm(p, true))
    }

    #[test]
    fn rebuilds_of_one_project_are_one_group() {
        let h = ReportHandling::default();
        let exists = fs(&["c:/users/ana/src/tool/Cargo.toml"]);
        let a = id(false);
        let one = classify(
            &h,
            &cx(r"C:\Users\ana\src\tool\target\debug\tool.exe", &a),
            &exists,
        );
        let two = classify(
            &h,
            &cx(
                r"C:\Users\ana\src\tool\target\debug\deps\tool-3f2a9c81d0e4.exe",
                &a,
            ),
            &exists,
        );
        match (&one, &two) {
            (
                Class::Quiet {
                    rule,
                    group: g1,
                    dev_build,
                    ..
                },
                Class::Quiet { group: g2, .. },
            ) => {
                assert_eq!(rule, "developer_builds");
                assert!(dev_build);
                assert_eq!(g1, "project:c:/users/ana/src/tool|tool.exe");
                assert_eq!(g1, g2, "the build hash is dropped");
            }
            _ => panic!("{one:?} {two:?}"),
        }
        // Not under an output folder, signed, or outside the profile: ordinary.
        assert_eq!(
            classify(&h, &cx(r"C:\Users\ana\src\tool\tool.exe", &a), &exists),
            Class::Ordinary(None)
        );
        assert_eq!(
            classify(
                &h,
                &cx(r"C:\Users\ana\src\tool\target\debug\tool.exe", &id(true)),
                &exists
            ),
            Class::Ordinary(None)
        );
        let exists2 = fs(&["d:/src/tool/Cargo.toml"]);
        assert_eq!(
            classify(&h, &cx(r"D:\src\tool\target\debug\tool.exe", &a), &exists2),
            Class::Ordinary(None)
        );
        // A *.sln marker.
        let exists3 = fs(&["c:/users/ana/repos/app/*.sln"]);
        assert!(matches!(
            classify(
                &h,
                &cx(r"C:\Users\ana\repos\app\bin\Debug\net8.0\App.exe", &a),
                &exists3
            ),
            Class::Quiet { .. }
        ));
    }

    #[test]
    fn guard_rails_always_win() {
        let h = ReportHandling::default();
        let exists = fs(&["c:/users/ana/src/tool/Cargo.toml"]);
        let a = id(false);
        let path = r"C:\Users\ana\src\tool\target\debug\tool.exe";
        let mut c = cx(path, &a);
        c.elevated = true;
        assert_eq!(
            classify(&h, &c, &exists),
            Class::Ordinary(Some(Guard::Elevated))
        );
        let mut c = cx(path, &a);
        c.started_as = StartedAs::Service;
        assert_eq!(
            classify(&h, &c, &exists),
            Class::Ordinary(Some(Guard::Service))
        );
        let mut c = cx(r"C:\Users\ana\Downloads\tool.exe", &a);
        c.location = Location::Downloads;
        assert_eq!(
            classify(&h, &c, &exists),
            Class::Ordinary(Some(Guard::Downloads))
        );
        // Unsigned in temp without a signed installer parent: never quiet.
        let mut c = cx(r"C:\Users\ana\AppData\Local\Temp\x\evil.exe", &a);
        c.location = Location::Temp;
        assert_eq!(
            classify(&h, &c, &exists),
            Class::Ordinary(Some(Guard::UnsignedInTemp))
        );
        // Turned off: everything ordinary.
        let off = ReportHandling {
            enabled: false,
            ..Default::default()
        };
        assert_eq!(
            classify(&off, &cx(path, &a), &exists),
            Class::Ordinary(None)
        );
    }

    #[test]
    fn installer_helpers_self_updaters_and_tools() {
        let h = ReportHandling::default();
        let none = fs(&[]);
        // A signed installer's helper in temp: summary only, grouped by the installer.
        let parent = ProgramIdentity {
            signed: true,
            file_name: Some("setup.exe".into()),
            publisher: Some("Example Ltd".into()),
            product: Some("Example".into()),
            ..Default::default()
        };
        let helper = id(false);
        let mut c = cx(
            r"C:\Users\ana\AppData\Local\Temp\is-AB12.tmp\helper.exe",
            &helper,
        );
        c.location = Location::Temp;
        c.parent = Some(&parent);
        match classify(&h, &c, &none) {
            Class::Quiet {
                rule,
                group,
                summary_only,
                ..
            } => {
                assert_eq!(rule, "installers");
                assert!(summary_only);
                assert_eq!(group, "installer:example ltd|example");
            }
            x => panic!("{x:?}"),
        }
        // A self-updating app: two versions, one group.
        let discord = ProgramIdentity {
            signed: true,
            publisher: Some("Discord Inc.".into()),
            product: Some("Discord".into()),
            ..Default::default()
        };
        let g = |p: &str| match classify(&h, &cx(p, &discord), &none) {
            Class::Quiet { rule, group, .. } => (rule, group),
            x => panic!("{x:?}"),
        };
        let (r1, g1) = g(r"C:\Users\ana\AppData\Local\Discord\app-1.0.9031\Discord.exe");
        let (_, g2) = g(r"C:\Users\ana\AppData\Local\Discord\app-1.0.9045\Discord.exe");
        assert_eq!(r1, "self_updating_apps");
        assert_eq!(g1, g2);
        // Package-manager tools.
        match classify(
            &h,
            &cx(r"C:\Users\ana\.cargo\bin\ripgrep.exe", &id(false)),
            &none,
        ) {
            Class::Quiet { rule, group, .. } => {
                assert_eq!(rule, "package_manager_tools");
                assert_eq!(group, "tool:ripgrep.exe");
            }
            x => panic!("{x:?}"),
        }
        // A preset turned off.
        let mut off = ReportHandling::default();
        off.presets.package_manager_tools = false;
        assert_eq!(
            classify(
                &off,
                &cx(r"C:\Users\ana\.cargo\bin\ripgrep.exe", &id(false)),
                &none
            ),
            Class::Ordinary(None)
        );
    }

    #[test]
    fn admin_rules_match_with_tokens_and_are_validated() {
        let rule = ReportRule {
            id: "lab-instruments".into(),
            matcher: RuleMatch {
                paths: vec!["{profile}/LabTools/{version}/**".into()],
                ..Default::default()
            },
            group_by: GroupBy::FolderWithoutVersion,
            report_after_days: Some(7),
            summary_only: false,
        };
        validate_rule(&rule).unwrap();
        let h = ReportHandling {
            rules: vec![rule.clone()],
            ..Default::default()
        };
        let a = id(false);
        let none = fs(&[]);
        let g = |p: &str| classify(&h, &cx(p, &a), &none);
        match (
            g(r"C:\Users\ana\LabTools\2.1.0\bin\scope.exe"),
            g(r"C:\Users\ana\LabTools\2.2.0\bin\scope.exe"),
        ) {
            (
                Class::Quiet {
                    rule,
                    group: g1,
                    report_after_days,
                    ..
                },
                Class::Quiet { group: g2, .. },
            ) => {
                assert_eq!(rule, "lab-instruments");
                assert_eq!(report_after_days, 7);
                assert_eq!(g1, g2);
            }
            x => panic!("{x:?}"),
        }
        assert_eq!(g(r"C:\Users\ana\Other\scope.exe"), Class::Ordinary(None));
        // Refused: system folders, program folders, a whole drive, unanchored, bad id.
        for p in [
            "C:\\Windows\\**",
            "C:/Program Files/X/**",
            "/usr/local/**",
            "C:/**",
            "/",
            "**/*.exe",
            "tools/**",
        ] {
            let mut r = rule.clone();
            r.matcher.paths = vec![p.into()];
            assert!(validate_rule(&r).is_err(), "{p} accepted");
        }
        let mut r = rule.clone();
        r.id = "Bad Id".into();
        assert!(validate_rule(&r).is_err());
        let mut h2 = ReportHandling {
            rules: vec![rule.clone(), rule],
            ..Default::default()
        };
        assert!(validate(&h2).is_err(), "duplicate ids");
        h2.rules.pop();
        assert!(validate(&h2).is_ok());
    }

    #[test]
    fn reporting_conditions_and_budget() {
        let t0 = Utc.with_ymd_and_hms(2026, 12, 1, 9, 0, 0).unwrap();
        let mut s = GroupState::new("developer_builds", t0);
        s.count(t0, Some("aa"), "tool.exe", true);
        // First seen: reported once.
        assert_eq!(report_now(&s, t0, 3, false, false), Some(Why::FirstSeen));
        mark_reported(&mut s, t0, Why::FirstSeen);
        // 200 rebuilds the same day: nothing more.
        for i in 0..200 {
            s.count(t0, Some(&format!("{i:02x}")), "tool.exe", true);
            assert_eq!(report_now(&s, t0, 3, false, false), None);
        }
        assert_eq!(s.files, 201);
        // Day 2: still quiet; day 3: still in use, once that day.
        assert_eq!(
            report_now(&s, t0 + Duration::days(2), 3, false, false),
            None
        );
        let d3 = t0 + Duration::days(3);
        assert_eq!(report_now(&s, d3, 3, false, false), Some(Why::StillInUse));
        mark_reported(&mut s, d3, Why::StillInUse);
        assert_eq!(report_now(&s, d3, 3, false, false), None);
        // Blocks: one per day, independent of the rest.
        assert_eq!(report_now(&s, d3, 3, false, true), Some(Why::Blocked));
        mark_reported(&mut s, d3, Why::Blocked);
        assert_eq!(report_now(&s, d3, 3, false, true), None);
        // Summary only: never, except blocks.
        let fresh = GroupState::new("installers", t0);
        assert_eq!(report_now(&fresh, t0, 3, true, false), None);
        assert_eq!(report_now(&fresh, t0, 3, true, true), Some(Why::Blocked));
        // Left location: its newest build seen elsewhere.
        assert!(left_location(&s, s.newest_sha256.clone().as_deref()));
        assert!(!left_location(&s, Some("ffff")));
        // Budget: 2 a day; guard-rail reasons always pass.
        let mut b = Budget::default();
        assert!(b.take(t0, Why::FirstSeen, 2));
        assert!(b.take(t0, Why::FirstSeen, 2));
        assert!(!b.take(t0, Why::FirstSeen, 2));
        assert!(b.take(t0, Why::Elevated, 2));
        assert!(
            b.take(t0 + Duration::days(1), Why::FirstSeen, 2),
            "a new day"
        );
    }

    #[test]
    fn settings_merge_towards_more_reporting() {
        let a = ReportHandling {
            presets: Presets {
                installers: false,
                ..Default::default()
            },
            report_after_days: 7,
            dev_builds_allow: DevBuildsAllow::Allow,
            ..Default::default()
        };
        let b = ReportHandling {
            max_groups_per_day: 80,
            dev_builds_allow: DevBuildsAllow::Audit,
            ..Default::default()
        };
        let m = merge([&a, &b]);
        assert!(!m.presets.installers);
        assert_eq!((m.report_after_days, m.max_groups_per_day), (3, 80));
        assert_eq!(m.dev_builds_allow, DevBuildsAllow::Audit);
        let off = ReportHandling {
            enabled: false,
            ..Default::default()
        };
        assert!(!merge([&a, &off]).enabled);
        assert_eq!(merge(std::iter::empty()), ReportHandling::default());
    }

    #[test]
    fn helpers() {
        assert_eq!(strip_build_hash("tool-3f2a9c81d0e4"), "tool");
        assert_eq!(strip_build_hash("tests-0a1b2c3d4e5f.exe"), "tests.exe");
        assert_eq!(strip_build_hash("my-app.exe"), "my-app.exe");
        assert!(is_version_segment("app-1.0.9031"));
        assert!(is_version_segment("131.0.6778.86"));
        assert!(!is_version_segment("bin"));
        assert!(!is_version_segment("2024"));
        // Linux paths keep their case.
        assert_eq!(norm("/home/Ana/src/", false), "/home/Ana/src");
        let h: ReportHandling = serde_json::from_str("{}").unwrap();
        assert_eq!(h, ReportHandling::default());
        let p: Preset = serde_json::from_str("\"future_preset\"").unwrap();
        assert_eq!(p, Preset::Unknown);
    }
}
