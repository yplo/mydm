// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! App control on Linux (PLAN.md, "Application allow and block lists (app control)", "Linux
//! enforcement with eBPF"):
//!
//! - **fanotify** watches program starts on every real filesystem: notification events
//!   (`FAN_OPEN_EXEC`) for training and audit, permission events (`FAN_OPEN_EXEC_PERM`) in enforce
//!   mode, answered by [`super::Runtime::check`]. Programs the agent itself starts are allowed at
//!   once, so a lookup (`rpm -qf`) can never wait on itself; an answer that takes longer than
//!   [`ANSWER_WITHIN`] allows (or denies, when an allow list asks to fail closed); if the agent
//!   stops, the kernel drops its group and every program runs.
//! - **Package pins**: packages a block list names can't be installed (apt preferences
//!   `Pin-Priority: -1`, dnf `excludepkgs`), and are removed when the policy says so; undone when
//!   the entry or the setting goes.
//! - **Identity**: the file's SHA-256, its package (dpkg file lists and MD5 sums; `rpm -qf` and the
//!   package's file digests), the repository it came from (apt lists' `Origin`; rpm signature key
//!   and vendor), whether it is an OS component (`Essential`/`required`/`important` packages, a
//!   core list on rpm systems), the agent's own files, and whether users can write where it lives.
//!
//! eBPF (BPF LSM) enforcement is planned; `enforcement.linux: ebpf` uses fanotify until then and
//! says so in the setting's detail.

use super::{Config, Runtime, Support};
use crate::sys::Sys;
use chrono::Utc;
use mdm_core::app_control::{DesktopSetting, LinuxMechanism, Mode, ProgramIdentity, RuleKind};
use mdm_core::app_control::{Effective, Reason};
use sha2::Digest;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long a program start waits for the agent at most.
pub const ANSWER_WITHIN: Duration = Duration::from_millis(2500);
pub const APT_PREFS: &str = "/etc/apt/preferences.d/mydm-app-control";
pub const DNF_CONF: &str = "/etc/dnf/dnf.conf";

// =============================================================================================
// Support and configure
// =============================================================================================

fn kernel_major(sys: &dyn Sys) -> Option<(u32, u32)> {
    let s = sys
        .read_string(Path::new("/proc/sys/kernel/osrelease"))
        .ok()
        .flatten()?;
    let mut it = s.trim().split(['.', '-']);
    Some((it.next()?.parse().ok()?, it.next()?.parse().ok()?))
}

fn fanotify_ok(sys: &dyn Sys) -> bool {
    kernel_major(sys).is_some_and(|v| v >= (5, 0))
}

pub fn support(sys: &dyn Sys, s: &DesktopSetting) -> Support {
    let only_packages = s.entries.iter().all(|e| e.rule.kind == RuleKind::Package)
        && s.list_kind == mdm_core::app_control::ListKind::Block;
    let want = s.enforcement.linux;
    if want == LinuxMechanism::PackagesOnly {
        return if only_packages || s.mode != Mode::Enforce {
            Support::Yes("package pins".into())
        } else {
            Support::No("package pins only stop packages; this list names files too".into())
        };
    }
    if !fanotify_ok(sys) {
        return if only_packages {
            Support::Yes("package pins (this kernel has no fanotify program checks)".into())
        } else {
            Support::No(
                "this kernel is older than 5.0, so programs can't be checked as they start".into(),
            )
        };
    }
    let how = match s.mode {
        Mode::Enforce => "fanotify (enforce)",
        Mode::Audit => "fanotify (audit)",
        _ => "fanotify (training)",
    };
    if matches!(
        want,
        LinuxMechanism::Auto | LinuxMechanism::Ebpf | LinuxMechanism::EbpfOnly
    ) {
        // Never `failed` for want of eBPF: fanotify does the work (the spec's fallback).
        if !crate::ebpf::running() {
            // Auto falls back quietly, as before eBPF; a setting that asked for eBPF says why it isn't used.
            return Support::Yes(if want == LinuxMechanism::Auto {
                how.into()
            } else {
                format!("{how}; eBPF isn't running on this device")
            });
        }
        if s.mode == Mode::Enforce {
            return Support::Yes(
                if want == LinuxMechanism::EbpfOnly
                    && s.list_kind == mdm_core::app_control::ListKind::Allow
                {
                    "eBPF (BPF LSM) only".into()
                } else {
                    "eBPF (BPF LSM) with fanotify".into()
                },
            );
        }
    }
    Support::Yes(how.into())
}

static WATCHER: Mutex<Option<Watcher>> = Mutex::new(None);

pub fn configure(rt: &Arc<Runtime>, sys: &dyn Sys, cfg: &Config) -> Vec<String> {
    let mut problems = vec![];
    if let Err(e) = pins(rt, sys, cfg) {
        problems.push(format!("app control package pins: {e}"));
    }
    let real = sys.platform() == mdm_core::Platform::Linux && cfg!(not(test)) && is_root();
    let mut w = WATCHER.lock().unwrap_or_else(|e| e.into_inner());
    let want = cfg.active() && cfg.eff.linux != LinuxMechanism::PackagesOnly && fanotify_ok(sys);
    let kernel = exec_mode(cfg, crate::ebpf::running());
    // eBPF alone decides in the kernel; fanotify then only tells the agent which files to decide.
    let perm = cfg.blocking() && kernel != crate::ebpf::ExecMode::AllowListStrict;
    match (&*w, want && real) {
        (Some(cur), true) if cur.perm == perm => {
            cur.remark();
        }
        (Some(_), _) => {
            if let Some(old) = w.take() {
                old.stop();
            }
            if want && real {
                match Watcher::start(rt.clone(), perm, cfg.eff.fail_closed && cfg.eff.allow_list) {
                    Ok(n) => *w = Some(n),
                    Err(e) => problems.push(format!("app control watcher: {e}")),
                }
            }
        }
        (None, true) => {
            match Watcher::start(rt.clone(), perm, cfg.eff.fail_closed && cfg.eff.allow_list) {
                Ok(n) => *w = Some(n),
                Err(e) => problems.push(format!("app control watcher: {e}")),
            }
        }
        (None, false) => {}
    }
    drop(w);
    if real {
        kernel_verdicts(cfg, kernel);
    }
    if sys.platform() == mdm_core::Platform::Linux {
        let lsms = sys
            .read_string(Path::new("/sys/kernel/security/lsm"))
            .ok()
            .flatten()
            .map(|t| crate::ebpf::parse_lsms(&t));
        if let Some(p) = crate::ebpf::boot::apply(sys, &rt.dir, cfg.eff.ebpf_boot, lsms.as_deref())
        {
            problems.push(p);
        }
    }
    problems
}

/// How the kernel's exec program runs for this configuration.
pub fn exec_mode(cfg: &Config, ebpf_running: bool) -> crate::ebpf::ExecMode {
    use crate::ebpf::ExecMode;
    let ebpf = matches!(
        cfg.eff.linux,
        // `auto`: eBPF wherever it runs (owner, 22 Dec 2026), fanotify elsewhere.
        LinuxMechanism::Auto | LinuxMechanism::Ebpf | LinuxMechanism::EbpfOnly
    );
    if !(ebpf_running && ebpf && cfg.blocking()) {
        return ExecMode::Off;
    }
    match (cfg.eff.allow_list, cfg.eff.linux) {
        (false, _) => ExecMode::BlockList,
        (true, LinuxMechanism::EbpfOnly) => ExecMode::AllowListStrict,
        (true, _) => ExecMode::AllowListShared,
    }
}

/// The policy as the kernel last got it, so verdicts are decided again only when it changes.
static KERNEL: Mutex<Option<(crate::ebpf::ExecMode, Effective)>> = Mutex::new(None);

fn kernel_verdicts(cfg: &Config, mode: crate::ebpf::ExecMode) {
    let mut last = KERNEL.lock().unwrap_or_else(|e| e.into_inner());
    let now = (mode, cfg.eff.clone());
    if last.as_ref() == Some(&now) {
        return;
    }
    let resolver = Resolver::new();
    let judge = |path: &str| -> Option<bool> {
        let file = std::fs::File::open(path).ok()?;
        Some(cfg.kernel_verdict(&resolver.identify(&file, path)))
    };
    crate::ebpf::set_exec(mode, &judge);
    *last = Some(now);
}

pub(crate) fn is_root() -> bool {
    std::fs::metadata("/proc/self")
        .map(|m| m.uid() == 0)
        .unwrap_or(false)
}

// =============================================================================================
// Package pins
// =============================================================================================

/// Packages a block list names, while it enforces.
pub fn blocked_packages(cfg: &Config) -> Vec<String> {
    if cfg.mode != Mode::Enforce {
        return vec![];
    }
    let mut out: BTreeSet<String> = BTreeSet::new();
    for e in &cfg.eff.block {
        if e.rule.kind == RuleKind::Package {
            if let Some(p) = &e.rule.package {
                if valid_package(p) && mdm_core::app_control::refuse_block_rule(&e.rule).is_none() {
                    out.insert(p.clone());
                }
            }
        }
    }
    out.into_iter().collect()
}

fn valid_package(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 200
        && !p.starts_with('-')
        && p.chars()
            .all(|c| c.is_ascii_alphanumeric() || "+-._".contains(c))
}

pub fn apt_prefs(pkgs: &[String]) -> String {
    let mut s =
        String::from("# Written by the MyDM agent (app control): these packages are blocked.\n");
    for p in pkgs {
        s.push_str(&format!(
            "\nPackage: {p}\nPin: release *\nPin-Priority: -1\n"
        ));
    }
    s
}

/// dnf.conf with `ours` in the `[main]` section's `excludepkgs`, and `old` (what was ours
/// before) taken out again. Lines and values the admin wrote stay.
pub fn dnf_conf(conf: &str, old: &[String], ours: &[String]) -> String {
    let mut lines: Vec<String> = conf.lines().map(String::from).collect();
    let main = lines
        .iter()
        .position(|l| l.trim().eq_ignore_ascii_case("[main]"));
    let end = main.map(|m| {
        lines
            .iter()
            .enumerate()
            .skip(m + 1)
            .find(|(_, l)| l.trim_start().starts_with('['))
            .map(|(i, _)| i)
            .unwrap_or(lines.len())
    });
    let key_of = |l: &str| {
        l.split('=')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
    };
    let at = match (main, end) {
        (Some(m), Some(e)) => lines[m + 1..e]
            .iter()
            .position(|l| matches!(key_of(l).as_str(), "excludepkgs" | "exclude"))
            .map(|i| i + m + 1),
        _ => None,
    };
    let mut values: Vec<String> = at
        .map(|i| {
            lines[i]
                .split_once('=')
                .map(|(_, v)| v)
                .unwrap_or("")
                .split([',', ' '])
                .filter(|x| !x.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    values.retain(|v| !old.contains(v));
    for p in ours {
        if !values.contains(p) {
            values.push(p.clone());
        }
    }
    let line = format!("excludepkgs={}", values.join(","));
    match (at, main) {
        (Some(i), _) if values.is_empty() => {
            lines.remove(i);
        }
        (Some(i), _) => {
            let key = lines[i]
                .split('=')
                .next()
                .unwrap_or("excludepkgs")
                .trim()
                .to_string();
            lines[i] = format!("{key}={}", values.join(","));
        }
        (None, Some(m)) if !values.is_empty() => lines.insert(m + 1, line),
        (None, None) if !values.is_empty() => {
            lines.insert(0, "[main]".into());
            lines.insert(1, line);
        }
        _ => {}
    }
    let mut s = lines.join("\n");
    s.push('\n');
    s
}

fn pins(rt: &Runtime, sys: &dyn Sys, cfg: &Config) -> Result<(), String> {
    let want = blocked_packages(cfg);
    let had = rt
        .book
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .pinned
        .clone();
    if want == had {
        return Ok(());
    }
    let apt = sys.exists(Path::new("/usr/bin/apt-get"));
    let dnf = sys.exists(Path::new("/usr/bin/dnf"));
    if apt {
        if want.is_empty() {
            match sys.remove(Path::new(APT_PREFS)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.to_string()),
                _ => {}
            }
        } else {
            sys.write(Path::new(APT_PREFS), apt_prefs(&want).as_bytes(), 0o644)
                .map_err(|e| e.to_string())?;
        }
    }
    if dnf {
        let cur = sys
            .read_string(Path::new(DNF_CONF))
            .ok()
            .flatten()
            .unwrap_or_default();
        let next = dnf_conf(&cur, &had, &want);
        if next != cur {
            sys.write(Path::new(DNF_CONF), next.as_bytes(), 0o644)
                .map_err(|e| e.to_string())?;
        }
    }
    if cfg.eff.remove_blocked_packages {
        let new: Vec<&String> = want.iter().filter(|p| !had.contains(p)).collect();
        for p in new {
            let installed = if apt {
                sys.run("dpkg-query", &["-W", "-f=${Status}", p])
                    .is_ok_and(|o| o.ok() && o.text().contains("install ok installed"))
            } else {
                sys.run("rpm", &["-q", p]).is_ok_and(|o| o.ok())
            };
            if !installed {
                continue;
            }
            let r = if apt {
                sys.run("apt-get", &["remove", "-y", "--", p])
            } else {
                sys.run("dnf", &["remove", "-y", "--", p])
            };
            match r {
                Ok(o) if o.ok() => tracing::info!(package = %p, "blocked package removed"),
                Ok(o) => {
                    tracing::warn!(package = %p, out = %o.text(), "blocked package not removed")
                }
                Err(e) => tracing::warn!(package = %p, error = %e, "blocked package not removed"),
            }
        }
    }
    rt.book.lock().unwrap_or_else(|e| e.into_inner()).pinned = want;
    Ok(())
}

// =============================================================================================
// Identity
// =============================================================================================

/// Packages whose files are OS components on rpm systems (dpkg says so itself: Essential,
/// required, important).
const RPM_CORE: &[&str] = &[
    "bash",
    "coreutils",
    "coreutils-single",
    "glibc",
    "systemd",
    "systemd-udev",
    "util-linux",
    "util-linux-core",
    "shadow-utils",
    "sudo",
    "openssh-server",
    "openssh-clients",
    "rpm",
    "dnf",
    "yum",
    "dnf-data",
    "python3",
    "kmod",
    "procps-ng",
    "grep",
    "sed",
    "gawk",
    "findutils",
    "dbus",
    "dbus-broker",
    "polkit",
    "pam",
    "NetworkManager",
    "chrony",
    "audit",
    "selinux-policy",
    "policycoreutils",
    "libselinux-utils",
    "cronie",
    "crontabs",
    "rsyslog",
    "logrotate",
    "iproute",
    "iputils",
    "tar",
    "gzip",
    "xz",
    "which",
    "less",
];
const RPM_VENDORS: &[&str] = &[
    "Rocky Enterprise Software Foundation",
    "Red Hat, Inc.",
    "AlmaLinux",
    "Fedora Project",
    "CentOS",
    "Oracle America",
    "openSUSE",
    "SUSE LLC <https://www.suse.com/>",
];
const DEB_ORIGINS: &[&str] = &[
    "Ubuntu",
    "Debian",
    "Debian Backports",
    "Raspbian",
    "Linux Mint",
    "Pop!_OS",
];
const OWN_PREFIXES: &[&str] = &[
    "/usr/lib/mdm/",
    "/usr/libexec/mdm/",
    "/usr/libexec/mydm/",
    "/opt/mydm/",
    "/usr/lib/mydm/",
];
// The agent's own files (crate::names).
const OWN_FILES: &[&str] = &[
    "/usr/bin/mydm-agent",
    "/usr/bin/mydm-tray",
    "/usr/local/bin/mydm-agent",
    "/usr/sbin/mydm-provision",
];

#[derive(Debug, Clone, Default)]
pub struct DebPackage {
    pub version: String,
    pub system: bool,
}

/// `/var/lib/dpkg/status`: installed packages with their version and whether they are OS core.
pub fn parse_dpkg_status(s: &str) -> BTreeMap<String, DebPackage> {
    let mut out = BTreeMap::new();
    for para in s.split("\n\n") {
        let mut name = None;
        let mut version = String::new();
        let mut installed = false;
        let mut system = false;
        for l in para.lines() {
            if let Some(v) = l.strip_prefix("Package: ") {
                name = Some(v.trim().to_string());
            } else if let Some(v) = l.strip_prefix("Version: ") {
                version = v.trim().into();
            } else if let Some(v) = l.strip_prefix("Status: ") {
                installed = v.trim().ends_with(" installed");
            } else if let Some(v) = l.strip_prefix("Priority: ") {
                system |= matches!(v.trim(), "required" | "important");
            } else if l.trim() == "Essential: yes" || l.trim() == "Protected: yes" {
                system = true;
            }
        }
        if let (Some(n), true) = (name, installed) {
            // Multi-arch packages show as `name:arch` in file lists; the status names them plainly.
            out.insert(n, DebPackage { version, system });
        }
    }
    out
}

/// apt lists: which `(package, version)` a distribution repository offers, with its origin.
/// `releases`: file name prefix → Origin (from `*_InRelease` / `*_Release`); `packages`: file
/// name prefix → its `*_Packages` text.
pub fn parse_apt_origins(
    releases: &BTreeMap<String, String>,
    packages: &BTreeMap<String, String>,
) -> HashMap<(String, String), String> {
    let mut out = HashMap::new();
    for (prefix, text) in packages {
        // `deb.debian.org_debian_dists_bookworm_main_binary-amd64_Packages` → release prefix
        // `deb.debian.org_debian_dists_bookworm`.
        let Some((rel, _)) = prefix.split_once("_dists_") else {
            continue;
        };
        let suite = prefix
            .split("_dists_")
            .nth(1)
            .and_then(|r| r.split('_').next())
            .unwrap_or("");
        let key = format!("{rel}_dists_{suite}");
        let Some(origin) = releases.get(&key) else {
            continue;
        };
        let mut pkg = None;
        for l in text.lines() {
            if let Some(v) = l.strip_prefix("Package: ") {
                pkg = Some(v.trim().to_string());
            } else if let Some(v) = l.strip_prefix("Version: ") {
                if let Some(p) = pkg.take() {
                    out.insert((p, v.trim().to_string()), origin.clone());
                }
            }
        }
    }
    out
}

pub fn release_origin(text: &str) -> Option<String> {
    text.lines()
        .find_map(|l| l.strip_prefix("Origin: ").map(|v| v.trim().to_string()))
}

/// `rpm -qf --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\t%{SIGPGP:pgpsig}\t%{RSAHEADER:pgpsig}\n'`
/// → (name, version, vendor, key id).
pub fn parse_rpm_qf(line: &str) -> Option<(String, String, String, Option<String>)> {
    let mut it = line.trim_end().split('\t');
    let name = it.next()?.trim().to_string();
    if name.is_empty() || name.contains(' ') {
        return None; // "file ... is not owned by any package"
    }
    let version = it.next()?.to_string();
    let vendor = it.next().unwrap_or("").to_string();
    let key = it
        .flat_map(|s| {
            s.split("Key ID ")
                .nth(1)
                .map(|k| k.trim().to_ascii_lowercase())
        })
        .find(|k| k.len() >= 8 && k != "(none)");
    Some((name, version, vendor, key))
}

#[derive(Default)]
struct Indexes {
    loaded_at: Option<Instant>,
    dpkg_mtime: Option<i64>,
    deb: BTreeMap<String, DebPackage>,
    /// file → package (dpkg file lists).
    deb_files: HashMap<String, String>,
    deb_origins: HashMap<(String, String), String>,
}

pub struct Resolver {
    idx: Mutex<Indexes>,
    /// (dev, ino, size, mtime) → identity.
    cache: Mutex<HashMap<(u64, u64, u64, i64), ProgramIdentity>>,
    own_exe: Option<PathBuf>,
    rpm: bool,
}

impl Resolver {
    pub fn new() -> Self {
        Resolver {
            idx: Mutex::new(Indexes::default()),
            cache: Mutex::new(HashMap::new()),
            own_exe: std::env::current_exe().ok(),
            rpm: Path::new("/var/lib/rpm").exists() && !Path::new("/var/lib/dpkg/status").exists(),
        }
    }

    fn deb_indexes(&self) {
        let mtime = std::fs::metadata("/var/lib/dpkg/status")
            .map(|m| m.mtime())
            .ok();
        let mut idx = self.idx.lock().unwrap_or_else(|e| e.into_inner());
        if idx.dpkg_mtime == mtime
            && idx
                .loaded_at
                .is_some_and(|t| t.elapsed() < Duration::from_secs(3600))
        {
            return;
        }
        idx.dpkg_mtime = mtime;
        idx.loaded_at = Some(Instant::now());
        idx.deb = std::fs::read_to_string("/var/lib/dpkg/status")
            .map(|s| parse_dpkg_status(&s))
            .unwrap_or_default();
        idx.deb_files.clear();
        if let Ok(rd) = std::fs::read_dir("/var/lib/dpkg/info") {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                let Some(pkg) = n.strip_suffix(".list") else {
                    continue;
                };
                let pkg = pkg.split(':').next().unwrap_or(pkg).to_string();
                if let Ok(s) = std::fs::read_to_string(e.path()) {
                    for f in s.lines() {
                        idx.deb_files.insert(f.to_string(), pkg.clone());
                    }
                }
            }
        }
        let mut releases = BTreeMap::new();
        let mut packages = BTreeMap::new();
        if let Ok(rd) = std::fs::read_dir("/var/lib/apt/lists") {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                if let Some(p) = n
                    .strip_suffix("_InRelease")
                    .or_else(|| n.strip_suffix("_Release"))
                {
                    if let Some(o) = std::fs::read_to_string(e.path())
                        .ok()
                        .and_then(|t| release_origin(&t))
                    {
                        releases.insert(p.to_string(), o);
                    }
                } else if let Some(p) = n.strip_suffix("_Packages") {
                    if let Ok(t) = std::fs::read_to_string(e.path()) {
                        packages.insert(p.to_string(), t);
                    }
                }
            }
        }
        idx.deb_origins = parse_apt_origins(&releases, &packages);
    }

    /// Identity of the program behind an open file (`/proc/self/fd/<fd>`), cached by inode.
    pub fn identify(&self, file: &std::fs::File, path: &str) -> ProgramIdentity {
        let meta = file.metadata().ok();
        let key = meta.as_ref().map(|m| {
            (
                m.dev(),
                m.ino(),
                m.size(),
                m.mtime_nsec() + m.mtime() * 1_000_000_000,
            )
        });
        if let Some(k) = key {
            if let Some(p) = self.cache.lock().unwrap_or_else(|e| e.into_inner()).get(&k) {
                let mut p = p.clone();
                p.path = Some(path.to_string());
                return p;
            }
        }
        let mut p = ProgramIdentity {
            path: Some(path.to_string()),
            file_name: Path::new(path)
                .file_name()
                .map(|f| f.to_string_lossy().to_string()),
            ..Default::default()
        };
        let (sha, md5) = hash(file);
        p.sha256 = sha.clone();
        p.mydm = OWN_FILES.contains(&path)
            || OWN_PREFIXES.iter().any(|x| path.starts_with(x))
            || self
                .own_exe
                .as_deref()
                .is_some_and(|e| e == Path::new(path));
        p.user_writable = user_writable(Path::new(path));
        if self.rpm {
            self.rpm_identity(&mut p, path, sha.as_deref());
        } else {
            self.deb_identity(&mut p, path, md5.as_deref());
        }
        if p.package
            .as_deref()
            .is_some_and(|x| x.starts_with("mydm-agent") || x.starts_with("mdm-agent"))
            && p.package_verified
        {
            p.mydm = true;
        }
        // The kernel opens a program's dynamic loader for execution too: it is part of every
        // start, never a program of its own, so the system's loader always runs.
        if is_loader(path) && !p.user_writable {
            p.system = true;
        }
        if let Some(k) = key {
            let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if c.len() > 20_000 {
                c.clear();
            }
            c.insert(k, p.clone());
        }
        p
    }

    fn deb_identity(&self, p: &mut ProgramIdentity, path: &str, md5: Option<&str>) {
        self.deb_indexes();
        let idx = self.idx.lock().unwrap_or_else(|e| e.into_inner());
        // On usr-merged systems the file is /usr/bin/x while dpkg lists /bin/x (and the reverse).
        let names = usrmerge_names(path);
        let Some((listed, pkg)) = names
            .iter()
            .find_map(|n| idx.deb_files.get(n).map(|p| (n.clone(), p.clone())))
        else {
            return;
        };
        let info = idx.deb.get(&pkg).cloned().unwrap_or_default();
        p.package = Some(pkg.clone());
        p.package_version = Some(info.version.clone());
        // Verified against the package's own MD5 sums.
        let sums = std::fs::read_to_string(format!("/var/lib/dpkg/info/{pkg}.md5sums"))
            .or_else(|_| {
                let arch = std::fs::read_dir("/var/lib/dpkg/info")
                    .ok()
                    .and_then(|rd| {
                        rd.flatten()
                            .map(|e| e.file_name().to_string_lossy().to_string())
                            .find(|n| n.starts_with(&format!("{pkg}:")) && n.ends_with(".md5sums"))
                    })
                    .unwrap_or_default();
                std::fs::read_to_string(format!("/var/lib/dpkg/info/{arch}"))
            })
            .unwrap_or_default();
        let rel = listed.trim_start_matches('/');
        p.package_verified = md5.is_some_and(|m| {
            sums.lines().any(|l| {
                l.split_once("  ")
                    .is_some_and(|(h, f)| f == rel && h.eq_ignore_ascii_case(m))
            })
        });
        if let Some(origin) = idx.deb_origins.get(&(pkg, info.version)) {
            p.repo_key = Some(format!("origin:{origin}"));
            p.distribution = DEB_ORIGINS.contains(&origin.as_str());
        }
        p.system = info.system && p.package_verified;
    }

    fn rpm_identity(&self, p: &mut ProgramIdentity, path: &str, sha: Option<&str>) {
        let out = std::process::Command::new("rpm")
            .args([
                "-qf",
                "--qf",
                "%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{VENDOR}\\t%{SIGPGP:pgpsig}\\t%{RSAHEADER:pgpsig}\\n",
                "--",
                path,
            ])
            .output();
        let Ok(out) = out else { return };
        let text = String::from_utf8_lossy(&out.stdout);
        let Some((name, version, vendor, key)) = text.lines().next().and_then(parse_rpm_qf) else {
            return;
        };
        p.package = Some(name.clone());
        p.package_version = Some(version);
        p.repo_key = key.map(|k| format!("keyid:{k}"));
        let digests = std::process::Command::new("rpm")
            .args([
                "-q",
                "--qf",
                "[%{FILENAMES}\\t%{FILEDIGESTS}\\n]",
                "--",
                &name,
            ])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();
        p.package_verified = sha.is_some_and(|s| {
            digests.lines().any(|l| {
                l.split_once('\t')
                    .is_some_and(|(f, h)| f == path && h.eq_ignore_ascii_case(s))
            })
        });
        p.distribution = p.repo_key.is_some() && RPM_VENDORS.iter().any(|v| vendor.starts_with(v));
        p.system = p.package_verified && RPM_CORE.contains(&name.as_str());
    }
}

impl Default for Resolver {
    fn default() -> Self {
        Self::new()
    }
}

/// The system's dynamic loaders (`ld-linux-x86-64.so.2`, `ld-linux-aarch64.so.1`, `ld-musl-*.so.1`,
/// `ld-linux.so.2`), where the OS keeps them.
pub fn is_loader(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or("");
    let dir = &path[..path.len() - name.len()];
    let in_lib = [
        "/lib",
        "/lib64",
        "/lib32",
        "/usr/lib",
        "/usr/lib64",
        "/usr/lib32",
    ]
    .iter()
    .any(|d| dir.starts_with(d));
    in_lib
        && (name.starts_with("ld-linux")
            || name.starts_with("ld-musl-")
            || name == "ld.so"
            || name.starts_with("ld64.so"))
}

/// The names a file may have in package lists on a usr-merged system (`/bin` → `/usr/bin`,
/// `/sbin` → `/usr/sbin`, `/lib*` → `/usr/lib*`), the path itself first.
pub fn usrmerge_names(path: &str) -> Vec<String> {
    let mut out = vec![path.to_string()];
    for (short, long) in [
        ("/bin/", "/usr/bin/"),
        ("/sbin/", "/usr/sbin/"),
        ("/lib/", "/usr/lib/"),
        ("/lib64/", "/usr/lib64/"),
        ("/lib32/", "/usr/lib32/"),
    ] {
        if let Some(rest) = path.strip_prefix(long) {
            out.push(format!("{short}{rest}"));
        } else if let Some(rest) = path.strip_prefix(short) {
            out.push(format!("{long}{rest}"));
        }
    }
    out
}

fn hash(file: &std::fs::File) -> (Option<String>, Option<String>) {
    use md5::Md5;
    let mut f = match file.try_clone() {
        Ok(f) => f,
        Err(_) => return (None, None),
    };
    use std::io::Seek;
    let _ = f.seek(std::io::SeekFrom::Start(0));
    let mut sha = sha2::Sha256::new();
    let mut md = Md5::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                sha.update(&buf[..n]);
                md.update(&buf[..n]);
            }
            Err(_) => return (None, None),
        }
    }
    (
        Some(hex::encode(sha.finalize())),
        Some(hex::encode(md.finalize())),
    )
}

/// Whether a standard user could have put or changed this file: it or a folder above it is owned
/// by someone other than root, or writable by others (a sticky folder protects root's files).
pub fn user_writable(path: &Path) -> bool {
    let Ok(m) = std::fs::metadata(path) else {
        return true;
    };
    if m.uid() != 0 || m.mode() & 0o002 != 0 || (m.mode() & 0o020 != 0 && m.gid() != 0) {
        return true;
    }
    let mut cur = path.parent();
    while let Some(d) = cur {
        let Ok(m) = std::fs::metadata(d) else {
            return true;
        };
        let sticky = m.mode() & 0o1000 != 0;
        if m.uid() != 0
            || (!sticky && (m.mode() & 0o002 != 0 || (m.mode() & 0o020 != 0 && m.gid() != 0)))
        {
            return true;
        }
        cur = d.parent();
    }
    false
}

// =============================================================================================
// fanotify
// =============================================================================================

pub(crate) const FAN_CLOEXEC: u32 = 0x0000_0001;
pub(crate) const FAN_NONBLOCK: u32 = 0x0000_0002;
pub(crate) const FAN_CLASS_CONTENT: u32 = 0x0000_0004;
pub(crate) const FAN_UNLIMITED_QUEUE: u32 = 0x0000_0010;
pub(crate) const FAN_MARK_ADD: u32 = 0x0000_0001;
pub(crate) const FAN_MARK_MOUNT: u32 = 0x0000_0010;
pub(crate) const FAN_OPEN_EXEC: u64 = 0x0000_1000;
pub(crate) const FAN_OPEN_EXEC_PERM: u64 = 0x0004_0000;
const FAN_ALLOW: u32 = 0x01;
const FAN_DENY: u32 = 0x02;
pub(crate) const FAN_NOFD: i32 = -1;

#[repr(C)]
pub(crate) struct EventMeta {
    pub(crate) event_len: u32,
    vers: u8,
    reserved: u8,
    metadata_len: u16,
    pub(crate) mask: u64,
    pub(crate) fd: i32,
    pub(crate) pid: i32,
}

#[repr(C)]
struct Response {
    fd: i32,
    response: u32,
}

const PSEUDO_FS: &[&str] = &[
    "proc",
    "sysfs",
    "cgroup",
    "cgroup2",
    "devpts",
    "mqueue",
    "debugfs",
    "tracefs",
    "securityfs",
    "pstore",
    "bpf",
    "configfs",
    "fusectl",
    "autofs",
    "hugetlbfs",
    "binfmt_misc",
    "rpc_pipefs",
    "nsfs",
    "efivarfs",
    "selinuxfs",
    "devtmpfs",
    "ramfs",
];

/// Mount points of real filesystems, from `/proc/self/mountinfo`.
pub fn mount_points(mountinfo: &str) -> Vec<String> {
    let mut out = vec![];
    for l in mountinfo.lines() {
        let Some((left, right)) = l.split_once(" - ") else {
            continue;
        };
        let fstype = right.split(' ').next().unwrap_or("");
        let point = left.split(' ').nth(4).unwrap_or("");
        if PSEUDO_FS.contains(&fstype) || point.is_empty() {
            continue;
        }
        // `\040` and friends in mountinfo.
        let point = point
            .replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\012", "\n")
            .replace("\\134", "\\");
        if !out.contains(&point) {
            out.push(point);
        }
    }
    out
}

struct Watcher {
    fd: i32,
    perm: bool,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

extern "C" {
    pub(crate) fn fanotify_init(flags: u32, event_f_flags: u32) -> i32;
    pub(crate) fn fanotify_mark(
        fd: i32,
        flags: u32,
        mask: u64,
        dirfd: i32,
        path: *const std::os::raw::c_char,
    ) -> i32;
    pub(crate) fn close(fd: i32) -> i32;
    fn write(fd: i32, buf: *const std::os::raw::c_void, n: usize) -> isize;
    pub(crate) fn read(fd: i32, buf: *mut std::os::raw::c_void, n: usize) -> isize;
    pub(crate) fn poll(fds: *mut PollFd, nfds: u64, timeout: i32) -> i32;
    fn getpid() -> i32;
}

#[repr(C)]
pub(crate) struct PollFd {
    pub(crate) fd: i32,
    pub(crate) events: i16,
    pub(crate) revents: i16,
}

pub(crate) const O_RDONLY: u32 = 0;
/// Arm has its own number; the other one means O_NOFOLLOW there, which fanotify refuses.
#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
pub(crate) const O_LARGEFILE: u32 = 0o400000;
#[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
pub(crate) const O_LARGEFILE: u32 = 0o100000;
pub(crate) const O_CLOEXEC: u32 = 0o2000000;

impl Watcher {
    fn mask(perm: bool) -> u64 {
        if perm {
            FAN_OPEN_EXEC_PERM
        } else {
            FAN_OPEN_EXEC
        }
    }

    fn start(rt: Arc<Runtime>, perm: bool, fail_closed: bool) -> Result<Watcher, String> {
        let flags = FAN_CLOEXEC
            | FAN_NONBLOCK
            | FAN_UNLIMITED_QUEUE
            | if perm { FAN_CLASS_CONTENT } else { 0 };
        // SAFETY: plain syscall; the result is checked.
        let fd = unsafe { fanotify_init(flags, O_RDONLY | O_LARGEFILE | O_CLOEXEC) };
        if fd < 0 {
            return Err(format!(
                "fanotify_init: {}",
                std::io::Error::last_os_error()
            ));
        }
        let w = Watcher {
            fd,
            perm,
            stop: Arc::new(AtomicBool::new(false)),
            thread: None,
        };
        let marked = w.remark();
        if marked == 0 {
            // SAFETY: our own descriptor.
            unsafe { close(fd) };
            return Err("no filesystem could be watched".into());
        }
        let stop = w.stop.clone();
        let thread = std::thread::Builder::new()
            .name("app-control".into())
            .spawn(move || run(fd, perm, fail_closed, rt, stop))
            .map_err(|e| e.to_string())?;
        tracing::info!(perm, marked, "app control watcher started");
        Ok(Watcher {
            thread: Some(thread),
            ..w
        })
    }

    /// Marks every real filesystem (again: new mounts since the last round).
    fn remark(&self) -> usize {
        let info = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        let mut n = 0;
        for point in mount_points(&info) {
            let Ok(c) = std::ffi::CString::new(point.clone()) else {
                continue;
            };
            // SAFETY: valid descriptor and NUL-terminated path.
            let r = unsafe {
                fanotify_mark(
                    self.fd,
                    FAN_MARK_ADD | FAN_MARK_MOUNT,
                    Self::mask(self.perm),
                    -100,
                    c.as_ptr(),
                )
            };
            if r == 0 {
                n += 1;
            } else {
                tracing::debug!(%point, error = %std::io::Error::last_os_error(), "not watched");
            }
        }
        n
    }

    fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        // SAFETY: the thread is gone; closing the group lets every waiting program run.
        unsafe { close(self.fd) };
        tracing::info!("app control watcher stopped");
    }
}

pub(crate) fn respond(group: i32, fd: i32, allow: bool) {
    let r = Response {
        fd,
        response: if allow { FAN_ALLOW } else { FAN_DENY },
    };
    // SAFETY: writes a fanotify_response to our own group descriptor.
    unsafe {
        write(
            group,
            &r as *const Response as *const _,
            std::mem::size_of::<Response>(),
        )
    };
}

/// Whether `pid` is this agent or started by it (up to a few levels), read from /proc.
pub(crate) fn ours(pid: i32, me: i32) -> bool {
    let mut cur = pid;
    for _ in 0..6 {
        if cur == me {
            return true;
        }
        if cur <= 1 {
            return false;
        }
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{cur}/stat")) else {
            return false;
        };
        // pid (comm) state ppid …; comm may contain spaces, so read after the last ')'.
        let ppid = stat
            .rsplit_once(')')
            .and_then(|(_, r)| r.split_whitespace().nth(1))
            .and_then(|p| p.parse().ok());
        match ppid {
            Some(p) => cur = p,
            None => return false,
        }
    }
    false
}

pub(crate) fn user_of(pid: i32) -> (Option<String>, Option<String>) {
    let uid = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|s| {
            s.lines().find_map(|l| {
                l.strip_prefix("Uid:")
                    .map(|v| v.split_whitespace().next().unwrap_or("").to_string())
            })
        })
        .filter(|u| !u.is_empty());
    let name = uid.as_ref().and_then(|u| {
        std::fs::read_to_string("/etc/passwd").ok().and_then(|p| {
            p.lines().find_map(|l| {
                let f: Vec<&str> = l.split(':').collect();
                (f.len() > 2 && f[2] == u.as_str()).then(|| f[0].to_string())
            })
        })
    });
    // `uid:<n>`, as the local socket names its callers (the tray's Blocked list).
    (uid.map(|u| format!("uid:{u}")), name)
}

struct Job {
    fd: i32,
    pid: i32,
}

/// What quiet reporting's guard rails need about a run (`mdm_core::quiet`), from `/proc`.
/// Whatever can't be read counts against quieting (an unreadable uid is taken as root).
fn run_facts(pid: i32, path: &str, file: &std::fs::File) -> super::RunFacts {
    use std::os::unix::fs::MetadataExt;
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let uids: Vec<u32> = status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .map(|v| {
            v.split_whitespace()
                .filter_map(|x| x.parse().ok())
                .collect()
        })
        .unwrap_or_default();
    let (ruid, euid) = (uids.first().copied(), uids.get(1).copied());
    let elevated = euid.is_none_or(|e| e == 0);
    // Processes of a login session carry its login uid; services and boot jobs don't.
    let loginuid = std::fs::read_to_string(format!("/proc/{pid}/loginuid"))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok());
    let started_as = match loginuid {
        Some(u) if u != u32::MAX => super::StartedAs::Interactive,
        _ => super::StartedAs::Service,
    };
    let home = ruid.and_then(home_of);
    let owner = file.metadata().ok().map(|m| m.uid());
    let other_account = matches!((owner, ruid), (Some(o), Some(r)) if o != r && o != 0);
    let location = location_of(path, home.as_deref());
    super::RunFacts {
        elevated,
        other_account,
        started_as,
        parent: None,
        profile: home,
        location,
    }
}

/// A user's home folder from `/etc/passwd`.
fn home_of(uid: u32) -> Option<String> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() > 5 && f[2] == uid.to_string()).then(|| f[5].to_string())
    })
}

/// Downloads, temporary folders, removable media and network file systems.
fn location_of(path: &str, home: Option<&str>) -> super::Location {
    if let Some(h) = home {
        if path.starts_with(&format!("{h}/Downloads/")) {
            return super::Location::Downloads;
        }
    }
    if ["/tmp/", "/var/tmp/", "/dev/shm/"]
        .iter()
        .any(|t| path.starts_with(t))
    {
        return super::Location::Temp;
    }
    if ["/media/", "/run/media/", "/mnt/"]
        .iter()
        .any(|t| path.starts_with(t))
    {
        return super::Location::Removable;
    }
    if network_mount(path) {
        return super::Location::Network;
    }
    super::Location::Normal
}

/// Whether the longest mount point holding `path` is a network file system.
fn network_mount(path: &str) -> bool {
    let Ok(mounts) = std::fs::read_to_string("/proc/self/mounts") else {
        return false;
    };
    let mut best: Option<(usize, bool)> = None;
    for l in mounts.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 3 {
            continue;
        }
        let (mnt, fs) = (f[1], f[2]);
        let holds = path == mnt || path.starts_with(&format!("{}/", mnt.trim_end_matches('/')));
        if holds && best.is_none_or(|(n, _)| mnt.len() > n) {
            let net = matches!(
                fs,
                "nfs" | "nfs4" | "cifs" | "smb3" | "fuse.sshfs" | "9p" | "ceph"
            );
            best = Some((mnt.len(), net));
        }
    }
    best.is_some_and(|(_, net)| net)
}

fn run(group: i32, perm: bool, fail_closed: bool, rt: Arc<Runtime>, stop: Arc<AtomicBool>) {
    // SAFETY: getpid has no preconditions.
    let me = unsafe { getpid() };
    let resolver = Arc::new(Resolver::new());
    let pending: Arc<Mutex<HashMap<i32, Instant>>> = Arc::new(Mutex::new(HashMap::new()));
    let (tx, rx) = std::sync::mpsc::channel::<Job>();
    let rx = Arc::new(Mutex::new(rx));
    for i in 0..4 {
        let (rx, rt, resolver, pending) =
            (rx.clone(), rt.clone(), resolver.clone(), pending.clone());
        let _ = std::thread::Builder::new()
            .name(format!("app-control-{i}"))
            .spawn(move || loop {
                let job = match rx.lock().unwrap_or_else(|e| e.into_inner()).recv() {
                    Ok(j) => j,
                    Err(_) => return,
                };
                handle(group, perm, &job, &rt, &resolver, &pending);
            });
    }
    let mut last_flush = Instant::now();
    let mut buf = vec![0u8; 64 * 1024];
    while !stop.load(Ordering::SeqCst) {
        let mut p = PollFd {
            fd: group,
            events: 1,
            revents: 0,
        };
        // SAFETY: one pollfd for our own descriptor.
        let r = unsafe { poll(&mut p, 1, 200) };
        // Overdue answers first: a program never waits longer than ANSWER_WITHIN.
        if perm {
            let mut pend = pending.lock().unwrap_or_else(|e| e.into_inner());
            let overdue: Vec<i32> = pend
                .iter()
                .filter(|(_, t)| t.elapsed() >= ANSWER_WITHIN)
                .map(|(fd, _)| *fd)
                .collect();
            for fd in overdue {
                respond(group, fd, !fail_closed);
                pend.remove(&fd);
                tracing::warn!(
                    fail_closed,
                    "app control answer took too long; default used"
                );
            }
        }
        if last_flush.elapsed() > Duration::from_secs(60) {
            rt.flush();
            last_flush = Instant::now();
        }
        if r <= 0 {
            continue;
        }
        // SAFETY: reads into our buffer.
        let n = unsafe { read(group, buf.as_mut_ptr() as *mut _, buf.len()) };
        if n <= 0 {
            continue;
        }
        let mut off = 0usize;
        let meta_len = std::mem::size_of::<EventMeta>();
        while off + meta_len <= n as usize {
            // SAFETY: the kernel wrote whole fanotify_event_metadata records.
            let m: EventMeta =
                unsafe { std::ptr::read_unaligned(buf.as_ptr().add(off) as *const EventMeta) };
            if m.event_len < meta_len as u32 {
                break;
            }
            off += m.event_len as usize;
            if m.fd == FAN_NOFD || m.fd < 0 {
                continue;
            }
            let is_perm = m.mask & FAN_OPEN_EXEC_PERM != 0;
            if ours(m.pid, me) {
                if is_perm {
                    respond(group, m.fd, true);
                }
                // SAFETY: the event's descriptor is ours to close.
                unsafe { close(m.fd) };
                continue;
            }
            if is_perm {
                pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(m.fd, Instant::now());
            }
            if tx
                .send(Job {
                    fd: m.fd,
                    pid: m.pid,
                })
                .is_err()
            {
                if is_perm {
                    respond(group, m.fd, true);
                }
                // SAFETY: as above.
                unsafe { close(m.fd) };
            }
        }
    }
    drop(tx);
    // Anything still waiting runs.
    for (fd, _) in pending.lock().unwrap_or_else(|e| e.into_inner()).drain() {
        respond(group, fd, true);
    }
    rt.flush();
}

fn handle(
    group: i32,
    perm: bool,
    job: &Job,
    rt: &Runtime,
    resolver: &Resolver,
    pending: &Mutex<HashMap<i32, Instant>>,
) {
    use std::os::fd::FromRawFd;
    let path = std::fs::read_link(format!("/proc/self/fd/{}", job.fd))
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();
    // SAFETY: the event's descriptor is ours; the File closes it when dropped (after answering).
    let file = unsafe { std::fs::File::from_raw_fd(job.fd) };
    let p = resolver.identify(&file, &path);
    let (uid, name) = user_of(job.pid);
    let facts = run_facts(job.pid, &path, &file);
    let c = rt.check_with(&p, Some(&facts), uid, name, "fanotify", Utc::now());
    // The kernel remembers only what the policy alone decides (docs/design/linux-enforcement-with-ebpf.md).
    if c.reason != Reason::Exception {
        let allow = rt.config().kernel_verdict(&p);
        if allow != c.block {
            crate::ebpf::record_exec(&file, &path, allow);
        }
    }
    if perm {
        let mut pend = pending.lock().unwrap_or_else(|e| e.into_inner());
        if pend.remove(&job.fd).is_some() {
            respond(group, job.fd, !c.block);
            if c.block {
                tracing::info!(path = %path, reason = ?c.reason, "program blocked");
            }
        }
    }
    drop(file);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;
    use mdm_core::app_control::{Action, Effective, Entry, ListKind, Rule};
    use mdm_core::Platform;

    #[test]
    fn dpkg_status_and_apt_origins() {
        let st = "Package: bash\nStatus: install ok installed\nPriority: required\nEssential: yes\nVersion: 5.2-1\n\n\
                  Package: htop\nStatus: install ok installed\nPriority: optional\nVersion: 3.3.0-4\n\n\
                  Package: gone\nStatus: deinstall ok config-files\nVersion: 1\n";
        let d = parse_dpkg_status(st);
        assert!(d["bash"].system);
        assert!(!d["htop"].system);
        assert!(!d.contains_key("gone"));
        let mut rel = BTreeMap::new();
        rel.insert(
            "archive.ubuntu.com_ubuntu_dists_noble".to_string(),
            "Ubuntu".to_string(),
        );
        let mut pk = BTreeMap::new();
        pk.insert(
            "archive.ubuntu.com_ubuntu_dists_noble_universe_binary-amd64".to_string(),
            "Package: htop\nVersion: 3.3.0-4\n\nPackage: vim\nVersion: 2:9.1\n".to_string(),
        );
        let o = parse_apt_origins(&rel, &pk);
        assert_eq!(o[&("htop".into(), "3.3.0-4".into())], "Ubuntu");
        assert_eq!(
            release_origin("Origin: Ubuntu\nLabel: Ubuntu\n").as_deref(),
            Some("Ubuntu")
        );
    }

    #[test]
    fn dynamic_loaders_are_recognised() {
        assert!(is_loader("/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"));
        assert!(is_loader("/lib64/ld-linux-x86-64.so.2"));
        assert!(is_loader("/lib/ld-musl-x86_64.so.1"));
        assert!(!is_loader("/tmp/ld-linux-x86-64.so.2"));
        assert!(!is_loader("/usr/bin/ld"));
    }

    #[test]
    fn usr_merged_paths_have_both_names() {
        assert_eq!(
            usrmerge_names("/usr/bin/dash"),
            vec!["/usr/bin/dash", "/bin/dash"]
        );
        assert_eq!(
            usrmerge_names("/sbin/init"),
            vec!["/sbin/init", "/usr/sbin/init"]
        );
        assert_eq!(usrmerge_names("/opt/x"), vec!["/opt/x"]);
    }

    #[test]
    fn rpm_query_lines() {
        let l = "htop\t3.3.0-4.el9\tFedora Project\tRSA/SHA256, Mon 01 Jan 2024, Key ID 8a3872bf3228467c\t(none)";
        let (n, v, vendor, key) = parse_rpm_qf(l).unwrap();
        assert_eq!(
            (n.as_str(), v.as_str(), vendor.as_str()),
            ("htop", "3.3.0-4.el9", "Fedora Project")
        );
        assert_eq!(key.as_deref(), Some("8a3872bf3228467c"));
        assert!(parse_rpm_qf("file /tmp/x is not owned by any package").is_none());
    }

    #[test]
    fn mount_points_skip_pseudo_filesystems() {
        let mi = "22 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n\
                  23 22 0:5 / /proc rw - proc proc rw\n\
                  24 22 0:20 / /tmp rw - tmpfs tmpfs rw\n\
                  25 22 8:2 / /mnt/my\\040disk rw - xfs /dev/sdb rw\n";
        assert_eq!(mount_points(mi), vec!["/", "/tmp", "/mnt/my disk"]);
    }

    #[test]
    fn dnf_conf_keeps_the_admins_excludes() {
        let conf = "[main]\ngpgcheck=1\nexcludepkgs=kernel*\n\n[other]\nx=1\n";
        let a = dnf_conf(conf, &[], &["anydesk".into(), "teamviewer".into()]);
        assert!(a.contains("excludepkgs=kernel*,anydesk,teamviewer"), "{a}");
        let b = dnf_conf(
            &a,
            &["anydesk".into(), "teamviewer".into()],
            &["teamviewer".into()],
        );
        assert!(b.contains("excludepkgs=kernel*,teamviewer"), "{b}");
        let c = dnf_conf(&b, &["teamviewer".into()], &[]);
        assert!(c.contains("excludepkgs=kernel*\n"), "{c}");
        let fresh = dnf_conf("[main]\ngpgcheck=1\n", &[], &["anydesk".into()]);
        assert_eq!(fresh, "[main]\nexcludepkgs=anydesk\ngpgcheck=1\n");
        assert_eq!(
            dnf_conf(&fresh, &["anydesk".into()], &[]),
            "[main]\ngpgcheck=1\n"
        );
    }

    #[test]
    fn blocked_packages_are_pinned_and_unpinned() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/usr/bin/apt-get", "");
        let dir = std::env::temp_dir().join(format!("acl-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let rt = super::super::runtime_for(&dir);
        let entry = |p: &str| Entry {
            id: p.into(),
            name: p.into(),
            action: Action::Block,
            rule: Rule::package(p, None),
            app_key: None,
            notify_on_use: false,
            notify_on_block: true,
        };
        let s = mdm_core::app_control::DesktopSetting {
            mode: Mode::Enforce,
            list_kind: ListKind::Block,
            entries: vec![entry("anydesk"), entry("systemd"), entry("--evil")],
            ..Default::default()
        };
        let cfg = Config {
            eff: Effective::merge(&[s], &[], Utc::now()),
            mode: Mode::Enforce,
            ..Default::default()
        };
        assert_eq!(
            blocked_packages(&cfg),
            vec!["anydesk".to_string()],
            "never the system's own or odd names"
        );
        pins(&rt, &sys, &cfg).unwrap();
        let prefs = sys.file(APT_PREFS).unwrap();
        assert!(prefs.contains("Package: anydesk\nPin: release *\nPin-Priority: -1"));
        pins(&rt, &sys, &Config::default()).unwrap();
        assert!(sys.file(APT_PREFS).is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn support_says_how() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/proc/sys/kernel/osrelease", "6.8.0-45-generic\n");
        let s = mdm_core::app_control::DesktopSetting {
            mode: Mode::Enforce,
            ..Default::default()
        };
        assert!(matches!(support(&sys, &s), Support::Yes(d) if d == "fanotify (enforce)"));
        let asked = mdm_core::app_control::DesktopSetting {
            mode: Mode::Enforce,
            enforcement: mdm_core::app_control::Enforcement {
                linux: LinuxMechanism::Ebpf,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(
            matches!(support(&sys, &asked), Support::Yes(d) if d.contains("eBPF isn't running"))
        );
        sys.put("/proc/sys/kernel/osrelease", "4.18.0-553.el8\n");
        let allow = mdm_core::app_control::DesktopSetting {
            mode: Mode::Enforce,
            list_kind: ListKind::Allow,
            ..Default::default()
        };
        assert!(matches!(support(&sys, &allow), Support::No(_)));
    }

    #[test]
    fn root_owned_system_files_are_not_user_writable() {
        if !is_root() {
            return;
        }
        assert!(!user_writable(Path::new("/bin/sh")) || !Path::new("/bin/sh").exists());
        assert!(user_writable(Path::new("/tmp/does-not-exist")));
    }

    /// The real kernel path: needs root and fanotify (run in a privileged container or a lab VM
    /// with `cargo test -p mdm-agent --lib fanotify -- --ignored`).
    #[test]
    #[ignore]
    fn fanotify_blocks_an_unlisted_program_and_records_training() {
        assert!(is_root(), "run as root");
        let dir = std::env::temp_dir().join(format!("acf-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let rt = super::super::runtime_for(&dir);
        // An allow list that names nothing: only distribution packages and the system run.
        let s = mdm_core::app_control::DesktopSetting {
            mode: Mode::Enforce,
            list_kind: ListKind::Allow,
            ..Default::default()
        };
        let cfg = Config {
            eff: Effective::merge(&[s], &[], Utc::now()),
            mode: Mode::Enforce,
            record: true,
            ..Default::default()
        };
        *rt.cfg.write().unwrap() = cfg.clone();
        let tool = dir.join("unlisted-tool");
        std::fs::copy("/bin/true", &tool).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        let w = Watcher::start(rt.clone(), true, false).expect("fanotify watcher");
        std::thread::sleep(Duration::from_millis(300));
        // Started from a shell that isn't ours, so the agent's own-children rule doesn't apply.
        let run = |p: &str| {
            let _ = std::fs::remove_file(dir.join("rc"));
            std::process::Command::new("setsid")
                .args([
                    "-f",
                    "sh",
                    "-c",
                    &format!("sleep 0.5; {p}; echo $? > {}/rc", dir.display()),
                ])
                .status()
                .unwrap();
            std::thread::sleep(Duration::from_millis(2500));
            std::fs::read_to_string(dir.join("rc"))
                .unwrap_or_default()
                .trim()
                .to_string()
        };
        let blocked = run(&tool.to_string_lossy());
        let allowed = run("/bin/true");
        w.stop();
        let seen: Vec<String> = rt
            .book
            .lock()
            .unwrap()
            .recent
            .iter()
            .map(|r| {
                format!(
                    "{:?} pkg={:?} verified={} system={}",
                    r.program.path, r.program.package, r.program.package_verified, r.program.system
                )
            })
            .collect();
        eprintln!("blocked: {seen:#?}");
        assert_ne!(blocked, "0", "the unlisted program must not run");
        assert_eq!(allowed, "0", "a distribution program still runs");
        let b = rt.book.lock().unwrap().clone();
        assert!(
            b.recent
                .iter()
                .any(|r| r.program.path.as_deref() == Some(&*tool.to_string_lossy())),
            "{:?}",
            b.recent
        );
        assert!(b
            .events
            .iter()
            .any(|e| e.kind == mdm_core::app_control::EventKind::Blocked));
        assert!(!b.observations.is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }
}
