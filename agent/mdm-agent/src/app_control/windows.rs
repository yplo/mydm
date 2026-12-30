// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! App control on Windows (PLAN.md, "Application allow and block lists (app control)"):
//!
//! - a **process watch** sees every program that starts (sysinfo, every [`TICK`]), identifies it
//!   (SHA-256 in Rust; signer, product and version from Windows through PowerShell, batched and
//!   cached), and asks [`super::Runtime::check`]. It feeds training and audit, and the tray's
//!   Blocked list. Where App Control can't be used it also enforces after the fact: a blocked
//!   program is ended at once (`mechanism: watch`).
//! - **App Control for Business (WDAC)** enforces before a program starts (owner's default, 2 Dec
//!   2026): the agent builds its own base policy on the device with Windows' own cmdlets
//!   (`New-CIPolicyRule`, `Merge-CIPolicy`, `ConvertFrom-CIPolicy`), from Microsoft's
//!   DefaultWindows template for an allow list (plus the agent's own folder and every listed app
//!   found on this PC) or the AllowAll template with deny rules for a block list; kernel drivers
//!   stay allowed and the policy has boot audit on failure, so a mistake never stops Windows from
//!   starting. It is activated with `CiTool --update-policy` (Windows 11 22H2+) or the
//!   `PS_UpdateAndCompareCIPolicy` WMI method, and removed with `CiTool --remove-policy`. Code
//!   Integrity's events 3076/3077 report what it blocked or would block.
//! - **AppLocker** when a policy asks for it (`enforcement.windows: applocker`): the machine's local
//!   AppLocker policy, built in [`super::applocker`] and set with `Set-AppLockerPolicy`; Windows 11
//!   enforces it on every edition since KB5024351. Its own logs (8003/8004, 8006/8007,
//!   8021/8022) report what it blocked or would block.
//!
//! The server never needs Windows for any of this (AGENTS.md, "Windows distribution").

use super::{Config, Runtime, Support};
use crate::sys::Sys;
use chrono::Utc;
use mdm_core::app_control::{
    DesktopSetting, Mode, ProgramIdentity, Rule, RuleKind, WindowsMechanism,
};
use serde::Deserialize;
use sha2::Digest;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

pub const TICK: Duration = Duration::from_secs(2);
/// Our App Control policy (base, multiple-policy format).
pub const POLICY_ID: &str = "{6D79444D-4170-7043-6F6E-74726F6C0001}";
const CI_LOG: &str = "Microsoft-Windows-CodeIntegrity/Operational";

// =============================================================================================
// Support and configure
// =============================================================================================

fn build(sys: &dyn Sys) -> u32 {
    match sys.reg_get(
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "CurrentBuildNumber",
    ) {
        Ok(Some(crate::sys::RegValue::String(s))) => s.trim().parse().unwrap_or(0),
        _ => 0,
    }
}

fn edition(sys: &dyn Sys) -> String {
    match sys.reg_get(
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "EditionID",
    ) {
        Ok(Some(crate::sys::RegValue::String(s))) => s,
        _ => String::new(),
    }
}

/// AppLocker is enforced on Enterprise, Education and Server, and on every Windows 11 edition
/// since KB5024351 (owner, 2 Dec 2026).
fn applocker_ok(sys: &dyn Sys) -> bool {
    let e = edition(sys).to_ascii_lowercase();
    build(sys) >= 22000
        || e.contains("enterprise")
        || e.contains("education")
        || e.starts_with("server")
}

/// App Control for Business with several policies needs Windows 10 1903 (build 18362) or later.
fn wdac_ok(sys: &dyn Sys) -> bool {
    build(sys) >= 18362
}

pub fn support(sys: &dyn Sys, s: &DesktopSetting) -> Support {
    match s.mode {
        Mode::Train
            if s.enforcement.windows == WindowsMechanism::Applocker && applocker_ok(sys) =>
        {
            return Support::Yes("AppLocker (audit) and process watch (training)".into())
        }
        Mode::Train if wdac_ok(sys) && s.enforcement.windows != WindowsMechanism::Applocker => {
            return Support::Yes(
                "App Control for Business (audit) and process watch (training)".into(),
            )
        }
        Mode::Train => return Support::Yes("process watch (training)".into()),
        Mode::Audit
            if s.enforcement.windows == WindowsMechanism::Applocker && applocker_ok(sys) =>
        {
            return Support::Yes("AppLocker (audit)".into())
        }
        Mode::Audit if wdac_ok(sys) && s.enforcement.windows != WindowsMechanism::Applocker => {
            return Support::Yes("App Control for Business (audit)".into())
        }
        Mode::Audit => return Support::Yes("process watch (audit)".into()),
        _ => {}
    }
    match s.enforcement.windows {
        WindowsMechanism::Applocker if !applocker_ok(sys) => Support::No(format!(
            "this Windows ({}) doesn't enforce AppLocker rules: use App Control for Business, or Windows 11",
            edition(sys)
        )),
        WindowsMechanism::Applocker => Support::Yes("AppLocker (enforce)".into()),
        _ if wdac_ok(sys) => Support::Yes("App Control for Business (enforce)".into()),
        _ => Support::Yes(
            "this Windows is older than 1903, so programs are ended as they start".into(),
        ),
    }
}

struct Watch {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

static WATCH: Mutex<Option<Watch>> = Mutex::new(None);
/// The deployed App Control policy's inputs, so it is rebuilt only when they change.
static DEPLOYED: Mutex<Option<String>> = Mutex::new(None);
/// App Control or AppLocker enforces (the watch then doesn't end programs itself).
static WDAC_ACTIVE: AtomicBool = AtomicBool::new(false);
/// Our AppLocker policy is set (its logs are read instead of Code Integrity's).
static APPLOCKER_ON: AtomicBool = AtomicBool::new(false);
/// The deployed AppLocker policy's inputs.
static AL_DEPLOYED: Mutex<Option<String>> = Mutex::new(None);

pub fn configure(rt: &Arc<Runtime>, sys: &dyn Sys, cfg: &Config) -> Vec<String> {
    let mut problems = vec![];
    let real = cfg!(not(test)) && sys.platform() == mdm_core::Platform::Windows;
    // The process watch runs whenever anything is on.
    {
        let mut w = WATCH.lock().unwrap_or_else(|e| e.into_inner());
        match (w.is_some(), cfg.active() && real) {
            (false, true) => {
                let stop = Arc::new(AtomicBool::new(false));
                let (rt2, stop2) = (rt.clone(), stop.clone());
                match std::thread::Builder::new()
                    .name("app-control".into())
                    .spawn(move || watch(rt2, stop2))
                {
                    Ok(t) => {
                        *w = Some(Watch {
                            stop,
                            thread: Some(t),
                        })
                    }
                    Err(e) => problems.push(format!("app control watch: {e}")),
                }
            }
            (true, false) => {
                if let Some(mut old) = w.take() {
                    old.stop.store(true, Ordering::SeqCst);
                    if let Some(t) = old.thread.take() {
                        let _ = t.join();
                    }
                }
            }
            _ => {}
        }
    }
    // App Control for Business: audit and enforce.
    // Training uses an audit-mode policy too: Code Integrity then logs every program and DLL
    // outside Windows (event 3076), also the short-lived ones the process watch misses.
    let on = matches!(cfg.mode, Mode::Train | Mode::Audit | Mode::Enforce);
    let want_applocker = on && cfg.eff.windows == WindowsMechanism::Applocker && applocker_ok(sys);
    let want_wdac = on && cfg.eff.windows != WindowsMechanism::Applocker && wdac_ok(sys);
    if !real {
        return problems;
    }
    problems.extend(configure_applocker(rt, sys, cfg, want_applocker));
    if want_wdac {
        let plan = plan_policy(rt, cfg);
        let key = plan.key();
        let mut dep = DEPLOYED.lock().unwrap_or_else(|e| e.into_inner());
        if dep.as_deref() != Some(key.as_str()) {
            match deploy(sys, &plan) {
                Ok(()) => {
                    *dep = Some(key);
                    WDAC_ACTIVE.store(cfg.mode == Mode::Enforce, Ordering::SeqCst);
                    let mut b = rt.book.lock().unwrap_or_else(|e| e.into_inner());
                    if !b.wdac_policies.iter().any(|p| p == POLICY_ID) {
                        b.wdac_policies.push(POLICY_ID.into());
                    }
                }
                Err(e) => {
                    WDAC_ACTIVE.store(false, Ordering::SeqCst);
                    problems.push(format!(
                        "App Control for Business: {e}; programs are ended as they start instead"
                    ));
                }
            }
        }
    } else {
        let had = !rt
            .book
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .wdac_policies
            .is_empty();
        if had {
            match remove_policy(sys) {
                Ok(()) => {
                    rt.book
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .wdac_policies
                        .clear();
                    *DEPLOYED.lock().unwrap_or_else(|e| e.into_inner()) = None;
                }
                Err(e) => problems.push(format!("removing the App Control policy: {e}")),
            }
        }
        if !APPLOCKER_ON.load(Ordering::SeqCst) {
            WDAC_ACTIVE.store(false, Ordering::SeqCst);
        }
    }
    problems
}

fn configure_applocker(rt: &Arc<Runtime>, sys: &dyn Sys, cfg: &Config, want: bool) -> Vec<String> {
    let mut problems = vec![];
    if want {
        let plan = plan_policy(rt, cfg);
        let key = plan.key();
        let mut dep = AL_DEPLOYED.lock().unwrap_or_else(|e| e.into_inner());
        if dep.as_deref() == Some(key.as_str()) {
            return problems;
        }
        // Remember the service's start type the first time.
        let had = rt
            .book
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .applocker
            .is_some();
        if !had {
            let start = appidsvc_start(sys).unwrap_or(3);
            rt.book.lock().unwrap_or_else(|e| e.into_inner()).applocker =
                Some(super::AppLockerUndo {
                    appidsvc_start: start,
                });
            rt.flush();
        }
        match deploy_applocker(sys, &plan) {
            Ok(()) => {
                *dep = Some(key);
                APPLOCKER_ON.store(true, Ordering::SeqCst);
                WDAC_ACTIVE.store(cfg.mode == Mode::Enforce, Ordering::SeqCst);
            }
            Err(e) => {
                WDAC_ACTIVE.store(false, Ordering::SeqCst);
                problems.push(format!(
                    "AppLocker: {e}; programs are ended as they start instead"
                ));
            }
        }
    } else {
        let undo = rt
            .book
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .applocker
            .clone();
        if let Some(undo) = undo {
            match remove_applocker(sys, &undo) {
                Ok(()) => {
                    rt.book.lock().unwrap_or_else(|e| e.into_inner()).applocker = None;
                    rt.flush();
                    *AL_DEPLOYED.lock().unwrap_or_else(|e| e.into_inner()) = None;
                }
                Err(e) => problems.push(format!("removing the AppLocker policy: {e}")),
            }
        }
        APPLOCKER_ON.store(false, Ordering::SeqCst);
    }
    problems
}

// =============================================================================================
// Identity
// =============================================================================================

#[derive(Debug, Deserialize, Default)]
struct PsInfo {
    path: String,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    product: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    original: Option<String>,
    #[serde(default)]
    family: Option<String>,
}

/// The organisation (O=) of a certificate subject, else its common name (CN=).
pub fn publisher_of(subject: &str) -> Option<String> {
    let field = |key: &str| {
        let mut out = None;
        let mut rest = subject;
        while let Some(i) = rest.find(key) {
            let before = rest[..i].trim_end();
            if before.is_empty() || before.ends_with(',') {
                let v = &rest[i + key.len()..];
                let v = if let Some(stripped) = v.strip_prefix('"') {
                    stripped.split('"').next().unwrap_or("")
                } else {
                    v.split(',').next().unwrap_or("")
                };
                out = Some(v.trim().to_string());
                break;
            }
            rest = &rest[i + key.len()..];
        }
        out
    };
    field("O=")
        .or_else(|| field("CN="))
        .filter(|s| !s.is_empty())
}

fn common_name(subject: &str) -> Option<String> {
    subject.split(',').find_map(|p| {
        p.trim()
            .strip_prefix("CN=")
            .map(|v| v.trim_matches('"').trim().to_string())
    })
}

/// Folders standard users can't write: everything else counts as user-writable.
pub fn user_writable_path(path: &str) -> bool {
    let p = path.replace('/', "\\").to_ascii_lowercase();
    let windir = std::env::var("SystemRoot")
        .unwrap_or_else(|_| r"C:\Windows".into())
        .to_ascii_lowercase();
    let program_data = std::env::var("ProgramData")
        .unwrap_or_else(|_| r"C:\ProgramData".into())
        .to_ascii_lowercase();
    let safe = [
        format!("{windir}\\"),
        // Microsoft Defender's platform updates (only SYSTEM writes there).
        format!("{program_data}\\microsoft\\windows defender\\platform\\"),
        r"c:\program files\".into(),
        r"c:\program files (x86)\".into(),
    ];
    // Windows' own writable spots inside the system folder.
    let unsafe_inside = [
        format!("{windir}\\temp\\"),
        format!("{windir}\\tasks\\"),
        format!("{windir}\\tracing\\"),
    ];
    if unsafe_inside.iter().any(|u| p.starts_with(u.as_str())) {
        return true;
    }
    !safe.iter().any(|s| p.starts_with(s.as_str()))
}

pub fn identity_from(
    info: &PsInfoPub,
    sha256: Option<String>,
    own_dir: Option<&Path>,
) -> ProgramIdentity {
    let signed = info.status.as_deref() == Some("Valid");
    let subject = info.subject.clone().unwrap_or_default();
    let cn = common_name(&subject).unwrap_or_default();
    let path = info.path.clone();
    let lower = path.to_ascii_lowercase();
    // The agent's own folder, or a file signed and named MyDM: a product name alone proves
    // nothing (any program can claim it; found on the Windows 11 lab VM, 2 Dec 2026).
    let mydm = own_dir
        .is_some_and(|d| lower.starts_with(&d.to_string_lossy().to_ascii_lowercase()))
        || (signed
            && info
                .product
                .as_deref()
                .is_some_and(|p| p.starts_with("MyDM")));
    ProgramIdentity {
        file_name: info.original.clone().filter(|o| !o.is_empty()).or_else(|| {
            Path::new(&path)
                .file_name()
                .map(|f| f.to_string_lossy().to_string())
        }),
        sha256,
        signed,
        publisher: if signed { publisher_of(&subject) } else { None },
        product: info
            .product
            .clone()
            .filter(|p| !p.trim().is_empty())
            .map(|p| p.trim().to_string()),
        version: info.version.clone().filter(|v| !v.is_empty()),
        package_family: info.family.clone().filter(|f| !f.is_empty()),
        // Windows itself, and Microsoft Defender's platform updates kept outside the Windows folder.
        system: signed
            && (cn == "Microsoft Windows"
                || (publisher_of(&subject).as_deref() == Some("Microsoft Corporation")
                    && lower.contains(r"\microsoft\windows defender\platform\")
                    && !user_writable_path(&path))),
        mydm,
        user_writable: user_writable_path(&path),
        path: Some(path),
        ..Default::default()
    }
}

/// What PowerShell reports about one file (public for tests).
#[derive(Debug, Clone, Default)]
pub struct PsInfoPub {
    pub path: String,
    pub status: Option<String>,
    pub subject: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub original: Option<String>,
    pub family: Option<String>,
}

/// Signer, product and version of files listed one per line in a file. Uses no .NET type
/// literals, so it also runs in PowerShell's Constrained Language Mode, which App Control for
/// Business turns on in enforce mode (found on the Windows 11 lab VM, 2 Dec 2026).
const PS_INFO: &str = r#"$ErrorActionPreference = 'SilentlyContinue'
$out = foreach ($p in (Get-Content -LiteralPath $env:MYDM_PATHS)) {
  if (-not $p) { continue }
  $s = Get-AuthenticodeSignature -LiteralPath $p
  $v = (Get-Item -LiteralPath $p).VersionInfo
  $fam = $null
  if ($p -like '*\WindowsApps\*') {
    $dir = Split-Path $p -Parent
    $pkg = Get-AppxPackage -AllUsers | Where-Object { $dir -like ($_.InstallLocation + '*') } | Select-Object -First 1
    if ($pkg) { $fam = $pkg.PackageFamilyName }
  }
  New-Object -TypeName psobject -Property @{ path = "$p"; status = "$($s.Status)"; subject = "$($s.SignerCertificate.Subject)";
    product = "$($v.ProductName)"; version = "$($v.FileVersionRaw)"; original = "$($v.OriginalFilename)"; family = $fam }
}
@($out) | ConvertTo-Json -Compress -Depth 3 | Set-Content -LiteralPath $env:MYDM_OUT -Encoding UTF8"#;

/// The work folder for files the agent hands to PowerShell and Windows' tools.
fn work_dir() -> PathBuf {
    let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    PathBuf::from(base).join("MyDM").join("app-control")
}

pub(crate) fn ps_infos(paths: &[String]) -> Vec<PsInfoPub> {
    if paths.is_empty() {
        return vec![];
    }
    let dir = work_dir();
    let _ = std::fs::create_dir_all(&dir);
    let list = dir.join(format!("paths-{}.txt", std::process::id()));
    if std::fs::write(&list, paths.join("\r\n")).is_err() {
        return vec![];
    }
    // The answer goes to a UTF-8 file: the console's code page would garble product names.
    let answer = dir.join(format!("info-{}.json", std::process::id()));
    let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", PS_INFO])
        .env("MYDM_PATHS", &list)
        .env("MYDM_OUT", &answer)
        .output();
    let _ = std::fs::remove_file(&list);
    if out.is_err() {
        return vec![];
    }
    let raw = std::fs::read(&answer).unwrap_or_default();
    let _ = std::fs::remove_file(&answer);
    let text = decode_xml(&raw);
    let v: serde_json::Value = serde_json::from_str(text.trim()).unwrap_or(serde_json::Value::Null);
    let arr = match v {
        serde_json::Value::Array(a) => a,
        serde_json::Value::Object(_) => vec![v],
        _ => vec![],
    };
    arr.into_iter()
        .filter_map(|x| serde_json::from_value::<PsInfo>(x).ok())
        .map(|i| PsInfoPub {
            path: i.path,
            status: i.status,
            subject: i.subject,
            product: i.product,
            version: i.version,
            original: i.original,
            family: i.family,
        })
        .collect()
}

pub(crate) fn sha256_file(path: &Path) -> Option<String> {
    let mut f = std::fs::File::open(path).ok()?;
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => h.update(&buf[..n]),
            Err(_) => return None,
        }
    }
    Some(hex::encode(h.finalize()))
}

/// Programs seen on this PC: path → identity, for App Control rules built from local files.
static SEEN: Mutex<BTreeMap<String, ProgramIdentity>> = Mutex::new(BTreeMap::new());

// =============================================================================================
// The process watch
// =============================================================================================

fn watch(rt: Arc<Runtime>, stop: Arc<AtomicBool>) {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
    let own_dir = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(Path::to_path_buf));
    let mut sys = System::new();
    let refresh = ProcessRefreshKind::nothing()
        .with_exe(UpdateKind::OnlyIfNotSet)
        .with_user(UpdateKind::OnlyIfNotSet);
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);
    // Programs already running when the watch starts are recorded, not ended.
    let mut known: HashSet<sysinfo::Pid> = HashSet::new();
    let mut first = true;
    let mut cache: HashMap<(String, u64, SystemTime), ProgramIdentity> = HashMap::new();
    let mut trust = TRUST_CHANGES.load(Ordering::SeqCst);
    let mut last_flush = Instant::now();
    let mut last_events = Utc::now();
    while !stop.load(Ordering::SeqCst) {
        sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);
        let mut new: Vec<(sysinfo::Pid, PathBuf, Option<String>)> = vec![];
        let alive: HashSet<sysinfo::Pid> = sys.processes().keys().copied().collect();
        for (pid, p) in sys.processes() {
            if known.contains(pid) {
                continue;
            }
            if let Some(exe) = p.exe() {
                new.push((
                    *pid,
                    exe.to_path_buf(),
                    session_of(pid.as_u32()).map(|s| format!("session:{s}")),
                ));
            }
        }
        known.retain(|p| alive.contains(p));
        // Another set of trusted roots: what was known about signatures may be wrong now.
        let changes = TRUST_CHANGES.load(Ordering::SeqCst);
        if changes != trust {
            trust = changes;
            cache.clear();
        }
        // Identify files not seen before (one PowerShell call per tick for all of them).
        let mut unknown: Vec<String> = vec![];
        for (_, exe, _) in &new {
            let key = file_key(exe);
            if key.as_ref().is_some_and(|k| !cache.contains_key(k))
                && !unknown.contains(&exe.to_string_lossy().to_string())
            {
                unknown.push(exe.to_string_lossy().to_string());
            }
        }
        if !unknown.is_empty() {
            for info in ps_infos(&unknown) {
                let path = PathBuf::from(&info.path);
                let id = identity_from(&info, sha256_file(&path), own_dir.as_deref());
                if let Some(k) = file_key(&path) {
                    cache.insert(k, id.clone());
                }
                SEEN.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(info.path.clone(), id);
            }
            if cache.len() > 20_000 {
                cache.clear();
            }
        }
        let wdac = WDAC_ACTIVE.load(Ordering::SeqCst);
        for (pid, exe, user) in new {
            known.insert(pid);
            let Some(id) = file_key(&exe).and_then(|k| cache.get(&k).cloned()) else {
                continue;
            };
            if first {
                // Already running: counted for training, never ended.
                let cfg = rt.config();
                if cfg.record && !(id.system || id.mydm) {
                    let mut c = cfg.clone();
                    c.mode = Mode::Train;
                    super::decide_and_record(&rt, &c, &id, None, None, None, "watch", Utc::now());
                }
                continue;
            }
            let facts = run_facts(&sys, pid, &exe, &cache);
            let c = rt.check_with(
                &id,
                Some(&facts),
                user.clone(),
                None,
                if wdac { "wdac" } else { "watch" },
                Utc::now(),
            );
            if c.block && !wdac {
                if let Some(p) = sys.process(pid) {
                    let _ = p.kill();
                    tracing::info!(path = %exe.display(), "program ended by app control");
                }
            }
        }
        first = false;
        // What App Control blocked or would block since the last look (training, audit and
        // enforce all run with a policy where App Control can be used).
        let cfg = rt.config();
        if cfg.mode != Mode::Off || cfg.record {
            let since = last_events;
            last_events = Utc::now();
            let al = APPLOCKER_ON.load(Ordering::SeqCst);
            let tag = if al { "applocker" } else { "wdac" };
            let events = if al {
                applocker_events(since)
            } else {
                ci_events(since)
            };
            if !events.is_empty() {
                tracing::info!(events = events.len(), first = ?events.first(), tag, "app control: Windows events");
            }
            let missing: Vec<String> = {
                let seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
                let mut m: Vec<String> = events
                    .iter()
                    .map(|(p, _)| p.clone())
                    .filter(|p| {
                        !p.starts_with(r"\Device\")
                            && !seen.contains_key(p)
                            && !seen.keys().any(|k| k.eq_ignore_ascii_case(p))
                    })
                    .collect();
                m.sort();
                m.dedup();
                m
            };
            for info in ps_infos(&missing) {
                let path = PathBuf::from(&info.path);
                let id = identity_from(&info, sha256_file(&path), own_dir.as_deref());
                SEEN.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(info.path.clone(), id);
            }
            let now = Utc::now();
            for (path, audit) in events {
                let p = seen_get(&path).unwrap_or_else(|| ProgramIdentity {
                    sha256: sha256_file(Path::new(&path)),
                    file_name: Path::new(&path)
                        .file_name()
                        .map(|f| f.to_string_lossy().to_string()),
                    user_writable: user_writable_path(&path),
                    path: Some(path.clone()),
                    ..Default::default()
                });
                if p.system || p.mydm {
                    continue;
                }
                if !audit {
                    rt.record_os_block(&p, None, None, false, tag, now);
                } else if cfg.mode == Mode::Audit {
                    rt.record_os_block(&p, None, None, true, tag, now);
                } else if cfg.record {
                    // Training: a run App Control saw that the watch may have missed.
                    rt.observe(&cfg.with_origin(&p), false, now);
                }
            }
        }
        if last_flush.elapsed() > Duration::from_secs(60) {
            rt.flush();
            last_flush = Instant::now();
            tracing::debug!(mode = ?rt.config().mode, "app control watch alive");
        }
        std::thread::sleep(TICK);
    }
    rt.flush();
}

/// A program seen here by its path (AppLocker's logs may change the case).
fn seen_get(path: &str) -> Option<ProgramIdentity> {
    let seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    seen.get(path).cloned().or_else(|| {
        seen.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(path))
            .map(|(_, v)| v.clone())
    })
}

/// AppLocker's blocked and would-block events since a time, from its three logs.
fn applocker_events(since: chrono::DateTime<Utc>) -> Vec<(String, bool)> {
    let mut out = vec![];
    for (log, audit, block) in super::applocker::LOGS {
        let q = format!(
            "/q:*[System[(EventID={audit} or EventID={block}) and TimeCreated[@SystemTime>='{}']]]",
            since.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
        );
        if let Ok(o) = std::process::Command::new("wevtutil.exe")
            .args(["qe", log, &q, "/f:xml", "/c:500"])
            .output()
        {
            out.extend(super::applocker::parse_events(&String::from_utf8_lossy(
                &o.stdout,
            )));
        }
    }
    out
}

/// The desktop session a process runs in (the tray asks as `session:<n>`).
fn session_of(pid: u32) -> Option<u32> {
    extern "system" {
        fn ProcessIdToSessionId(pid: u32, session: *mut u32) -> i32;
    }
    let mut s = 0u32;
    // SAFETY: writes one u32.
    (unsafe { ProcessIdToSessionId(pid, &mut s) } != 0).then_some(s)
}

/// What quiet reporting's guard rails need about a run (`mdm_core::quiet`). Whatever can't be
/// read counts against quieting: an unreadable token is taken as elevated.
fn run_facts(
    sys: &sysinfo::System,
    pid: sysinfo::Pid,
    exe: &Path,
    cache: &HashMap<(String, u64, SystemTime), ProgramIdentity>,
) -> super::RunFacts {
    let proc_ = sys.process(pid);
    let elevated = token_elevated(pid.as_u32()).unwrap_or(true);
    let started_as = match session_of(pid.as_u32()) {
        Some(0) | None => super::StartedAs::Service,
        Some(_) => super::StartedAs::Interactive,
    };
    let profile = proc_
        .and_then(|p| p.user_id())
        .and_then(|u| profile_of_sid(&u.to_string()));
    let path = exe.to_string_lossy().replace('\\', "/").to_lowercase();
    let location = location_of(&path, exe, profile.as_deref());
    // A file in another user's profile run by this user (or the other way round).
    let other_account = profile.as_deref().is_some_and(|pr| {
        let pr = pr.replace('\\', "/").to_lowercase();
        let users = pr
            .rsplit_once('/')
            .map(|(d, _)| d.to_string())
            .unwrap_or_default();
        !users.is_empty()
            && path.starts_with(&format!("{users}/"))
            && !path.starts_with(&format!("{pr}/"))
    });
    let parent = proc_
        .and_then(|p| p.parent())
        .and_then(|pp| sys.process(pp))
        .and_then(|pp| pp.exe())
        .and_then(file_key)
        .and_then(|k| cache.get(&k).cloned());
    super::RunFacts {
        elevated,
        other_account,
        started_as,
        parent,
        profile,
        location,
    }
}

/// Whether the process runs with an elevated (administrator) token.
fn token_elevated(pid: u32) -> Option<bool> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    // SAFETY: handles are checked and closed; GetTokenInformation writes one TOKEN_ELEVATION.
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut t: HANDLE = std::ptr::null_mut();
        let ok = OpenProcessToken(h, TOKEN_QUERY, &mut t) != 0;
        CloseHandle(h);
        if !ok {
            return None;
        }
        let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        let ok = GetTokenInformation(
            t,
            TokenElevation,
            &mut e as *mut _ as *mut core::ffi::c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        ) != 0;
        CloseHandle(t);
        ok.then_some(e.TokenIsElevated != 0)
    }
}

/// A user's profile folder from their SID (`ProfileList`), `%SystemDrive%` expanded.
pub(crate) fn profile_of_sid(sid: &str) -> Option<String> {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    if !sid.starts_with("S-1-5-21-") && !sid.starts_with("S-1-12-1-") {
        return None; // system and service accounts have no user profile to build in
    }
    let k = winreg::RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(format!(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}"
        ))
        .ok()?;
    let p: String = k.get_value("ProfileImagePath").ok()?;
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    Some(p.replace("%SystemDrive%", &drive))
}

/// Downloads, temporary folders, network shares and removable drives (normalised path).
fn location_of(path: &str, exe: &Path, profile: Option<&str>) -> super::Location {
    if path.starts_with("//") {
        return super::Location::Network;
    }
    if let Some(pr) = profile {
        let pr = pr.replace('\\', "/").to_lowercase();
        if path.starts_with(&format!("{pr}/downloads/")) {
            return super::Location::Downloads;
        }
        if path.starts_with(&format!("{pr}/appdata/local/temp/")) {
            return super::Location::Temp;
        }
    }
    if path.contains("/windows/temp/") {
        return super::Location::Temp;
    }
    match drive_type(exe) {
        Some(2) => super::Location::Removable, // DRIVE_REMOVABLE
        Some(4) => super::Location::Network,   // DRIVE_REMOTE
        _ => super::Location::Normal,
    }
}

fn drive_type(exe: &Path) -> Option<u32> {
    use std::os::windows::ffi::OsStrExt;
    extern "system" {
        fn GetDriveTypeW(root: *const u16) -> u32;
    }
    let s = exe.to_string_lossy();
    let root = s.get(..3).filter(|r| r.as_bytes().get(1) == Some(&b':'))?;
    let w: Vec<u16> = std::ffi::OsStr::new(root)
        .encode_wide()
        .chain([0])
        .collect();
    // SAFETY: a NUL-terminated wide string.
    Some(unsafe { GetDriveTypeW(w.as_ptr()) })
}

fn file_key(p: &Path) -> Option<(String, u64, SystemTime)> {
    let m = std::fs::metadata(p).ok()?;
    Some((
        p.to_string_lossy().to_ascii_lowercase(),
        m.len(),
        m.modified().ok()?,
    ))
}

/// Code Integrity events since a time: (file path, audit-only). Read with `wevtutil`, which needs
/// no PowerShell (App Control's enforce mode puts PowerShell in Constrained Language Mode).
fn ci_events(since: chrono::DateTime<Utc>) -> Vec<(String, bool)> {
    let query = format!(
        "*[System[(EventID=3076 or EventID=3077) and TimeCreated[@SystemTime>='{}']]]",
        since.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
    );
    let q = format!("/q:{query}");
    let Ok(out) = std::process::Command::new("wevtutil.exe")
        .args(["qe", CI_LOG, &q, "/f:xml", "/c:500"])
        .output()
    else {
        return vec![];
    };
    parse_ci_events(&String::from_utf8_lossy(&out.stdout))
        .into_iter()
        .map(|(p, audit)| (dos_path(&p), audit))
        .collect()
}

/// `(File Name, audit)` from wevtutil's XML (one `<Event>` after another, no root element).
pub fn parse_ci_events(xml: &str) -> Vec<(String, bool)> {
    let mut out = vec![];
    for ev in xml.split("<Event ").skip(1) {
        let id = ev
            .split("<EventID")
            .nth(1)
            .and_then(|r| r.split_once('>'))
            .and_then(|(_, r)| r.split('<').next())
            .and_then(|n| n.trim().parse::<u32>().ok());
        let file = ev
            .split("Name='File Name'>")
            .nth(1)
            .or_else(|| ev.split("Name=\"File Name\">").nth(1))
            .and_then(|r| r.split('<').next())
            .map(xml_unescape);
        if let (Some(id), Some(file)) = (id, file) {
            if id == 3076 || id == 3077 {
                out.push((file, id == 3076));
            }
        }
    }
    out
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// `\Device\HarddiskVolume3\Tools\x.exe` → `C:\Tools\x.exe` where the volume is known.
pub(crate) fn dos_path(p: &str) -> String {
    if !p.starts_with(r"\Device\") {
        return p.to_string();
    }
    for letter in b'C'..=b'Z' {
        let drive = format!("{}:", letter as char);
        if let Some(dev) = query_dos_device(&drive) {
            if let Some(rest) = p.strip_prefix(&dev) {
                return format!("{drive}{rest}");
            }
        }
    }
    p.to_string()
}

fn query_dos_device(drive: &str) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    extern "system" {
        fn QueryDosDeviceW(name: *const u16, target: *mut u16, max: u32) -> u32;
    }
    let name: Vec<u16> = std::ffi::OsStr::new(drive)
        .encode_wide()
        .chain([0])
        .collect();
    let mut buf = vec![0u16; 1024];
    // SAFETY: NUL-terminated name, buffer of the stated size.
    let n = unsafe { QueryDosDeviceW(name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if n == 0 {
        return None;
    }
    let end = buf.iter().position(|c| *c == 0).unwrap_or(n as usize);
    Some(String::from_utf16_lossy(&buf[..end]))
}

// =============================================================================================
// App Control for Business policy
// =============================================================================================

/// What goes into the policy, from the merged lists and the programs seen on this PC.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Plan {
    pub allow_list: bool,
    pub audit: bool,
    /// Files on this PC that allow (or deny) entries match: a FilePublisher rule (hash fallback)
    /// is made from each.
    pub allow_files: Vec<String>,
    pub deny_files: Vec<String>,
    pub allow_paths: Vec<String>,
    pub deny_paths: Vec<String>,
    pub allow_families: Vec<String>,
    pub deny_families: Vec<String>,
    /// Files of `allow_files`/`deny_files` matched by a publisher entry without a product
    /// (AppLocker then allows or blocks any product of that publisher).
    pub wide_files: Vec<String>,
    /// Programs of apps that update themselves: App Control allows their product (or, with an
    /// entry for the whole publisher, the signer) in any newer file.
    pub product_files: Vec<String>,
    pub publisher_files: Vec<String>,
    /// Their folders, for App Control only: it checks libraries too, and those often name another
    /// product or none. AppLocker checks none, so there a folder would only let planted programs run.
    pub update_paths: Vec<String>,
    /// Packages being installed: their signer and product are allowed until the round ends.
    pub installing_files: Vec<String>,
    /// The agent's own folder, always allowed.
    pub own_dir: Option<String>,
    /// Programs that installs of allowed catalog apps wrote outside those folders, by
    /// Authenticode hash (crate::install_trace).
    pub allow_hashes: Vec<super::applocker::Hashed>,
    /// Which root and blocked certificates Windows had: the rules of a file whose signature it no
    /// longer accepts name the file's hash, so another set of roots needs another policy.
    pub trust: String,
}

impl Plan {
    pub fn key(&self) -> String {
        format!("{self:?}")
    }
}

/// Builds the plan from the merged lists and what was seen here.
pub fn plan_from(
    cfg: &Config,
    seen: &BTreeMap<String, ProgramIdentity>,
    own_dir: Option<String>,
) -> Plan {
    let mut p = Plan {
        allow_list: cfg.eff.allow_list,
        audit: cfg.mode != Mode::Enforce,
        own_dir,
        ..Default::default()
    };
    let files_for = |rule: &Rule| -> Vec<String> {
        seen.iter()
            .filter(|(_, id)| !id.system && !id.mydm && rule.matches(id))
            .map(|(path, _)| path.clone())
            .collect()
    };
    let mut add = |entries: &[mdm_core::app_control::Entry], allow: bool| {
        for e in entries {
            match e.rule.kind {
                RuleKind::Path => {
                    if let Some(x) = &e.rule.path {
                        // App Control path rules: a folder ends in `\*`.
                        let x = if x.ends_with('\\') || x.ends_with('/') {
                            format!("{x}*")
                        } else {
                            x.clone()
                        };
                        if allow {
                            p.allow_paths.push(x)
                        } else {
                            p.deny_paths.push(x)
                        }
                    }
                }
                RuleKind::PackageFamily => {
                    if let Some(f) = &e.rule.package_family {
                        if allow {
                            p.allow_families.push(f.clone())
                        } else {
                            p.deny_families.push(f.clone())
                        }
                    }
                }
                // Apps MyDM installed: their own programs and packages (crate::app_origin).
                RuleKind::Origin if allow => {
                    if let Some(app) = e.rule.app_id {
                        let (folders, packages) = cfg.origins.places(app);
                        p.allow_paths
                            .extend(folders.iter().map(|f| format!(r"{f}\*")));
                        if cfg.installing.contains(&app) {
                            p.installing_files.extend(packages.iter().cloned());
                            let known = cfg.origins.apps.iter().filter(|a| a.app_id == app);
                            p.allow_paths.extend(
                                known.flat_map(|a| a.folders.iter().map(|f| format!(r"{f}\*"))),
                            );
                        }
                        p.allow_files.extend(packages);
                        p.allow_hashes
                            .extend(cfg.origins.traced(app).map(super::applocker::Hashed::from));
                    }
                }
                RuleKind::Publisher | RuleKind::Hash => {
                    let files = files_for(&e.rule);
                    // A library, or a program nobody started yet, in an app's folder.
                    if allow && e.rule.kind == RuleKind::Hash {
                        let sha = e.rule.sha256.as_deref().unwrap_or_default();
                        p.allow_hashes.extend(
                            cfg.origins
                                .unexplained
                                .iter()
                                .filter(|t| t.sha256.eq_ignore_ascii_case(sha))
                                .map(super::applocker::Hashed::from),
                        );
                    }
                    if e.rule.kind == RuleKind::Publisher && e.rule.product.is_none() {
                        p.wide_files.extend(files.iter().cloned());
                    }
                    if allow && e.rule.self_update {
                        // What its updater unpacks, as its approved installer did.
                        if let Some(h) = e.rule.app_id.and_then(|a| cfg.origins.helpers.get(&a)) {
                            p.allow_hashes
                                .extend(h.iter().map(super::applocker::Hashed::from));
                        }
                        p.update_paths
                            .extend(files.iter().filter_map(|f| update_folder(f)));
                        if e.rule.product.is_some() {
                            p.product_files.extend(files.iter().cloned());
                        } else {
                            p.publisher_files.extend(files.iter().cloned());
                        }
                    }
                    if allow {
                        p.allow_files.extend(files)
                    } else {
                        p.deny_files.extend(files)
                    }
                }
                _ => {}
            }
        }
    };
    if p.allow_list {
        add(&cfg.eff.allow, true);
        for x in &cfg.exceptions {
            add(
                &[mdm_core::app_control::Entry {
                    id: "exception".into(),
                    name: x.name.clone(),
                    action: mdm_core::app_control::Action::Allow,
                    rule: x.rule.clone(),
                    app_key: None,
                    notify_on_use: false,
                    notify_on_block: false,
                }],
                true,
            );
        }
    }
    add(&cfg.eff.block, false);
    for v in [
        &mut p.allow_files,
        &mut p.deny_files,
        &mut p.allow_paths,
        &mut p.deny_paths,
        &mut p.allow_families,
        &mut p.deny_families,
        &mut p.wide_files,
        &mut p.product_files,
        &mut p.publisher_files,
        &mut p.update_paths,
        &mut p.installing_files,
    ] {
        v.sort();
        v.dedup();
    }
    p.allow_hashes.sort();
    p.allow_hashes
        .dedup_by(|a, b| a.authenticode == b.authenticode);
    p
}

/// The folder a self-updating app's program runs from, as an App Control path: only one below
/// Program Files, which standard users can't write (App Control checks that again).
fn update_folder(path: &str) -> Option<String> {
    let dir = path.rsplit_once('\\')?.0;
    let low = dir.to_ascii_lowercase();
    let rest = low
        .strip_prefix(r"c:\program files\")
        .or_else(|| low.strip_prefix(r"c:\program files (x86)\"))?;
    let first = rest.split('\\').next().unwrap_or_default();
    let shared = ["", "common files", "windowsapps"];
    (!shared.contains(&first)).then(|| format!(r"{dir}\*"))
}

/// Programs of self-updating apps found earlier, one path per line: App Control's rules are made
/// from files, and after a restart nobody may have started them yet.
const UPDATERS: &str = "self-updating.txt";

/// Makes the programs of self-updating apps known before they start.
fn know_updaters(cfg: &Config) {
    if !cfg.eff.allow.iter().any(|e| e.rule.self_update) {
        return;
    }
    let mut paths: Vec<String> = std::fs::read_to_string(work_dir().join(UPDATERS))
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect();
    let root = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE);
    if let Ok(apps) = root.open_subkey(r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths") {
        for name in apps.enum_keys().flatten() {
            if let Ok(p) = apps
                .open_subkey(name)
                .and_then(|k| k.get_value::<String, _>(""))
            {
                paths.push(p.trim().trim_matches('"').to_string());
            }
        }
    }
    paths.retain(|p| Path::new(p).is_file() && seen_get(p).is_none());
    paths.sort();
    paths.dedup();
    let own = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(Path::to_path_buf));
    for info in ps_infos(&paths) {
        let id = identity_from(&info, sha256_file(Path::new(&info.path)), own.as_deref());
        SEEN.lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(info.path.clone(), id);
    }
}

/// The certificates that decide which signatures Windows accepts, as one hash.
fn trust_marker() -> String {
    let root = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE);
    let mut h = sha2::Sha256::new();
    for store in ["ROOT", "Disallowed"] {
        h.update(store);
        for base in [
            r"SOFTWARE\Microsoft\SystemCertificates",
            r"SOFTWARE\Policies\Microsoft\SystemCertificates",
        ] {
            if let Ok(k) = root.open_subkey(format!(r"{base}\{store}\Certificates")) {
                let mut names: Vec<String> = k.enum_keys().flatten().collect();
                names.sort();
                names.iter().for_each(|n| h.update(n));
            }
        }
    }
    hex::encode(h.finalize())
}

/// Counts the times Windows' trusted roots changed: the process watch then identifies programs
/// again, since a signature accepted before may be refused now (docs/design/rsa-code-signing.md).
static TRUST_CHANGES: AtomicU64 = AtomicU64::new(0);
static TRUST: Mutex<Option<String>> = Mutex::new(None);

/// Looks again at the signatures of the programs seen when the trusted roots changed.
fn recheck_signatures() -> String {
    let now = trust_marker();
    let mut held = TRUST.lock().unwrap_or_else(|e| e.into_inner());
    let changed = held.as_ref().is_some_and(|b| *b != now);
    if changed {
        TRUST_CHANGES.fetch_add(1, Ordering::SeqCst);
        let paths: Vec<String> = SEEN
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect();
        let own = std::env::current_exe()
            .ok()
            .and_then(|e| e.parent().map(Path::to_path_buf));
        for info in ps_infos(&paths) {
            let id = identity_from(&info, sha256_file(Path::new(&info.path)), own.as_deref());
            SEEN.lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(info.path.clone(), id);
        }
        tracing::info!(
            programs = paths.len(),
            "trusted roots changed: signatures checked again"
        );
    }
    *held = Some(now.clone());
    now
}

fn plan_policy(_rt: &Runtime, cfg: &Config) -> Plan {
    let trust = recheck_signatures();
    know_updaters(cfg);
    let seen = SEEN.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let own = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(|d| d.to_string_lossy().to_string()));
    let mut p = plan_from(cfg, &seen, own);
    p.trust = trust;
    let found: Vec<&str> = p
        .product_files
        .iter()
        .chain(&p.publisher_files)
        .map(String::as_str)
        .collect();
    if !found.is_empty() {
        let _ = std::fs::create_dir_all(work_dir());
        if let Err(e) = std::fs::write(work_dir().join(UPDATERS), found.join("\r\n")) {
            tracing::warn!(error = %e, "self-updating programs not remembered");
        }
    }
    if cfg.mode == Mode::Train {
        // Training: an audit policy that names nothing, so every program outside Windows is logged.
        p.allow_list = true;
        p.audit = true;
    }
    p
}

/// Step 1: the template plus rules for this PC's files; a file with a signature Windows refuses gets
/// a rule for its hash, never for its signer (lists read from files, so the script works
/// in Constrained Language Mode). `MYDM_WORK` names the folder.
pub fn policy_rules_script(plan: &Plan) -> String {
    let template = if plan.allow_list {
        "DefaultWindows_Enforced.xml"
    } else {
        "AllowAll.xml"
    };
    format!(
        r#"$ErrorActionPreference = 'Stop'
$work = $env:MYDM_WORK
$xml = Join-Path $work 'mydm-app-control.xml'
Copy-Item (Join-Path $env:windir 'schemas\CodeIntegrity\ExamplePolicies\{template}') $xml -Force
function lines($n) {{ $f = Join-Path $work $n; if (Test-Path -LiteralPath $f) {{ Get-Content -LiteralPath $f | Where-Object {{ $_ }} }} }}
function refused($f) {{ "$((Get-AuthenticodeSignature -LiteralPath $f).Status)" -notin 'Valid', 'NotSigned' }}
$rules = @()
foreach ($f in (lines 'allow-files.txt')) {{ if (Test-Path -LiteralPath $f) {{ if (refused $f) {{ $rules += New-CIPolicyRule -DriverFilePath $f -Level Hash }} else {{ $rules += New-CIPolicyRule -DriverFilePath $f -Level FilePublisher -Fallback Hash }} }} }}
foreach ($f in (lines 'allow-products.txt')) {{ if (Test-Path -LiteralPath $f) {{ if (refused $f) {{ $rules += New-CIPolicyRule -DriverFilePath $f -Level Hash }} else {{ $rules += New-CIPolicyRule -DriverFilePath $f -Level FilePublisher -SpecificFileNameLevel ProductName -Fallback Hash }} }} }}
foreach ($f in (lines 'allow-publishers.txt')) {{ if (Test-Path -LiteralPath $f) {{ if (refused $f) {{ $rules += New-CIPolicyRule -DriverFilePath $f -Level Hash }} else {{ $rules += New-CIPolicyRule -DriverFilePath $f -Level Publisher -Fallback Hash }} }} }}
foreach ($p in (lines 'allow-paths.txt')) {{ $rules += New-CIPolicyRule -FilePathRule $p }}
foreach ($fam in (lines 'allow-families.txt')) {{ $pkg = Get-AppxPackage -AllUsers | Where-Object PackageFamilyName -eq $fam | Select-Object -First 1; if ($pkg) {{ $rules += New-CIPolicyRule -Package $pkg }} }}
foreach ($f in (lines 'deny-files.txt')) {{ if (Test-Path -LiteralPath $f) {{ if (refused $f) {{ $rules += New-CIPolicyRule -DriverFilePath $f -Level Hash -Deny }} else {{ $rules += New-CIPolicyRule -DriverFilePath $f -Level FilePublisher -Fallback Hash -Deny }} }} }}
foreach ($p in (lines 'deny-paths.txt')) {{ $rules += New-CIPolicyRule -FilePathRule $p -Deny }}
foreach ($fam in (lines 'deny-families.txt')) {{ $pkg = Get-AppxPackage -AllUsers | Where-Object PackageFamilyName -eq $fam | Select-Object -First 1; if ($pkg) {{ $rules += New-CIPolicyRule -Package $pkg -Deny }} }}
if ($rules.Count -gt 0) {{ Merge-CIPolicy -PolicyPaths $xml -OutputFilePath $xml -Rules $rules | Out-Null }}
'ok'"#
    )
}

/// Step 3: options, version, compile and activate.
pub fn policy_activate_script(plan: &Plan, version: &str) -> String {
    format!(
        r#"$ErrorActionPreference = 'Stop'
$work = $env:MYDM_WORK
$xml = Join-Path $work 'mydm-app-control.xml'
$bin = Join-Path $work '{id}.cip'
Set-CIPolicyIdInfo -FilePath $xml -PolicyName 'MyDM app control'
foreach ($o in 0, 6, 9, 10, 16) {{ Set-RuleOption -FilePath $xml -Option $o }}
{audit_line}
Set-CIPolicyVersion -FilePath $xml -Version '{version}'
ConvertFrom-CIPolicy -XmlFilePath $xml -BinaryFilePath $bin | Out-Null
if (Get-Command CiTool.exe -ErrorAction SilentlyContinue) {{
  $r = CiTool.exe --update-policy $bin -json | Out-String
  if ($LASTEXITCODE -ne 0) {{ throw "CiTool: $r" }}
}} else {{
  $active = Join-Path $env:windir 'System32\CodeIntegrity\CiPolicies\Active'
  New-Item -ItemType Directory -Force -Path $active | Out-Null
  Copy-Item $bin (Join-Path $active '{id}.cip') -Force
  Invoke-CimMethod -Namespace root\Microsoft\Windows\CI -ClassName PS_UpdateAndCompareCIPolicy -MethodName Update -Arguments @{{ FilePath = (Join-Path $active '{id}.cip') }} | Out-Null
}}
'ok'"#,
        id = POLICY_ID,
        audit_line = if plan.audit {
            "Set-RuleOption -FilePath $xml -Option 3"
        } else {
            "Set-RuleOption -FilePath $xml -Option 3 -Delete"
        },
    )
}

/// Step 2 (here, not in PowerShell): our own policy id, and kernel drivers kept allowed so a
/// mistake can never stop Windows from starting.
pub fn edit_policy_xml(xml: &str, hashes: &[super::applocker::Hashed]) -> Result<String, String> {
    let mut x = xml.to_string();
    for tag in ["PolicyID", "BasePolicyID"] {
        let open = format!("<{tag}>");
        let close = format!("</{tag}>");
        let a = x.find(&open).ok_or(format!("the template has no {tag}"))? + open.len();
        let b = a + x[a..]
            .find(&close)
            .ok_or(format!("the template's {tag} isn't closed"))?;
        x.replace_range(a..b, POLICY_ID);
    }
    const KERNEL: &str = r#"<Allow ID="ID_ALLOW_MYDM_KERNEL" FriendlyName="Kernel drivers (MyDM keeps them allowed)" FileName="*" />"#;
    if !x.contains("ID_ALLOW_MYDM_KERNEL") {
        add_file_rules(
            &mut x,
            KERNEL,
            131,
            r#"<FileRuleRef RuleID="ID_ALLOW_MYDM_KERNEL" />"#,
        )?;
    }
    if !hashes.is_empty() && !x.contains("ID_ALLOW_MYDM_TRACE_") {
        let (mut rules, mut refs) = (String::new(), String::new());
        for (i, h) in hashes.iter().enumerate() {
            // Both, as New-CIPolicyRule writes them: Windows 11 refuses an unsigned program whose
            // SHA-256 alone is allowed.
            for (kind, hash) in [("SHA1", &h.sha1), ("SHA256", &h.authenticode)] {
                rules.push_str(&format!(
                    r#"<Allow ID="ID_ALLOW_MYDM_TRACE_{kind}_{i}" FriendlyName="MyDM installed {} {kind}" Hash="{}" />"#,
                    super::applocker::esc(&h.path),
                    hash.to_ascii_uppercase()
                ));
                refs.push_str(&format!(
                    r#"<FileRuleRef RuleID="ID_ALLOW_MYDM_TRACE_{kind}_{i}" />"#
                ));
            }
        }
        add_file_rules(&mut x, &rules, 12, &refs)?;
    }
    Ok(x)
}

/// Adds file rules and their references in a signing scenario (131 kernel, 12 programs).
/// The rules by product of packages being installed allow any version: makers leave the numeric
/// version of their helper programs alone (Firefox's service installer says 1.0.0.0).
pub fn any_version(xml: &str, packages: &[String]) -> String {
    const MIN: &str = r#"MinimumFileVersion=""#;
    let names: Vec<String> = packages
        .iter()
        .map(|p| format!(r#""{} FileAttribute""#, super::applocker::esc(p)).to_lowercase())
        .collect();
    let mut out = String::with_capacity(xml.len());
    for (i, part) in xml.split("<FileAttrib ").enumerate() {
        if i > 0 {
            out.push_str("<FileAttrib ");
        }
        let (tag, rest) = part.split_at(part.find('>').unwrap_or(0));
        let low = tag.to_lowercase();
        let ours = i > 0 && low.contains("productname=") && names.iter().any(|n| low.contains(n));
        match tag.split_once(MIN).filter(|_| ours) {
            Some((before, after)) => {
                let after = after.split_once('"').map_or("", |x| x.1);
                out.push_str(&format!(r#"{before}{MIN}0.0.0.0"{after}"#));
            }
            None => out.push_str(tag),
        }
        out.push_str(rest);
    }
    out
}

fn add_file_rules(x: &mut String, rules: &str, scenario: u32, refs: &str) -> Result<(), String> {
    if let Some(p) = x.find("</FileRules>") {
        x.insert_str(p, rules);
    } else if let Some(p) = x.find("<FileRules />") {
        x.replace_range(
            p..p + "<FileRules />".len(),
            &format!("<FileRules>{rules}</FileRules>"),
        );
    } else {
        return Err("the template has no FileRules".into());
    }
    let sc = x
        .find(&format!("Value=\"{scenario}\""))
        .ok_or(format!("the template has no signing scenario {scenario}"))?;
    let ps = sc
        + x[sc..]
            .find("<ProductSigners")
            .ok_or(format!("scenario {scenario} has no ProductSigners"))?;
    if x[ps..].starts_with("<ProductSigners />") {
        x.replace_range(
            ps..ps + "<ProductSigners />".len(),
            &format!("<ProductSigners><FileRulesRef>{refs}</FileRulesRef></ProductSigners>"),
        );
        return Ok(());
    }
    let end = ps
        + x[ps..]
            .find("</ProductSigners>")
            .ok_or(format!("scenario {scenario}'s ProductSigners isn't closed"))?;
    match x[ps..end].find("</FileRulesRef>") {
        Some(fr) => x.insert_str(ps + fr, refs),
        None => x.insert_str(end, &format!("<FileRulesRef>{refs}</FileRulesRef>")),
    }
    Ok(())
}

/// A version that only grows (hours since 2026).
fn policy_version() -> String {
    let base = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
        .expect("constant")
        .with_timezone(&Utc);
    format!(
        "10.0.{}.0",
        (Utc::now() - base).num_hours().clamp(0, 65_535)
    )
}

fn deploy(sys: &dyn Sys, plan: &Plan) -> Result<(), String> {
    let work = work_dir();
    std::fs::create_dir_all(&work).map_err(|e| e.to_string())?;
    let own = plan
        .own_dir
        .clone()
        .map(|d| format!("{}\\*", d.trim_end_matches('\\')));
    let mut allow_paths = plan.allow_paths.clone();
    allow_paths.extend(plan.update_paths.iter().cloned());
    if plan.allow_list {
        allow_paths.extend(own);
    }
    let mut products = plan.product_files.clone();
    products.extend(plan.installing_files.iter().cloned());
    for (name, list) in [
        ("allow-files.txt", &plan.allow_files),
        ("allow-products.txt", &products),
        ("allow-publishers.txt", &plan.publisher_files),
        ("allow-paths.txt", &allow_paths),
        ("allow-families.txt", &plan.allow_families),
        ("deny-files.txt", &plan.deny_files),
        ("deny-paths.txt", &plan.deny_paths),
        ("deny-families.txt", &plan.deny_families),
    ] {
        std::fs::write(work.join(name), list.join("\r\n")).map_err(|e| e.to_string())?;
    }
    let ps = |script: &str| -> Result<(), String> {
        let o = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .env("MYDM_WORK", &work)
            .output()
            .map_err(|e| e.to_string())?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        if o.status.success() && text.contains("ok") {
            Ok(())
        } else {
            Err(text.chars().take(500).collect())
        }
    };
    let _ = sys;
    ps(&policy_rules_script(plan))?;
    let xml_path = work.join("mydm-app-control.xml");
    let raw = std::fs::read(&xml_path).map_err(|e| e.to_string())?;
    let text = decode_xml(&raw);
    let edited = edit_policy_xml(&text, &plan.allow_hashes)?;
    let edited = any_version(&edited, &plan.installing_files);
    std::fs::write(&xml_path, edited.as_bytes()).map_err(|e| e.to_string())?;
    ps(&policy_activate_script(plan, &policy_version()))?;
    tracing::info!(
        audit = plan.audit,
        allow_list = plan.allow_list,
        "App Control policy active"
    );
    Ok(())
}

// =============================================================================================
// AppLocker
// =============================================================================================

/// Step 1 of an AppLocker deploy: Windows' own rules for this PC's files (publisher, else
/// Authenticode hash; the hash alone for a signature Windows refuses, in `<group>-hash.xml`), one
/// XML per group, and the packaged apps of listed families. Lists come
/// in files and only cmdlets are used, so it runs in Constrained Language Mode.
pub const AL_RULES_SCRIPT: &str = r#"$ErrorActionPreference = 'Stop'
$work = $env:MYDM_WORK
function lines($n) { $f = Join-Path $work $n; if (Test-Path -LiteralPath $f) { @(Get-Content -LiteralPath $f | Where-Object { $_ } | ForEach-Object { "$_" }) } else { @() } }
foreach ($n in 'al-allow', 'al-allow-wide', 'al-deny', 'al-deny-wide') {
  $all = @(lines "$n.txt" | Where-Object { Test-Path -LiteralPath $_ })
  $refused = @($all | Where-Object { "$((Get-AuthenticodeSignature -LiteralPath $_).Status)" -notin 'Valid', 'NotSigned' })
  foreach ($kind in '', '-hash') {
    $out = Join-Path $work "$n$kind.xml"
    if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Force }
    if ($kind) { $files = $refused; $types = @('Hash') } else { $files = @($all | Where-Object { $refused -notcontains $_ }); $types = @('Publisher', 'Hash') }
    if ($files.Count -gt 0) {
      $x = Get-AppLockerFileInformation -Path $files | New-AppLockerPolicy -RuleType $types -User Everyone -IgnoreMissingFileInformation -Xml
      Set-Content -LiteralPath $out -Value "$x" -Encoding UTF8
    }
  }
}
$fams = foreach ($l in (lines 'al-families.txt')) {
  $f = $l.Substring(2)
  $pkg = Get-AppxPackage -AllUsers | Where-Object PackageFamilyName -eq $f | Select-Object -First 1
  if ($pkg) { $l.Substring(0, 1) + '|' + $pkg.Name + '|' + $pkg.Publisher }
}
Set-Content -LiteralPath (Join-Path $work 'al-families-out.txt') -Value @($fams) -Encoding UTF8
'ok'"#;

/// Step 2: keep the policy that was there, start the Application Identity service, set ours and
/// check Windows uses it.
pub const AL_APPLY_SCRIPT: &str = r#"$ErrorActionPreference = 'Stop'
$work = $env:MYDM_WORK
$before = Join-Path $work 'applocker-before.xml'
if (-not (Test-Path -LiteralPath $before)) {
  $old = Get-AppLockerPolicy -Local -Xml
  Set-Content -LiteralPath $before -Value "$old" -Encoding UTF8
}
sc.exe start AppIDSvc | Out-Null
Set-AppLockerPolicy -XmlPolicy (Join-Path $work 'mydm-applocker.xml')
$eff = Get-AppLockerPolicy -Effective -Xml
if ("$eff" -notlike '*MyDM app control*') {
  gpupdate.exe /target:computer /force | Out-Null
  $eff = Get-AppLockerPolicy -Effective -Xml
  if ("$eff" -notlike '*MyDM app control*') { throw 'the policy is set but Windows does not use it' }
}
'ok'"#;

/// Puts back the policy that was there before (or none).
pub const AL_REMOVE_SCRIPT: &str = r#"$ErrorActionPreference = 'Stop'
$work = $env:MYDM_WORK
$before = Join-Path $work 'applocker-before.xml'
$empty = Join-Path $work 'applocker-empty.xml'
if ((Test-Path -LiteralPath $before) -and ((Get-Content -LiteralPath $before -Raw) -like '*RuleCollection*')) {
  Set-AppLockerPolicy -XmlPolicy $before
} else {
  Set-AppLockerPolicy -XmlPolicy $empty
}
if (Test-Path -LiteralPath $before) { Remove-Item -LiteralPath $before -Force }
'ok'"#;

fn run_ps(script: &str, work: &Path) -> Result<(), String> {
    let o = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("MYDM_WORK", work)
        .output()
        .map_err(|e| e.to_string())?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    if o.status.success() && text.trim_end().ends_with("ok") {
        Ok(())
    } else {
        Err(text.chars().take(500).collect())
    }
}

/// The Application Identity service: a protected service, so `sc.exe config` is refused even to
/// administrators; its start type is set in the registry (found on the Windows 11 lab VM).
const APPIDSVC_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Services\AppIDSvc";

/// The Application Identity service's start type (2 auto, 3 demand, 4 disabled).
fn appidsvc_start(sys: &dyn Sys) -> Option<u32> {
    match sys.reg_get(APPIDSVC_KEY, "Start") {
        Ok(Some(crate::sys::RegValue::Dword(n))) => Some(n),
        _ => {
            let o = sys.run("sc.exe", &["qc", "AppIDSvc"]).ok()?;
            parse_start_type(&o.text())
        }
    }
}

fn set_appidsvc_start(sys: &dyn Sys, n: u32) -> Result<(), String> {
    sys.reg_set(APPIDSVC_KEY, "Start", &crate::sys::RegValue::Dword(n))
        .map_err(|e| format!("Application Identity service start type: {e}"))
}

pub fn parse_start_type(text: &str) -> Option<u32> {
    text.lines()
        .find(|l| l.trim_start().starts_with("START_TYPE"))
        .and_then(|l| l.split(':').nth(1))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|n| n.parse().ok())
}

fn deploy_applocker(sys: &dyn Sys, plan: &Plan) -> Result<(), String> {
    use super::applocker::{Family, Generated, Input};
    let work = work_dir();
    std::fs::create_dir_all(&work).map_err(|e| e.to_string())?;
    let split = |files: &[String]| -> (Vec<String>, Vec<String>) {
        files
            .iter()
            .cloned()
            .partition(|f| !plan.wide_files.contains(f))
    };
    let (allow, allow_wide) = split(&plan.allow_files);
    let (deny, deny_wide) = split(&plan.deny_files);
    let families: Vec<String> = plan
        .allow_families
        .iter()
        .map(|f| format!("a|{f}"))
        .chain(plan.deny_families.iter().map(|f| format!("d|{f}")))
        .collect();
    for (name, list) in [
        ("al-allow.txt", &allow),
        ("al-allow-wide.txt", &allow_wide),
        ("al-deny.txt", &deny),
        ("al-deny-wide.txt", &deny_wide),
        ("al-families.txt", &families),
    ] {
        std::fs::write(work.join(name), list.join("\r\n")).map_err(|e| e.to_string())?;
    }
    run_ps(AL_RULES_SCRIPT, &work)?;
    let mut generated = vec![];
    for (name, allow, any_product) in [
        ("al-allow.xml", true, false),
        ("al-allow-hash.xml", true, false),
        ("al-allow-wide.xml", true, true),
        ("al-allow-wide-hash.xml", true, false),
        ("al-deny.xml", false, false),
        ("al-deny-hash.xml", false, false),
        ("al-deny-wide.xml", false, true),
        ("al-deny-wide-hash.xml", false, false),
    ] {
        if let Ok(raw) = std::fs::read(work.join(name)) {
            generated.push(Generated {
                xml: decode_xml(&raw),
                allow,
                any_product,
            });
        }
    }
    let fams = std::fs::read(work.join("al-families-out.txt"))
        .map(|r| decode_xml(&r))
        .unwrap_or_default();
    let families = fams
        .lines()
        .filter_map(|l| {
            let mut it = l.trim().splitn(3, '|');
            let (k, name, publisher) = (it.next()?, it.next()?, it.next()?);
            Some(Family {
                name: name.into(),
                publisher: publisher.into(),
                allow: k == "a",
            })
        })
        .collect();
    let input = Input {
        allow_list: plan.allow_list,
        audit: plan.audit,
        own_dir: plan.own_dir.clone(),
        allow_paths: plan.allow_paths.clone(),
        deny_paths: plan.deny_paths.clone(),
        allow_hashes: plan.allow_hashes.clone(),
        families,
        generated,
    };
    let xml = super::applocker::policy_xml(&input);
    std::fs::write(work.join("mydm-applocker.xml"), xml.as_bytes()).map_err(|e| e.to_string())?;
    set_appidsvc_start(sys, 2)?;
    run_ps(AL_APPLY_SCRIPT, &work)?;
    tracing::info!(
        audit = plan.audit,
        allow_list = plan.allow_list,
        "AppLocker policy active"
    );
    Ok(())
}

fn remove_applocker(sys: &dyn Sys, undo: &super::AppLockerUndo) -> Result<(), String> {
    let work = work_dir();
    std::fs::create_dir_all(&work).map_err(|e| e.to_string())?;
    std::fs::write(
        work.join("applocker-empty.xml"),
        super::applocker::EMPTY_POLICY.as_bytes(),
    )
    .map_err(|e| e.to_string())?;
    run_ps(AL_REMOVE_SCRIPT, &work)?;
    let start = match undo.appidsvc_start {
        n @ 2..=4 => n,
        _ => 3,
    };
    set_appidsvc_start(sys, start)?;
    if start != 2 {
        let _ = sys.run("sc.exe", &["stop", "AppIDSvc"]);
    }
    tracing::info!("AppLocker policy removed");
    Ok(())
}

/// The cmdlets write UTF-8 (or UTF-16 with a BOM on older builds).
fn decode_xml(raw: &[u8]) -> String {
    if raw.starts_with(&[0xFF, 0xFE]) {
        let u: Vec<u16> = raw[2..]
            .chunks(2)
            .map(|c| u16::from_le_bytes([c[0], *c.get(1).unwrap_or(&0)]))
            .collect();
        String::from_utf16_lossy(&u)
    } else {
        String::from_utf8_lossy(raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw)).to_string()
    }
}

fn remove_policy(sys: &dyn Sys) -> Result<(), String> {
    let script = format!(
        r#"$ErrorActionPreference = 'Stop'
if (Get-Command CiTool.exe -ErrorAction SilentlyContinue) {{
  CiTool.exe --remove-policy '{POLICY_ID}' -json | Out-Null
}}
$active = Join-Path $env:windir 'System32\CodeIntegrity\CiPolicies\Active\{POLICY_ID}.cip'
if (Test-Path -LiteralPath $active) {{ Remove-Item -LiteralPath $active -Force }}
'ok'"#
    );
    let o = sys
        .run(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", &script],
        )
        .map_err(|e| e.to_string())?;
    if o.ok() {
        Ok(())
    } else {
        Err(o.text())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;
    use mdm_core::app_control::{Action, Effective, Entry, ListKind};
    use mdm_core::Platform;

    #[test]
    fn publishers_come_from_the_certificate_subject() {
        assert_eq!(
            publisher_of("CN=Mozilla Corporation, OU=Firefox Engineering Operations, O=Mozilla Corporation, L=San Francisco, S=California, C=US").as_deref(),
            Some("Mozilla Corporation")
        );
        assert_eq!(
            publisher_of(r#"CN=Someone, O="Acme, Inc.", C=US"#).as_deref(),
            Some("Acme, Inc.")
        );
        assert_eq!(publisher_of("CN=Only Name").as_deref(), Some("Only Name"));
        assert_eq!(publisher_of("").as_deref(), None);
    }

    #[test]
    fn identity_marks_windows_components_and_user_folders() {
        let info = PsInfoPub {
            path: r"C:\Windows\System32\notepad.exe".into(),
            status: Some("Valid".into()),
            subject: Some(
                "CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"
                    .into(),
            ),
            product: Some("Microsoft® Windows® Operating System".into()),
            version: Some("10.0.26100.1".into()),
            original: Some("NOTEPAD.EXE".into()),
            family: None,
        };
        let id = identity_from(&info, Some("a".repeat(64)), None);
        assert!(id.system && id.signed);
        assert_eq!(id.publisher.as_deref(), Some("Microsoft Corporation"));
        assert!(!id.user_writable);
        let tool = PsInfoPub {
            path: r"C:\Users\alice\Downloads\tool.exe".into(),
            status: Some("NotSigned".into()),
            ..Default::default()
        };
        let id = identity_from(&tool, None, None);
        assert!(!id.signed && !id.system && id.user_writable && id.publisher.is_none());
        assert!(user_writable_path(r"C:\Windows\Temp\x.exe"));
        let defender = PsInfoPub {
            path: r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MpCmdRun.exe"
                .into(),
            status: Some("Valid".into()),
            subject: Some(
                "CN=Microsoft Windows Publisher, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"
                    .into(),
            ),
            ..Default::default()
        };
        let id = identity_from(&defender, None, None);
        assert!(
            id.system && !id.user_writable,
            "Defender's platform updates are part of Windows"
        );
        let unsigned = PsInfoPub {
            status: Some("NotSigned".into()),
            ..defender
        };
        assert!(!identity_from(&unsigned, None, None).system);
        assert!(!user_writable_path(
            r"C:\Program Files\Mozilla Firefox\firefox.exe"
        ));
        let own = PsInfoPub {
            path: r"C:\Program Files\MyDM\mdm-tray.exe".into(),
            ..Default::default()
        };
        assert!(identity_from(&own, None, Some(Path::new(r"C:\Program Files\MyDM"))).mydm);
        let claims = PsInfoPub {
            path: r"C:\Users\a\x.exe".into(),
            status: Some("NotSigned".into()),
            product: Some("MyDM Agent".into()),
            ..Default::default()
        };
        assert!(
            !identity_from(&claims, None, None).mydm,
            "a name alone isn't the agent"
        );
    }

    #[test]
    fn plan_takes_local_files_for_publisher_rules_and_never_windows_itself() {
        let entry = |id: &str, action, rule| Entry {
            id: id.into(),
            name: id.into(),
            action,
            rule,
            app_key: None,
            notify_on_use: false,
            notify_on_block: true,
        };
        let s = DesktopSetting {
            mode: Mode::Enforce,
            list_kind: ListKind::Allow,
            entries: vec![
                entry(
                    "ff",
                    Action::Allow,
                    Rule::publisher("Mozilla Corporation", None),
                ),
                entry("tools", Action::Allow, Rule::path(r"C:\Tools\")),
                entry(
                    "tv",
                    Action::Block,
                    Rule::publisher("TeamViewer Germany GmbH", None),
                ),
            ],
            ..Default::default()
        };
        let cfg = Config {
            eff: Effective::merge(&[s], &[], Utc::now()),
            mode: Mode::Enforce,
            ..Default::default()
        };
        let mut seen = BTreeMap::new();
        let ff = ProgramIdentity {
            signed: true,
            publisher: Some("Mozilla Corporation".into()),
            ..Default::default()
        };
        seen.insert(
            r"C:\Program Files\Mozilla Firefox\firefox.exe".to_string(),
            ff,
        );
        let tv = ProgramIdentity {
            signed: true,
            publisher: Some("TeamViewer Germany GmbH".into()),
            ..Default::default()
        };
        seen.insert(
            r"C:\Program Files\TeamViewer\TeamViewer.exe".to_string(),
            tv,
        );
        let win = ProgramIdentity {
            system: true,
            signed: true,
            publisher: Some("Mozilla Corporation".into()),
            ..Default::default()
        };
        seen.insert(r"C:\Windows\x.exe".to_string(), win);
        let p = plan_from(&cfg, &seen, Some(r"C:\Program Files\MyDM".into()));
        assert!(p.allow_list && !p.audit);
        assert_eq!(
            p.allow_files,
            vec![r"C:\Program Files\Mozilla Firefox\firefox.exe".to_string()]
        );
        assert_eq!(
            p.deny_files,
            vec![r"C:\Program Files\TeamViewer\TeamViewer.exe".to_string()]
        );
        assert_eq!(p.allow_paths, vec![r"C:\Tools\*".to_string()]);
        let script = policy_rules_script(&p);
        assert!(script.contains("DefaultWindows_Enforced.xml"));
        assert!(
            !script.contains("firefox.exe"),
            "paths travel in files, never spliced into the script"
        );
        assert!(
            !script.contains("[Convert]") && !script.contains("[xml]"),
            "no type literals (Constrained Language Mode)"
        );
        // A signature Windows refuses never makes a rule for its signer.
        for line in script.lines().filter(|l| l.contains("-DriverFilePath $f")) {
            assert!(line.contains("if (refused $f)") && line.contains("-Level Hash"));
        }
        // Other roots, another policy: some signatures may have become worthless.
        let other = Plan {
            trust: "x".into(),
            ..p.clone()
        };
        assert_ne!(other.key(), p.key());
        assert!(policy_activate_script(&p, "10.0.1.0").contains("-Option 3 -Delete"));
        let audit = Plan { audit: true, ..p };
        assert!(policy_activate_script(&audit, "10.0.1.0")
            .contains("Set-RuleOption -FilePath $xml -Option 3\n"));
    }

    /// The scripts as the agent runs them, for lab-win-codesign-sides-test.py (MDM_SCRIPTS_OUT).
    #[test]
    #[ignore = "writes files for the lab"]
    fn print_rule_scripts() {
        let out = std::path::PathBuf::from(std::env::var_os("MDM_SCRIPTS_OUT").unwrap());
        let plan = Plan {
            allow_list: true,
            audit: true,
            ..Default::default()
        };
        std::fs::write(out.join("wdac.ps1"), policy_rules_script(&plan)).unwrap();
        std::fs::write(out.join("applocker.ps1"), AL_RULES_SCRIPT).unwrap();
    }

    #[test]
    fn self_updating_apps_keep_their_product_publisher_and_folder() {
        let app = uuid::Uuid::from_u128(7);
        let product = mdm_core::app_control::self_update_rule(app, "Google LLC", "Google Chrome");
        let publisher = Rule {
            self_update: true,
            ..Rule::publisher("Opera Norway AS", None)
        };
        let entries = [product.unwrap(), publisher]
            .into_iter()
            .enumerate()
            .map(|(i, rule)| Entry {
                id: i.to_string(),
                name: i.to_string(),
                action: Action::Allow,
                rule,
                app_key: None,
                notify_on_use: false,
                notify_on_block: true,
            })
            .collect();
        let s = DesktopSetting {
            mode: Mode::Enforce,
            list_kind: ListKind::Allow,
            entries,
            ..Default::default()
        };
        let cfg = Config {
            eff: Effective::merge(&[s], &[], Utc::now()),
            mode: Mode::Enforce,
            origins: std::sync::Arc::new(crate::app_origin::Origins {
                helpers: [(app, "a"), (uuid::Uuid::from_u128(8), "b")]
                    .into_iter()
                    .map(|(id, c)| {
                        let t = crate::install_trace::Traced {
                            path: r"C:\Program Files\MyDM\unpack\System.dll".into(),
                            sha256: c.repeat(64),
                            authenticode: c.repeat(64),
                            authenticode_sha1: c.repeat(40),
                        };
                        (id, vec![t])
                    })
                    .collect(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let chrome = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
        let opera = r"C:\Users\a\AppData\Local\Programs\Opera\opera.exe";
        let remote = r"C:\Program Files (x86)\Google\Chrome Remote Desktop\remoting_host.exe";
        let seen: BTreeMap<String, ProgramIdentity> = [
            (chrome, "Google LLC", "Google Chrome"),
            (opera, "Opera Norway AS", "Opera Internet Browser"),
            (remote, "Google LLC", "Chrome Remote Desktop"),
        ]
        .into_iter()
        .map(|(path, publisher, product)| {
            let id = ProgramIdentity {
                path: Some(path.into()),
                signed: true,
                publisher: Some(publisher.into()),
                product: Some(product.into()),
                ..Default::default()
            };
            (path.to_string(), id)
        })
        .collect();
        let p = plan_from(&cfg, &seen, None);
        assert_eq!(p.product_files, [chrome]);
        let digests: Vec<&str> = p
            .allow_hashes
            .iter()
            .map(|h| &h.authenticode[..1])
            .collect();
        assert_eq!(
            digests,
            ["a"],
            "only helpers of apps that update themselves"
        );
        assert_eq!(p.publisher_files, [opera]);
        assert_eq!(
            p.update_paths,
            [r"C:\Program Files\Google\Chrome\Application\*"],
            "never a folder people can write"
        );
        assert!(
            p.allow_paths.is_empty(),
            "AppLocker gets no folder: a program planted there would run"
        );
        assert_eq!(update_folder(r"C:\Program Files\x.exe"), None);
        assert_eq!(
            update_folder(r"C:\Program Files\Common Files\X\x.exe"),
            None
        );
        assert!(policy_rules_script(&p).contains("-SpecificFileNameLevel ProductName"));
    }

    #[test]
    fn plan_allows_the_folders_and_packages_of_catalog_apps_only() {
        let (app, other) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        let installed = |app_id, folder: &str| crate::app_origin::Installed {
            app_id,
            folders: vec![folder.into()],
            ..Default::default()
        };
        let rule = Rule::origin(app);
        let s = DesktopSetting {
            mode: Mode::Enforce,
            list_kind: ListKind::Allow,
            entries: vec![Entry {
                id: "app".into(),
                name: "app".into(),
                action: Action::Allow,
                rule,
                app_key: None,
                notify_on_use: false,
                notify_on_block: true,
            }],
            ..Default::default()
        };
        let cfg = Config {
            eff: Effective::merge(&[s], &[], Utc::now()),
            mode: Mode::Enforce,
            origins: std::sync::Arc::new(crate::app_origin::Origins {
                platform: Some(mdm_core::Platform::Windows),
                apps: vec![
                    installed(app, r"C:\Program Files\WinMerge"),
                    installed(other, r"C:\Program Files\Other"),
                ],
                packages: vec![
                    (r"C:\cache\a.msi".into(), app),
                    (r"C:\cache\b.msi".into(), other),
                ],
                traces: [(app, "a"), (other, "b")]
                    .into_iter()
                    .map(|(id, c)| {
                        let t = |path: &str| crate::install_trace::Traced {
                            path: path.into(),
                            sha256: c.repeat(64),
                            authenticode: c.repeat(64),
                            authenticode_sha1: c.repeat(40),
                        };
                        (
                            id,
                            vec![t(r"C:\Tools\x.exe"), t(r"C:\Program Files\WinMerge\y.exe")],
                        )
                    })
                    .collect(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let p = plan_from(&cfg, &BTreeMap::new(), None);
        assert_eq!(
            p.allow_paths,
            vec![r"C:\Program Files\WinMerge\*".to_string()]
        );
        assert_eq!(p.allow_files, vec![r"C:\cache\a.msi".to_string()]);
        let hashes: Vec<&str> = p
            .allow_hashes
            .iter()
            .map(|h| &h.authenticode[..1])
            .collect();
        assert_eq!(hashes, ["a"]);
        assert!(p.installing_files.is_empty());
        // While it is installed: by the package's signer and product. Never an app not listed.
        let mut now = cfg.clone();
        now.installing = [app, other].into();
        let p = plan_from(&now, &BTreeMap::new(), None);
        assert_eq!(p.installing_files, [r"C:\cache\a.msi"]);
        assert_ne!(p.key(), plan_from(&cfg, &BTreeMap::new(), None).key());
    }

    #[test]
    fn a_package_being_installed_allows_every_version_of_its_product() {
        let xml = r#"<FileRules><FileAttrib ID="A" FriendlyName="C:\c\a.exe FileAttribute" FileName="7zS.sfx.exe" MinimumFileVersion="18.5.0.0" /><FileAttrib ID="B" FriendlyName="C:\c\a.exe FileAttribute" MinimumFileVersion="18.5.0.0" ProductName="Firefox" /><FileAttrib ID="C" FriendlyName="C:\c\b.exe FileAttribute" MinimumFileVersion="2.0.0.0" ProductName="B" /></FileRules>"#;
        let want = xml.replace(r#"18.5.0.0" ProductName"#, r#"0.0.0.0" ProductName"#);
        assert_eq!(any_version(xml, &[r"C:\C\A.exe".into()]), want);
        assert_eq!(any_version(xml, &[]), xml);
    }

    #[test]
    fn code_integrity_events_from_wevtutil() {
        let xml = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-CodeIntegrity'/><EventID>3077</EventID></System><EventData><Data Name='FileNameLength'>59</Data><Data Name='File Name'>\Device\HarddiskVolume1\Users\lab\Downloads\a&amp;b.exe</Data></EventData></Event><Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID Qualifiers=''>3076</EventID></System><EventData><Data Name='File Name'>\Device\HarddiskVolume1\Tools\x.exe</Data></EventData></Event><Event><System><EventID>3089</EventID></System></Event>"#;
        assert_eq!(
            parse_ci_events(xml),
            vec![
                (
                    r"\Device\HarddiskVolume1\Users\lab\Downloads\a&b.exe".to_string(),
                    false
                ),
                (r"\Device\HarddiskVolume1\Tools\x.exe".to_string(), true),
            ]
        );
        assert!(parse_ci_events("").is_empty());
    }

    #[test]
    fn policy_xml_gets_our_id_and_keeps_kernel_drivers() {
        let t = r#"<?xml version="1.0"?><SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy" PolicyType="Base Policy"><FileRules><Allow ID="ID_A" FileName="x" /></FileRules><SigningScenarios><SigningScenario Value="131" ID="ID_SIGNINGSCENARIO_DRIVERS_1"><ProductSigners><AllowedSigners /></ProductSigners></SigningScenario><SigningScenario Value="12" ID="U"><ProductSigners /></SigningScenario></SigningScenarios><PolicyID>{A244370E-44C9-4C06-B551-F6016E563076}</PolicyID><BasePolicyID>{A244370E-44C9-4C06-B551-F6016E563076}</BasePolicyID></SiPolicy>"#;
        let x = edit_policy_xml(t, &[]).unwrap();
        assert!(x.contains(&format!("<PolicyID>{POLICY_ID}</PolicyID>")));
        assert!(x.contains(&format!("<BasePolicyID>{POLICY_ID}</BasePolicyID>")));
        assert!(x.contains(r#"FileName="*" /></FileRules>"#));
        let km = &x[x.find(r#"Value="131""#).unwrap()..x.find(r#"Value="12""#).unwrap()];
        assert!(km.contains(r#"<FileRulesRef><FileRuleRef RuleID="ID_ALLOW_MYDM_KERNEL" /></FileRulesRef></ProductSigners>"#), "{km}");
        // Applied again: nothing doubles.
        assert_eq!(
            edit_policy_xml(&x, &[])
                .unwrap()
                .matches("ID_ALLOW_MYDM_KERNEL")
                .count(),
            2
        );
        assert!(edit_policy_xml("<SiPolicy/>", &[]).is_err());
        // Traced programs go to the programs' scenario, not the drivers'.
        let h = super::super::applocker::Hashed {
            authenticode: "ab".repeat(32),
            sha1: "cd".repeat(20),
            path: r"C:\Tools\a&b.exe".into(),
        };
        let x = edit_policy_xml(t, &[h]).unwrap();
        assert!(x.contains(&format!(
            r#"FriendlyName="MyDM installed C:\Tools\a&amp;b.exe SHA256" Hash="{}" />"#,
            "AB".repeat(32)
        )));
        assert!(x.contains(&format!(r#"SHA1" Hash="{}" />"#, "CD".repeat(20))));
        let um = &x[x.find(r#"Value="12""#).unwrap()..];
        assert!(um.contains(r#"<FileRuleRef RuleID="ID_ALLOW_MYDM_TRACE_SHA256_0" />"#));
        assert_eq!(x.matches("ID_ALLOW_MYDM_TRACE_SHA1_0").count(), 2);
    }

    #[test]
    fn support_by_build_and_edition() {
        let sys = FakeSys::new(Platform::Windows);
        let set = |k: &str, v: &str| {
            sys.reg_set(
                r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                k,
                &crate::sys::RegValue::String(v.into()),
            )
            .unwrap()
        };
        set("CurrentBuildNumber", "26100");
        set("EditionID", "Professional");
        let mut s = DesktopSetting {
            mode: Mode::Enforce,
            ..Default::default()
        };
        assert!(
            matches!(support(&sys, &s), Support::Yes(d) if d.contains("App Control for Business"))
        );
        s.enforcement.windows = WindowsMechanism::Applocker;
        // Windows 11 enforces AppLocker on every edition (KB5024351).
        assert!(matches!(support(&sys, &s), Support::Yes(d) if d == "AppLocker (enforce)"));
        s.mode = Mode::Audit;
        assert!(matches!(support(&sys, &s), Support::Yes(d) if d == "AppLocker (audit)"));
        s.mode = Mode::Enforce;
        set("CurrentBuildNumber", "19045");
        assert!(matches!(support(&sys, &s), Support::No(_)));
        set("EditionID", "Enterprise");
        assert!(matches!(support(&sys, &s), Support::Yes(_)));
    }

    #[test]
    fn applocker_scripts_and_service_state() {
        let qc = "SERVICE_NAME: AppIDSvc\r\n        TYPE               : 20  WIN32_SHARE_PROCESS\r\n        START_TYPE         : 3   DEMAND_START\r\n";
        assert_eq!(parse_start_type(qc), Some(3));
        assert_eq!(parse_start_type("nothing"), None);
        for s in [AL_RULES_SCRIPT, AL_APPLY_SCRIPT, AL_REMOVE_SCRIPT] {
            assert!(
                !s.contains("[Convert]") && !s.contains("[xml]") && !s.contains("[Text."),
                "no type literals (Constrained Language Mode)"
            );
        }
    }
}
