// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `linux.directory_signin@1`: sign in to Linux with directory accounts (contract §39;
//! docs/design/identity-sso-and-sign-in-security.md, "Linux sign-in"). The agent installs and
//! configures a maintained client (Himmelblau, authd or SSSD's `idp` provider) and never talks to
//! the directory itself; the files it writes come from `mdm_core::directory_signin`.
//!
//! In order: packages (the content store's first, then the distribution's), the provider's
//! configuration, NSS and PAM through the distribution's own tool (`pam-auth-update`,
//! `authselect`, `pam-config`; `/etc/nsswitch.conf` only where no tool does NSS), a PAM block
//! that keeps directory accounts out of sshd (unless `ssh`) and of greeters not listed, the sudo
//! rule for `admin_groups` (checked with `visudo` first, as temporary admin rights do), the
//! services, and a check (service running, `verify_user` resolves). Everything it changed is in
//! the record, and dropping the setting puts it all back. `files` stays first in NSS, so local
//! accounts keep working when the directory can't be reached.

use super::{Applied, Plugin};
use crate::sys::Sys;
use mdm_core::directory_signin::{self as ds, Family, Provider, Setting};
use mdm_core::policy::SettingState;
use mdm_core::Platform;
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};

pub struct DirectorySignin;

const NSSWITCH: &str = "/etc/nsswitch.conf";
const HIMMELBLAU_CONF: &str = "/etc/himmelblau/himmelblau.conf";
const SSSD_CONF: &str = "/etc/sssd/sssd.conf";
const AUTHD_BROKERS: &str = "/etc/authd/brokers.d";
const PAM_CONFIGS: &str = "/usr/share/pam-configs";
const AUTHSELECT_BACKUP: &str = "mydm-directory-signin";

fn unsupported(detail: impl Into<String>, record: Option<Value>) -> Applied {
    Applied {
        state: SettingState::Unsupported,
        detail: Some(detail.into()),
        record,
    }
}

/// The distribution's family from `/etc/os-release`.
pub fn family(sys: &dyn Sys) -> Family {
    let text = sys
        .read_string(Path::new("/etc/os-release"))
        .ok()
        .flatten()
        .or_else(|| {
            sys.read_string(Path::new("/usr/lib/os-release"))
                .ok()
                .flatten()
        })
        .unwrap_or_default();
    ds::family(&text)
}

/// The undo record, built up while applying.
struct Record(Map<String, Value>);

impl Record {
    fn new(prev: Option<&Value>, s: &Setting, f: Family) -> Self {
        let mut m = prev.and_then(Value::as_object).cloned().unwrap_or_default();
        m.insert("provider".into(), json!(s.provider.as_str()));
        m.insert("family".into(), json!(f));
        m.insert("remove_packages".into(), json!(s.remove_packages));
        Record(m)
    }
    fn list(&self, key: &str) -> Vec<String> {
        self.0
            .get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(String::from))
            .collect()
    }
    fn add(&mut self, key: &str, v: &str) {
        let mut l = self.list(key);
        if !l.iter().any(|x| x == v) {
            l.push(v.to_string());
        }
        self.0.insert(key.into(), json!(l));
    }
    fn drop_item(&mut self, key: &str, v: &str) {
        let l: Vec<String> = self.list(key).into_iter().filter(|x| x != v).collect();
        self.0.insert(key.into(), json!(l));
    }
    /// Remember a file's content before MyDM first wrote it (`null` = it didn't exist).
    fn keep_original(&mut self, path: &str, before: Option<&str>) {
        let files = self
            .0
            .entry("files")
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(o) = files.as_object_mut() {
            o.entry(path.to_string())
                .or_insert_with(|| before.map_or(Value::Null, |b| json!(b)));
        }
    }
    fn value(&self) -> Value {
        Value::Object(self.0.clone())
    }
}

fn run_ok(sys: &dyn Sys, program: &str, args: &[&str]) -> Result<String, String> {
    match sys.run(program, args) {
        Ok(o) if o.ok() => Ok(o.stdout),
        Ok(o) => Err(format!("{program} {}: {}", args.join(" "), o.text())),
        Err(e) => Err(format!("{program}: {e}")),
    }
}

pub(crate) fn installed(sys: &dyn Sys, f: Family, pkg: &str) -> bool {
    match f {
        Family::Debian => sys
            .run("dpkg-query", &["-W", "-f=${Status}", pkg])
            .is_ok_and(|o| o.ok() && o.stdout.contains("install ok installed")),
        _ => sys.run("rpm", &["-q", pkg]).is_ok_and(|o| o.ok()),
    }
}

pub(crate) fn install(sys: &dyn Sys, f: Family, what: &[&str]) -> Result<(), String> {
    if what.is_empty() {
        return Ok(());
    }
    let out = match f {
        Family::Debian => {
            let mut args = vec!["install", "-y", "--no-install-recommends"];
            args.extend_from_slice(what);
            sys.run_env("apt-get", &args, &[("DEBIAN_FRONTEND", "noninteractive")])
        }
        Family::Rhel => {
            let mut args = vec!["install", "-y"];
            args.extend_from_slice(what);
            sys.run("dnf", &args)
        }
        _ => {
            let mut args = vec!["--non-interactive", "install"];
            args.extend_from_slice(what);
            sys.run("zypper", &args)
        }
    };
    match out {
        Ok(o) if o.ok() => Ok(()),
        Ok(o) => Err(format!("installing {}: {}", what.join(" "), o.text())),
        Err(e) => Err(format!("installing {}: {e}", what.join(" "))),
    }
}

pub(crate) fn uninstall(sys: &dyn Sys, f: Family, what: &[String]) -> Result<(), String> {
    if what.is_empty() {
        return Ok(());
    }
    let refs: Vec<&str> = what.iter().map(String::as_str).collect();
    let (prog, mut args) = match f {
        Family::Debian => ("apt-get", vec!["remove", "-y"]),
        Family::Rhel => ("dnf", vec!["remove", "-y"]),
        _ => ("zypper", vec!["--non-interactive", "remove"]),
    };
    args.extend_from_slice(&refs);
    run_ok(sys, prog, &args).map(|_| ())
}

/// Write `path` when its content differs, remembering the original first.
fn put(sys: &dyn Sys, rec: &mut Record, path: &str, text: &str, mode: u32) -> Result<bool, String> {
    let before = sys.read_string(Path::new(path)).ok().flatten();
    if before.as_deref() == Some(text) {
        return Ok(false);
    }
    rec.keep_original(path, before.as_deref());
    sys.write(Path::new(path), text.as_bytes(), mode)
        .map_err(|e| format!("writing {path}: {e}"))?;
    Ok(true)
}

/// The provider's configuration files. Returns whether any changed.
fn configure(sys: &dyn Sys, rec: &mut Record, s: &Setting) -> Result<bool, String> {
    match s.provider {
        Provider::Himmelblau => put(sys, rec, HIMMELBLAU_CONF, &ds::himmelblau_conf(s), 0o644),
        Provider::Authd => {
            let (snap, name) = ds::authd_broker(s);
            let mut changed = put(
                sys,
                rec,
                &format!("/var/snap/{snap}/current/broker.conf"),
                &ds::authd_broker_conf(s),
                0o600,
            )?;
            // The broker's registration, shipped in the snap, copied where authd looks.
            let shipped = format!("/snap/{snap}/current/conf/authd/{name}.conf");
            let reg = sys
                .read_string(Path::new(&shipped))
                .ok()
                .flatten()
                .ok_or_else(|| format!("{shipped} is missing: is the {snap} snap installed?"))?;
            changed |= put(
                sys,
                rec,
                &format!("{AUTHD_BROKERS}/{name}.conf"),
                &reg,
                0o644,
            )?;
            Ok(changed)
        }
        Provider::SssdIdp => {
            let before = sys.read_string(Path::new(SSSD_CONF)).ok().flatten();
            let ours = rec.0.get("files").and_then(|f| f.get(SSSD_CONF)).is_some();
            if before
                .as_deref()
                .is_some_and(|b| !b.starts_with(ds::HEADER))
                && !ours
            {
                return Err(format!(
                    "{SSSD_CONF} is already configured on this device; MyDM doesn't change an SSSD it didn't set up"
                ));
            }
            put(sys, rec, SSSD_CONF, &ds::sssd_conf(s), 0o600)
        }
        Provider::Unknown => Err("unknown provider".into()),
    }
}

/// The pam-auth-update profile that carries `module` (Debian, Ubuntu).
fn pam_profile(sys: &dyn Sys, module: &str) -> Option<String> {
    let mut names = sys.list_dir(Path::new(PAM_CONFIGS)).ok()?;
    names.sort();
    names.into_iter().find(|n| {
        sys.read_string(&Path::new(PAM_CONFIGS).join(n))
            .ok()
            .flatten()
            .is_some_and(|t| t.contains(module))
    })
}

fn pam_has(sys: &dyn Sys, file: &str, module: &str) -> bool {
    sys.read_string(Path::new(file))
        .ok()
        .flatten()
        .is_some_and(|t| {
            t.lines()
                .any(|l| !l.trim_start().starts_with('#') && l.contains(module))
        })
}

fn nss_dbs(p: Provider) -> &'static [&'static str] {
    match p {
        Provider::Himmelblau => &["passwd", "group", "shadow"],
        _ => &["passwd", "group"],
    }
}

fn nss_on(sys: &dyn Sys, rec: &mut Record, p: Provider) -> Result<bool, String> {
    let text = sys
        .read_string(Path::new(NSSWITCH))
        .ok()
        .flatten()
        .unwrap_or_default();
    let (want, added) = ds::nsswitch_with(&text, p.nss_module(), nss_dbs(p));
    if added.is_empty() {
        return Ok(false);
    }
    sys.write(Path::new(NSSWITCH), want.as_bytes(), 0o644)
        .map_err(|e| format!("writing {NSSWITCH}: {e}"))?;
    for db in added {
        rec.add("nss_added", &db);
    }
    rec.0.insert("nss_module".into(), json!(p.nss_module()));
    Ok(true)
}

/// NSS and PAM through the distribution's tool. Returns whether anything changed.
fn switch_on(sys: &dyn Sys, rec: &mut Record, s: &Setting, f: Family) -> Result<bool, String> {
    let p = s.provider;
    let mut changed = false;
    match f {
        Family::Debian => {
            let mut wanted = vec![(p.pam_module(), "/etc/pam.d/common-auth")];
            if p == Provider::SssdIdp {
                wanted.push(("pam_mkhomedir.so", "/etc/pam.d/common-session"));
            }
            for (module, file) in wanted {
                if pam_has(sys, file, module) {
                    continue;
                }
                let profile = pam_profile(sys, module).ok_or_else(|| {
                    format!("no pam-auth-update profile in {PAM_CONFIGS} carries {module}")
                })?;
                run_ok(sys, "pam-auth-update", &["--package", "--enable", &profile])?;
                rec.add("pam_profiles", &profile);
                changed = true;
            }
            changed |= nss_on(sys, rec, p)?;
        }
        Family::Rhel => {
            let profile = match p {
                Provider::Himmelblau => "himmelblau",
                _ => "sssd",
            };
            let current = sys
                .run("authselect", &["current", "--raw"])
                .ok()
                .filter(|o| o.ok())
                .map(|o| o.stdout.trim().to_string());
            let fits = current.as_deref().is_some_and(|c| {
                let w: Vec<&str> = c.split_whitespace().collect();
                w.first() == Some(&profile)
                    && (p != Provider::SssdIdp || w.contains(&"with-mkhomedir"))
            });
            if !fits {
                if !rec.0.contains_key("authselect_previous") {
                    rec.0.insert(
                        "authselect_previous".into(),
                        json!(current.clone().unwrap_or_default()),
                    );
                }
                let backup = format!("--backup={AUTHSELECT_BACKUP}");
                let mut args = vec!["select", profile];
                if p == Provider::SssdIdp {
                    args.push("with-mkhomedir");
                }
                args.push("--force");
                args.push(&backup);
                run_ok(sys, "authselect", &args)?;
                changed = true;
            }
        }
        Family::Suse => {
            let mut wanted = vec![match p {
                Provider::Himmelblau => ("pam_himmelblau.so", "himmelblau"),
                _ => ("pam_sss.so", "sss"),
            }];
            if p == Provider::SssdIdp {
                wanted.push(("pam_mkhomedir.so", "mkhomedir"));
            }
            for (module, name) in wanted {
                if pam_has(sys, "/etc/pam.d/common-auth", module)
                    || pam_has(sys, "/etc/pam.d/common-session", module)
                {
                    continue;
                }
                run_ok(sys, "pam-config", &["--add", &format!("--{name}")])?;
                rec.add("pam_config", name);
                changed = true;
            }
            changed |= nss_on(sys, rec, p)?;
        }
        Family::Other => return Err("unsupported distribution".into()),
    }
    Ok(changed)
}

/// PAM blocks for the services directory accounts must stay out of; blocks of services that are
/// allowed again come out.
fn blocks(sys: &dyn Sys, rec: &mut Record, s: &Setting) -> Result<bool, String> {
    let want: Vec<String> = ds::blocked_services(s)
        .iter()
        .map(|svc| format!("/etc/pam.d/{svc}"))
        .collect();
    let mut changed = false;
    for f in rec.list("blocks") {
        if !want.contains(&f) {
            unblock(sys, &f)?;
            rec.drop_item("blocks", &f);
            changed = true;
        }
    }
    for f in want {
        let Some(text) = sys.read_string(Path::new(&f)).ok().flatten() else {
            continue;
        };
        let with = ds::pam_with_block(&text);
        if with != text {
            sys.write(Path::new(&f), with.as_bytes(), 0o644)
                .map_err(|e| format!("writing {f}: {e}"))?;
            changed = true;
        }
        rec.add("blocks", &f);
    }
    Ok(changed)
}

fn unblock(sys: &dyn Sys, f: &str) -> Result<(), String> {
    if let Some(text) = sys.read_string(Path::new(f)).ok().flatten() {
        let without = ds::pam_without_block(&text);
        if without != text {
            sys.write(Path::new(f), without.as_bytes(), 0o644)
                .map_err(|e| format!("writing {f}: {e}"))?;
        }
    }
    Ok(())
}

/// The sudo rule for `admin_groups`, checked with `visudo` under a name sudo ignores before it
/// goes live (as temporary admin rights do).
fn sudo(sys: &dyn Sys, rec: &mut Record, s: &Setting) -> Result<bool, String> {
    let file = Path::new(ds::SUDOERS_FILE);
    let Some(rule) = ds::sudoers_rule(s) else {
        let had = sys.exists(file);
        if had {
            sys.remove(file)
                .map_err(|e| format!("removing {}: {e}", ds::SUDOERS_FILE))?;
        }
        rec.0.remove("sudoers");
        return Ok(had);
    };
    if sys.read_string(file).ok().flatten().as_deref() == Some(rule.as_str()) {
        return Ok(false);
    }
    let sudoers = sys
        .read_string(Path::new("/etc/sudoers"))
        .ok()
        .flatten()
        .unwrap_or_default();
    if !sudoers.lines().any(|l| {
        let l = l.trim();
        (l.starts_with("#includedir") || l.starts_with("@includedir"))
            && l.ends_with("/etc/sudoers.d")
    }) {
        return Err("/etc/sudoers doesn't include /etc/sudoers.d".into());
    }
    let check = PathBuf::from(format!("{}.check", ds::SUDOERS_FILE));
    sys.write(&check, rule.as_bytes(), 0o440)
        .map_err(|e| format!("writing {}: {e}", check.display()))?;
    let path = check.to_string_lossy().to_string();
    let checked = sys.run("visudo", &["-c", "-f", &path]);
    let _ = sys.remove(&check);
    match checked {
        Ok(o) if o.ok() => {}
        Ok(o) => return Err(format!("visudo refused the admin rule: {}", o.text())),
        Err(e) => return Err(format!("visudo: {e}")),
    }
    sys.write(file, rule.as_bytes(), 0o440)
        .map_err(|e| format!("writing {}: {e}", ds::SUDOERS_FILE))?;
    rec.0.insert("sudoers".into(), json!(ds::SUDOERS_FILE));
    Ok(true)
}

fn active(sys: &dyn Sys, unit: &str) -> bool {
    sys.run("systemctl", &["is-active", "--quiet", unit])
        .is_ok_and(|o| o.ok())
}

fn services(
    sys: &dyn Sys,
    rec: &mut Record,
    s: &Setting,
    f: Family,
    restart: bool,
) -> Result<(), String> {
    let mut units: Vec<&str> = s.provider.services().to_vec();
    // pam_oddjob_mkhomedir (authselect's with-mkhomedir) asks oddjobd for the home folder.
    if s.provider == Provider::SssdIdp && f == Family::Rhel {
        units.push("oddjobd");
    }
    for unit in units {
        let enabled = sys
            .run("systemctl", &["is-enabled", "--quiet", unit])
            .is_ok_and(|o| o.ok());
        if !enabled {
            run_ok(sys, "systemctl", &["enable", unit])?;
            rec.add("enabled_units", unit);
        }
        if restart || !active(sys, unit) {
            run_ok(sys, "systemctl", &["restart", unit])?;
        }
    }
    if s.provider == Provider::Authd && restart {
        let (snap, _) = ds::authd_broker(s);
        run_ok(sys, "snap", &["restart", snap])?;
    }
    Ok(())
}

fn verify(sys: &dyn Sys, s: &Setting) -> Result<(), String> {
    let unit = s.provider.services()[0];
    if !active(sys, unit) {
        return Err(format!("{unit} is not running"));
    }
    if let Some(u) = &s.verify_user {
        match sys.run("getent", &["passwd", u]) {
            Ok(o) if o.ok() && !o.stdout.trim().is_empty() => {}
            _ => return Err(format!("{u} can't be looked up (getent passwd)")),
        }
    }
    Ok(())
}

fn apply_inner(sys: &dyn Sys, s: &Setting, rec: &mut Record, f: Family) -> Result<bool, String> {
    let mut changed = false;
    // Packages: the content store's first, then what the distribution still lacks.
    let mut wanted: Vec<&str> = ds::packages(s.provider, f, s.ssh);
    let missing: Vec<&str> = wanted
        .iter()
        .copied()
        .filter(|p| !installed(sys, f, p))
        .collect();
    let local: Vec<&str> = s
        .files
        .iter()
        .filter_map(|x| x.local_path.as_deref())
        .collect();
    if local.len() < s.files.len() {
        return Err("a package from the content store isn't downloaded yet".into());
    }
    if !missing.is_empty() {
        install(sys, f, &local)?;
        wanted.retain(|p| !installed(sys, f, p));
        install(sys, f, &wanted)?;
        // The package manager exits non-zero when anything failed, so all of them are there.
        for p in &missing {
            rec.add("installed", p);
        }
        changed = true;
    }
    if s.provider == Provider::Authd {
        let (snap, _) = ds::authd_broker(s);
        if !sys.run("snap", &["list", snap]).is_ok_and(|o| o.ok()) {
            run_ok(sys, "snap", &["install", snap])?;
            rec.add("snaps", snap);
            changed = true;
        }
    }
    let config = configure(sys, rec, s)?;
    changed |= config;
    changed |= switch_on(sys, rec, s, f)?;
    changed |= blocks(sys, rec, s)?;
    changed |= sudo(sys, rec, s)?;
    services(sys, rec, s, f, config)?;
    verify(sys, s)?;
    Ok(changed)
}

impl Plugin for DirectorySignin {
    fn name(&self) -> &'static str {
        "linux.directory_signin"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Linux]
    }
    fn unavailable(&self, sys: &dyn Sys) -> Option<String> {
        crate::image::built_in(sys)
            .map(|_| "not on devices built from an image (read-only root)".to_string())
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let s: Setting = match serde_json::from_value(value.clone()) {
            Ok(s) => s,
            Err(e) => return Applied::failed(format!("invalid setting: {e}"), prev.cloned()),
        };
        if let Err(e) = ds::validate(&s) {
            return Applied::failed(e, prev.cloned());
        }
        let f = family(sys);
        if f == Family::Other {
            return unsupported(
                "this Linux distribution isn't supported (Debian, Ubuntu, Fedora, RHEL and its rebuilds, openSUSE, SLES)",
                prev.cloned(),
            );
        }
        if s.provider == Provider::Authd && f != Family::Debian {
            return unsupported("authd is for Ubuntu only", prev.cloned());
        }
        // A different provider than last time: put the old one back first.
        let mut prev = prev.cloned();
        if let Some(p) = &prev {
            if p["provider"]
                .as_str()
                .is_some_and(|x| x != s.provider.as_str())
            {
                if let Err(e) = self.remove(sys, p) {
                    return Applied::failed(
                        format!("removing the previous provider: {e}"),
                        Some(p.clone()),
                    );
                }
                prev = None;
            }
        }
        let mut rec = Record::new(prev.as_ref(), &s, f);
        match apply_inner(sys, &s, &mut rec, f) {
            Ok(changed) => Applied::ok(changed, Some(rec.value())),
            Err(e) => Applied::failed(e, Some(rec.value())),
        }
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        let rec = Record(record.as_object().cloned().unwrap_or_default());
        let f: Family = serde_json::from_value(record["family"].clone()).unwrap_or(Family::Other);
        let mut errors = vec![];
        let mut note = |r: Result<(), String>| {
            if let Err(e) = r {
                errors.push(e);
            }
        };
        if rec.0.contains_key("sudoers") {
            note(
                sys.remove(Path::new(ds::SUDOERS_FILE))
                    .map_err(|e| format!("removing {}: {e}", ds::SUDOERS_FILE)),
            );
        }
        for b in rec.list("blocks") {
            note(unblock(sys, &b));
        }
        for p in rec.list("pam_profiles") {
            note(run_ok(sys, "pam-auth-update", &["--package", "--disable", &p]).map(|_| ()));
        }
        for m in rec.list("pam_config") {
            note(run_ok(sys, "pam-config", &["--delete", &format!("--{m}")]).map(|_| ()));
        }
        if let Some(prevsel) = record["authselect_previous"].as_str() {
            let r = if prevsel.trim().is_empty() {
                run_ok(sys, "authselect", &["backup-restore", AUTHSELECT_BACKUP])
            } else {
                let mut args = vec!["select"];
                args.extend(prevsel.split_whitespace());
                args.push("--force");
                run_ok(sys, "authselect", &args)
            };
            note(r.map(|_| ()));
        }
        let dbs = rec.list("nss_added");
        if let (false, Some(module)) = (dbs.is_empty(), record["nss_module"].as_str()) {
            if let Some(text) = sys.read_string(Path::new(NSSWITCH)).ok().flatten() {
                let back = ds::nsswitch_without(&text, module, &dbs);
                note(
                    sys.write(Path::new(NSSWITCH), back.as_bytes(), 0o644)
                        .map_err(|e| format!("writing {NSSWITCH}: {e}")),
                );
            }
        }
        if let Some(files) = record["files"].as_object() {
            for (path, before) in files {
                let r = match before.as_str() {
                    Some(t) => sys.write(Path::new(path), t.as_bytes(), 0o644),
                    None => sys.remove(Path::new(path)),
                };
                note(r.map_err(|e| format!("restoring {path}: {e}")));
            }
        }
        let remove_packages = record["remove_packages"].as_bool().unwrap_or(true);
        for unit in rec.list("enabled_units") {
            note(run_ok(sys, "systemctl", &["disable", "--now", &unit]).map(|_| ()));
        }
        if remove_packages {
            for snap in rec.list("snaps") {
                note(run_ok(sys, "snap", &["remove", &snap]).map(|_| ()));
            }
            note(uninstall(sys, f, &rec.list("installed")));
        } else {
            // Packages stay; restart what is left so it reads the restored configuration.
            if let Some(p) = record["provider"].as_str() {
                let p: Provider = serde_json::from_value(json!(p)).unwrap_or(Provider::Unknown);
                if p != Provider::Unknown {
                    for unit in p.services() {
                        if active(sys, unit) {
                            let _ = sys.run("systemctl", &["restart", unit]);
                        }
                    }
                }
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
}

/// People's accounts on this device and which provider made them (inventory section
/// `directory_accounts`, contract §39.4). Linux only.
pub fn inventory(sys: &dyn Sys) -> Option<ds::Section> {
    if sys.platform() != Platform::Linux {
        return None;
    }
    let passwd = sys
        .read_string(Path::new("/etc/passwd"))
        .ok()
        .flatten()
        .unwrap_or_default();
    let mut accounts: Vec<ds::Account> = vec![];
    let mut local_names = vec![];
    for l in passwd.lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() < 7 {
            continue;
        }
        local_names.push(f[0].to_string());
        let Ok(uid) = f[2].parse::<u32>() else {
            continue;
        };
        if !(1000..60000).contains(&uid) {
            continue;
        }
        accounts.push(ds::Account {
            name: f[0].to_string(),
            uid,
            home: Some(f[5].to_string()),
            source: "local".into(),
        });
    }
    // Which provider MyDM configured, from the files it wrote (they start with our header).
    let ours = |p: &str| {
        sys.read_string(Path::new(p))
            .ok()
            .flatten()
            .filter(|t| t.starts_with(ds::HEADER))
    };
    let (provider, home) = if let Some(t) = ours(HIMMELBLAU_CONF) {
        let base = conf_value(&t, "home_prefix").unwrap_or_else(|| "/home".into());
        (Some(Provider::Himmelblau), base)
    } else if let Some(t) = ours(SSSD_CONF) {
        let base = conf_value(&t, "override_homedir")
            .and_then(|h| ds::home_base(&h).map(String::from))
            .unwrap_or_else(|| "/home".into());
        (Some(Provider::SssdIdp), base)
    } else if let Some(t) = ["authd-msentraid", "authd-oidc"]
        .iter()
        .find_map(|b| ours(&format!("/var/snap/{b}/current/broker.conf")))
    {
        let base = conf_value(&t, "home_base_dir").unwrap_or_else(|| "/home".into());
        (Some(Provider::Authd), base)
    } else {
        (None, "/home".into())
    };
    let mut section = ds::Section {
        provider: provider.map(|p| p.as_str().to_string()),
        ..Default::default()
    };
    if let Some(p) = provider {
        let f = family(sys);
        let pkg = ds::packages(p, f, false)[0];
        section.version = match f {
            Family::Debian => sys
                .run("dpkg-query", &["-W", "-f=${Version}", pkg])
                .ok()
                .filter(|o| o.ok()),
            _ => sys
                .run("rpm", &["-q", "--qf", "%{VERSION}-%{RELEASE}", pkg])
                .ok()
                .filter(|o| o.ok()),
        }
        .map(|o| o.stdout.trim().to_string())
        .filter(|v| !v.is_empty());
        section.running = Some(active(sys, p.services()[0]));
        // Directory accounts: home directories that aren't a local account's and that the
        // provider resolves.
        let base = home.trim_end_matches('/');
        let mut dirs = sys.list_subdirs(Path::new(base)).unwrap_or_default();
        dirs.sort();
        for d in dirs.into_iter().take(500) {
            if local_names.contains(&d) || !ds::valid_name(&d) || d.contains(' ') {
                continue;
            }
            let Ok(o) = sys.run("getent", &["passwd", &d]) else {
                continue;
            };
            let f: Vec<&str> = o.stdout.trim().split(':').collect();
            if !o.ok() || f.len() < 7 {
                continue;
            }
            let Ok(uid) = f[2].parse::<u32>() else {
                continue;
            };
            if accounts.iter().any(|a| a.uid == uid) {
                continue;
            }
            accounts.push(ds::Account {
                name: f[0].to_string(),
                uid,
                home: Some(f[5].to_string()),
                source: p.as_str().into(),
            });
        }
    }
    accounts.sort_by_key(|a| a.uid);
    section.accounts = accounts;
    Some(section)
}

fn conf_value(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let (k, v) = l.split_once('=')?;
        (k.trim() == key).then(|| v.trim().to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    fn ubuntu() -> FakeSys {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/etc/os-release", "ID=ubuntu\nID_LIKE=debian\n");
        sys.put(
            "/etc/nsswitch.conf",
            "passwd:         files systemd\ngroup:          files systemd\nshadow:         files\nhosts: files dns\n",
        );
        sys.put(
            "/etc/sudoers",
            "Defaults env_reset\n@includedir /etc/sudoers.d\n",
        );
        sys.put(
            "/etc/pam.d/common-auth",
            "auth [success=1 default=ignore] pam_unix.so\n",
        );
        sys.put(
            "/etc/pam.d/sshd",
            "@include common-auth\naccount required pam_nologin.so\n@include common-account\n",
        );
        sys.put(
            "/etc/pam.d/gdm-password",
            "@include common-auth\n@include common-account\n",
        );
        sys.put(
            "/usr/share/pam-configs/himmelblau",
            "Name: Azure Entra Id authentication\nAuth:\n\t[success=end default=ignore] pam_himmelblau.so\n",
        );
        sys.put("/usr/share/pam-configs/unix", "Name: Unix authentication\n");
        // Nothing installed yet: dpkg-query answers "not installed".
        sys.answer("dpkg-query", 1, "");
        sys.answer("systemctl is-enabled", 1, "");
        sys
    }

    fn setting() -> Value {
        json!({
            "provider": "himmelblau",
            "tenant": "contoso.com",
            "allowed_groups": ["aaaaaaaa-0000-0000-0000-000000000001"],
            "admin_groups": ["Linux admins"],
            "verify_user": "ann@contoso.com",
        })
    }

    #[test]
    fn himmelblau_on_ubuntu_and_back() {
        let sys = ubuntu();
        // apt-get "installs" them: from then on dpkg-query says installed.
        let a = DirectorySignin.apply(&sys, "x", &setting(), None);
        // Installed and configured, but the account can't be looked up yet: failed, and the
        // record already holds what was installed.
        assert_eq!(a.state, SettingState::Failed, "{:?}", a.detail);
        assert!(a.detail.unwrap().contains("can't be looked up"));
        sys.answer("dpkg-query -W -f=${Status}", 0, "install ok installed");
        sys.answer(
            "getent passwd ann@contoso.com",
            0,
            "ann@contoso.com:x:20001:20001::/home/ann@contoso.com:/bin/bash",
        );
        let a = DirectorySignin.apply(&sys, "x", &setting(), a.record.as_ref());
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        let rec = a.record.clone().unwrap();
        let conf = sys.file(HIMMELBLAU_CONF).unwrap();
        assert!(conf.contains("domain = contoso.com"));
        assert!(sys
            .ran()
            .iter()
            .any(|c| c == "pam-auth-update --package --enable himmelblau"));
        assert!(sys
            .file(NSSWITCH)
            .unwrap()
            .contains("passwd: files systemd himmelblau"));
        assert!(sys
            .file("/etc/pam.d/sshd")
            .unwrap()
            .contains(ds::BLOCK_BEGIN));
        assert!(!sys
            .file("/etc/pam.d/gdm-password")
            .unwrap()
            .contains(ds::BLOCK_BEGIN));
        assert!(sys
            .file(ds::SUDOERS_FILE)
            .unwrap()
            .contains("\"%Linux admins\""));
        assert!(sys
            .ran()
            .iter()
            .any(|c| c.starts_with("visudo -c -f /etc/sudoers.d/mydm-directory-signin.check")));
        assert!(sys
            .ran()
            .iter()
            .any(|c| c == "systemctl restart himmelblaud"));
        assert_eq!(
            rec["installed"],
            json!(["himmelblau", "nss-himmelblau", "pam-himmelblau"])
        );

        // Same again: nothing to do (the profile is now in common-auth).
        sys.put(
            "/etc/pam.d/common-auth",
            "auth [success=end default=ignore] pam_himmelblau.so\nauth pam_unix.so\n",
        );
        let again = DirectorySignin.apply(&sys, "x", &setting(), Some(&rec));
        assert_eq!(again.state, SettingState::Compliant, "{:?}", again.detail);

        // Dropped: everything back.
        DirectorySignin
            .remove(&sys, again.record.as_ref().unwrap())
            .unwrap();
        assert!(sys.file(HIMMELBLAU_CONF).is_none());
        assert!(sys.file(ds::SUDOERS_FILE).is_none());
        assert!(!sys
            .file("/etc/pam.d/sshd")
            .unwrap()
            .contains(ds::BLOCK_BEGIN));
        assert!(sys
            .file(NSSWITCH)
            .unwrap()
            .contains("passwd: files systemd\n"));
        assert!(sys
            .ran()
            .iter()
            .any(|c| c == "pam-auth-update --package --disable himmelblau"));
        assert!(sys
            .ran()
            .iter()
            .any(|c| c == "apt-get remove -y himmelblau nss-himmelblau pam-himmelblau"));
    }

    #[test]
    fn bad_values_change_nothing() {
        let sys = ubuntu();
        let mut v = setting();
        v["admin_groups"] = json!(["x\" ALL=(ALL) NOPASSWD: ALL"]);
        let a = DirectorySignin.apply(&sys, "x", &v, None);
        assert_eq!(a.state, SettingState::Failed);
        assert!(sys.ran().is_empty());
        let other = FakeSys::new(Platform::Linux);
        other.put("/etc/os-release", "ID=arch\n");
        let a = DirectorySignin.apply(&other, "x", &setting(), None);
        assert_eq!(a.state, SettingState::Unsupported);
        let mut v = setting();
        v["provider"] = json!("authd");
        v["allowed_groups"] = json!([]);
        v["client_id"] = json!("c");
        let rocky = FakeSys::new(Platform::Linux);
        rocky.put("/etc/os-release", "ID=rocky\nID_LIKE=\"rhel fedora\"\n");
        assert_eq!(
            DirectorySignin.apply(&rocky, "x", &v, None).state,
            SettingState::Unsupported
        );
    }

    #[test]
    fn ssh_and_greeters() {
        let sys = ubuntu();
        sys.answer("dpkg-query -W -f=${Status}", 0, "install ok installed");
        let mut v = setting();
        v["ssh"] = json!(true);
        v["greeters"] = json!(["console"]);
        let a = DirectorySignin.apply(&sys, "x", &v, None);
        assert_eq!(
            a.state,
            SettingState::Failed,
            "lookup fails without an answer"
        );
        assert!(!sys
            .file("/etc/pam.d/sshd")
            .unwrap()
            .contains(ds::BLOCK_BEGIN));
        assert!(sys
            .file("/etc/pam.d/gdm-password")
            .unwrap()
            .contains(ds::BLOCK_BEGIN));
        // gdm allowed again: its block comes out.
        v["greeters"] = json!(["gdm", "console"]);
        DirectorySignin.apply(&sys, "x", &v, a.record.as_ref());
        assert!(!sys
            .file("/etc/pam.d/gdm-password")
            .unwrap()
            .contains(ds::BLOCK_BEGIN));
    }

    #[test]
    fn sssd_on_rocky_uses_authselect_and_refuses_a_foreign_sssd() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put(
            "/etc/os-release",
            "ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n",
        );
        sys.put("/etc/sudoers", "#includedir /etc/sudoers.d\n");
        sys.answer("authselect current --raw", 0, "local\n");
        let v = json!({
            "provider": "sssd_idp", "idp": "oidc", "issuer": "https://kc.lab/realms/lab",
            "client_id": "linux", "client_secret": "s3cret",
        });
        let a = DirectorySignin.apply(&sys, "x", &v, None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        assert!(sys
            .ran()
            .iter()
            .any(|c| c
                == "authselect select sssd with-mkhomedir --force --backup=mydm-directory-signin"));
        assert!(sys
            .file(SSSD_CONF)
            .unwrap()
            .contains("idp_type = keycloak:https://kc.lab/admin/realms/lab"));
        let rec = a.record.unwrap();
        assert_eq!(rec["authselect_previous"], json!("local"));
        DirectorySignin.remove(&sys, &rec).unwrap();
        assert!(sys
            .ran()
            .iter()
            .any(|c| c == "authselect select local --force"));
        assert!(sys.file(SSSD_CONF).is_none());

        let other = FakeSys::new(Platform::Linux);
        other.put("/etc/os-release", "ID=fedora\n");
        other.put(SSSD_CONF, "[sssd]\ndomains = corp.example\n");
        let a = DirectorySignin.apply(&other, "x", &v, None);
        assert_eq!(a.state, SettingState::Failed);
        assert!(a.detail.unwrap().contains("already configured"));
        assert_eq!(
            other.file(SSSD_CONF).unwrap(),
            "[sssd]\ndomains = corp.example\n"
        );
    }

    #[test]
    fn inventory_lists_local_and_directory_accounts() {
        let sys = ubuntu();
        sys.put(
            "/etc/passwd",
            "root:x:0:0:root:/root:/bin/bash\nlab:x:1000:1000::/home/lab:/bin/bash\nnobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n",
        );
        sys.put(
            HIMMELBLAU_CONF,
            &ds::himmelblau_conf(&serde_json::from_value(setting()).unwrap()),
        );
        sys.put("/home/lab/.bashrc", "");
        sys.put("/home/ann@contoso.com/.bashrc", "");
        sys.answer(
            "getent passwd ann@contoso.com",
            0,
            "ann@contoso.com:x:20001:20001::/home/ann@contoso.com:/bin/bash\n",
        );
        let s = inventory(&sys).unwrap();
        assert_eq!(s.provider.as_deref(), Some("himmelblau"));
        let names: Vec<(&str, &str)> = s
            .accounts
            .iter()
            .map(|a| (a.name.as_str(), a.source.as_str()))
            .collect();
        assert_eq!(
            names,
            vec![("lab", "local"), ("ann@contoso.com", "himmelblau")]
        );
        assert!(inventory(&FakeSys::new(Platform::Windows)).is_none());
    }
}
