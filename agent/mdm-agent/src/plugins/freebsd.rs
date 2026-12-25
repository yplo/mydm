// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! FreeBSD settings (docs/design/freebsd-agent.md): `freebsd.sysctl@1`, `freebsd.rc_conf@1`,
//! `freebsd.pf@1` and `freebsd.updates@1`, and the FreeBSD side of the reused `desktop.` types
//! (`desktop.password@1` through `login.conf` and pam_passwdqc, `desktop.time@1` through `ntpd` and `tzsetup`).
//! `freebsd.pkg_package@1` is in `applications.rs` beside the other package formats.
//!
//! Like the Linux plugins, every apply is also the drift check, and the record keeps what was
//! there before, so dropping a setting gives the device back as it was.

use super::conf;
use super::{Applied, Plugin};
use crate::sys::Sys;
use mdm_core::policy::SettingState;
use mdm_core::Platform;
use serde_json::{json, Map, Value};
use std::path::Path;

/// Where `freebsd.sysctl@1` keeps its values. FreeBSD 14 and 15 don't read this folder at boot
/// themselves, so the agent's rc.d script loads `mydm-*.conf` from it before the agent starts
/// (`crate::service::rc_script`); the agent then checks the live values at every sync.
pub const SYSCTL_DIR: &str = "/etc/sysctl.conf.d";

fn run_ok(sys: &dyn Sys, prog: &str, args: &[&str]) -> Result<String, String> {
    match sys.run(prog, args) {
        Ok(o) if o.ok() => Ok(o.stdout),
        Ok(o) => Err(format!("{prog}: {}", o.text())),
        Err(e) => Err(format!("{prog}: {e}")),
    }
}

/// `service <name> <action>`: through `run_spawning`, since a start leaves a daemon behind that
/// may keep the descriptors it inherited.
fn service_ok(sys: &dyn Sys, name: &str, action: &str) -> Result<String, String> {
    match sys.run_spawning("service", &[name, action]) {
        Ok(o) if o.ok() => Ok(o.stdout),
        Ok(o) => Err(format!("service: {}", o.text())),
        Err(e) => Err(format!("service: {e}")),
    }
}

/// A sysctl or rc.conf name: never an option, a path or something a shell would read.
fn valid_name(k: &str, dots: bool) -> bool {
    !k.is_empty()
        && k.len() <= 128
        && !k.starts_with(['-', '.'])
        && k.chars().all(|c| {
            c.is_ascii_alphanumeric() || c == '_' || (dots && (c == '.' || c == '-' || c == '%'))
        })
        && !k.contains("..")
}

/// A value that goes on one line of a configuration file.
fn valid_value(v: &str) -> bool {
    v.len() <= 1024 && !v.contains(['\n', '\r', '"', '\0'])
}

fn str_value(v: &Value) -> String {
    v.as_str().map(String::from).unwrap_or_else(|| match v {
        Value::Bool(true) => "YES".into(),
        Value::Bool(false) => "NO".into(),
        other => other.to_string(),
    })
}

// ---- freebsd.sysctl@1 ----

pub struct Sysctl;

fn sysctl_live(sys: &dyn Sys, key: &str) -> Option<String> {
    sys.run("sysctl", &["-n", key])
        .ok()
        .filter(|o| o.ok())
        .map(|o| o.stdout.trim().to_string())
}

/// Put back the values found before; the system's own files win over them.
fn sysctl_put_back(sys: &dyn Sys, before: &Map<String, Value>) {
    for (k, v) in before {
        if let Some(v) = v.as_str().filter(|v| valid_name(k, true) && valid_value(v)) {
            let _ = sys.run("sysctl", &[&format!("{k}={v}")]);
        }
    }
    for f in ["/etc/sysctl.conf", "/etc/sysctl.conf.local"] {
        if sys.exists(Path::new(f)) {
            let _ = sys.run("sysctl", &["-q", "-f", f]);
        }
    }
}

impl Plugin for Sysctl {
    fn name(&self) -> &'static str {
        "freebsd.sysctl"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Freebsd]
    }
    fn apply(&self, sys: &dyn Sys, id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let file = prev
            .and_then(|p| p["file"].as_str())
            .map(String::from)
            .unwrap_or_else(|| format!("{SYSCTL_DIR}/mydm-{}.conf", conf::file_id(id)));
        let mut want: Vec<(String, String)> = value["values"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(k, v)| (k.clone(), str_value(v)))
            .collect();
        want.sort();
        if let Some((k, _)) = want
            .iter()
            .find(|(k, v)| !valid_name(k, true) || !valid_value(v))
        {
            return Applied::failed(format!("invalid parameter {k:?}"), prev.cloned());
        }
        let mut before = prev
            .and_then(|p| p["before"].as_object().cloned())
            .unwrap_or_default();
        for (k, _) in &want {
            if !before.contains_key(k) {
                if let Some(l) = sysctl_live(sys, k) {
                    before.insert(k.clone(), json!(l));
                }
            }
        }
        // Parameters an earlier version of the setting named and this one doesn't.
        let dropped = conf::take_dropped(&mut before, &want);
        let record = Some(json!({"file": file, "before": before}));
        let content =
            std::iter::once("# Managed by the MyDM agent (freebsd.sysctl@1)\n".to_string())
                .chain(want.iter().map(|(k, v)| format!("{k}={v}\n")))
                .collect::<String>();
        let wrote = match conf::apply_file(sys, &file, &content, 0o644) {
            Ok(c) => c,
            Err(e) => return Applied::failed(e.to_string(), record),
        };
        if !dropped.is_empty() {
            sysctl_put_back(sys, &dropped);
        }
        let differs = |k: &str, v: &str| !sysctl_live(sys, k).is_some_and(|l| l == v);
        let drift: Vec<&(String, String)> = want.iter().filter(|(k, v)| differs(k, v)).collect();
        if drift.is_empty() {
            return Applied::ok(wrote || !dropped.is_empty(), record);
        }
        let mut bad = vec![];
        for (k, v) in drift {
            if let Err(e) = run_ok(sys, "sysctl", &[&format!("{k}={v}")]) {
                bad.push(format!("{k}: {}", e.trim()));
            } else if differs(k, v) {
                // Read-only at run time (a loader tunable) or refused by the kernel.
                let is = sysctl_live(sys, k).unwrap_or_else(|| "unknown".into());
                bad.push(format!("{k}: is {is} (wanted {v})"));
            }
        }
        if bad.is_empty() {
            Applied::ok(true, record)
        } else {
            Applied::failed(bad.join("; "), record)
        }
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        if let Some(f) = record["file"].as_str() {
            sys.remove(Path::new(f)).map_err(|e| e.to_string())?;
        }
        if let Some(before) = record["before"].as_object() {
            sysctl_put_back(sys, before);
        }
        Ok(())
    }
}

// ---- freebsd.rc_conf@1 ----

pub struct RcConf;

/// `sysrc -n var`: the value, or `None` when it isn't set (exit code 1).
fn sysrc_get(sys: &dyn Sys, var: &str) -> Option<String> {
    sys.run("sysrc", &["-n", var])
        .ok()
        .filter(|o| o.ok())
        .map(|o| o.stdout.trim_end_matches(['\n', '\r']).to_string())
}

fn sysrc_put(sys: &dyn Sys, var: &str, old: Option<&str>) -> Result<(), String> {
    match old {
        Some(v) => run_ok(sys, "sysrc", &[&format!("{var}={v}")]).map(|_| ()),
        None => run_ok(sys, "sysrc", &["-x", var]).map(|_| ()),
    }
}

/// The variable that turns a service on: what its script says it reads (`service nfsd rcvar`
/// answers `nfs_server_enable`), else `<name>_enable`.
fn rcvar(sys: &dyn Sys, svc: &str) -> String {
    sys.run("service", &[svc, "rcvar"])
        .ok()
        .and_then(|o| {
            o.stdout
                .lines()
                .filter(|l| !l.trim_start().starts_with('#'))
                .find_map(|l| l.split_once('='))
                .map(|(var, _)| var.trim().trim_start_matches('$').to_string())
        })
        .filter(|v| v.ends_with("_enable") && valid_name(v, false))
        .unwrap_or_else(|| format!("{svc}_enable"))
}

fn running(sys: &dyn Sys, svc: &str) -> bool {
    sys.run("service", &[svc, "status"]).is_ok_and(|o| o.ok())
}

struct Service {
    name: String,
    enable: bool,
    flags: Option<String>,
}

/// rc.conf variables to set, and the services they cover.
type RcWanted = (Vec<(String, String)>, Vec<Service>);

fn rc_wanted(sys: &dyn Sys, value: &Value) -> Result<RcWanted, String> {
    let mut vars = vec![];
    for (k, v) in value["variables"].as_object().into_iter().flatten() {
        let v = str_value(v);
        if !valid_name(k, false) || !valid_value(&v) {
            return Err(format!("invalid rc.conf variable {k:?}"));
        }
        vars.push((k.clone(), v));
    }
    let mut services = vec![];
    for (name, s) in value["services"].as_object().into_iter().flatten() {
        if !valid_name(name, false) {
            return Err(format!("invalid service name {name:?}"));
        }
        let enable = s["enable"].as_bool().unwrap_or(true);
        let flags = s["flags"].as_str().map(String::from);
        if flags.as_deref().is_some_and(|f| !valid_value(f)) {
            return Err(format!("invalid flags for {name}"));
        }
        // A policy that also names the variable itself (templates did, for older agents) says it once.
        let switch = rcvar(sys, name);
        vars.retain(|(k, _)| *k != switch);
        vars.push((switch, if enable { "YES" } else { "NO" }.into()));
        if let Some(f) = &flags {
            vars.push((format!("{name}_flags"), f.clone()));
        }
        services.push(Service {
            name: name.clone(),
            enable,
            flags,
        });
    }
    Ok((vars, services))
}

impl Plugin for RcConf {
    fn name(&self) -> &'static str {
        "freebsd.rc_conf"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Freebsd]
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let (vars, services) = match rc_wanted(sys, value) {
            Ok(w) => w,
            Err(e) => return Applied::failed(e, prev.cloned()),
        };
        let mut before: Map<String, Value> = prev
            .and_then(|p| p["before"].as_object().cloned())
            .unwrap_or_default();
        let mut was_running: Map<String, Value> = prev
            .and_then(|p| p["running"].as_object().cloned())
            .unwrap_or_default();
        // Variables an earlier value of this setting set and this one doesn't: put back.
        let mut errors = vec![];
        let mut changed = false;
        let stale: Vec<String> = before
            .keys()
            .filter(|k| !vars.iter().any(|(n, _)| n == *k))
            .cloned()
            .collect();
        for k in stale {
            let old = before.remove(&k).unwrap_or(Value::Null);
            match sysrc_put(sys, &k, old.as_str()) {
                Ok(()) => changed = true,
                Err(e) => errors.push(e),
            }
        }
        for (k, v) in &vars {
            let cur = sysrc_get(sys, k);
            if !before.contains_key(k) {
                before.insert(k.clone(), json!(cur));
            }
            if cur.as_deref() != Some(v.as_str()) {
                match run_ok(sys, "sysrc", &[&format!("{k}={v}")]) {
                    Ok(_) => changed = true,
                    Err(e) => errors.push(e),
                }
            }
        }
        // Services: running when enabled, stopped when disabled. Flags apply at a restart, so a
        // running service whose flags changed is restarted.
        for s in &services {
            let up = running(sys, &s.name);
            was_running.entry(s.name.clone()).or_insert(json!(up));
            let flags_changed = s.flags.is_some()
                && prev.is_some_and(|p| p["flags"][&s.name].as_str() != s.flags.as_deref());
            let action = match (s.enable, up) {
                (true, false) => Some("start"),
                (true, true) if flags_changed => Some("restart"),
                (false, true) => Some("stop"),
                _ => None,
            };
            if let Some(a) = action {
                match service_ok(sys, &s.name, a) {
                    Ok(_) => changed = true,
                    Err(e) => errors.push(e),
                }
                if s.enable != running(sys, &s.name) {
                    errors.push(format!(
                        "{} is {} after `service {} {a}`",
                        s.name,
                        if s.enable {
                            "not running"
                        } else {
                            "still running"
                        },
                        s.name
                    ));
                }
            }
        }
        let flags: Map<String, Value> = services
            .iter()
            .filter_map(|s| s.flags.as_ref().map(|f| (s.name.clone(), json!(f))))
            .collect();
        let record = Some(json!({"before": before, "running": was_running, "flags": flags}));
        if errors.is_empty() {
            Applied::ok(changed, record)
        } else {
            Applied::failed(errors.join("; "), record)
        }
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        let mut errors = vec![];
        for (k, old) in record["before"].as_object().into_iter().flatten() {
            if valid_name(k, false) {
                if let Err(e) = sysrc_put(sys, k, old.as_str().filter(|v| valid_value(v))) {
                    errors.push(e);
                }
            }
        }
        // Back to running or stopped as found (`one…` works whatever rc.conf now says).
        for (svc, up) in record["running"].as_object().into_iter().flatten() {
            if !valid_name(svc, false) {
                continue;
            }
            match (up.as_bool(), running(sys, svc)) {
                (Some(true), false) => {
                    let _ = service_ok(sys, svc, "onestart");
                }
                (Some(false), true) => {
                    let _ = service_ok(sys, svc, "onestop");
                }
                _ => {}
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
}

// ---- freebsd.pf@1 ----

pub struct Pf;

pub const PF_CONF: &str = "/etc/pf.conf";
pub const PF_RULES: &str = "/etc/pf.mydm.conf";
const PF_ANCHOR: &str = "anchor \"mydm\"";
const PF_LOAD: &str = "load anchor \"mydm\" from \"/etc/pf.mydm.conf\"";

/// `pfctl -a mydm -sr` as pf prints the loaded rules (the drift check compares it).
fn pf_loaded(sys: &dyn Sys) -> Option<String> {
    sys.run("pfctl", &["-a", "mydm", "-s", "rules"])
        .ok()
        .filter(|o| o.ok())
        .map(|o| o.stdout)
}

fn pf_enabled(sys: &dyn Sys) -> bool {
    sys.run("pfctl", &["-s", "info"])
        .is_ok_and(|o| o.stdout.lines().any(|l| l.starts_with("Status: Enabled")))
}

/// The site's pf.conf with the two lines that evaluate and load the anchor (in the agent's
/// marked block), or `None` when they are there already.
fn pf_conf_with_anchor(cur: &str) -> Option<String> {
    let has = |l: &str| cur.lines().any(|x| x.trim() == l);
    if has(PF_ANCHOR) && has(PF_LOAD) {
        return None;
    }
    let mut s = conf::unset(cur);
    s.push_str(&format!(
        "{}\n{PF_ANCHOR}\n{PF_LOAD}\n{}\n",
        conf::BEGIN,
        conf::END
    ));
    Some(s)
}

impl Plugin for Pf {
    fn name(&self) -> &'static str {
        "freebsd.pf"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Freebsd]
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let rules = value["rules"].as_str().unwrap_or_default();
        if rules.len() > 65536 || rules.contains('\0') {
            return Applied::failed("rules too long", prev.cloned());
        }
        let enable = value["enable"].as_bool().unwrap_or(true);
        let mut rec = prev.cloned().unwrap_or_else(|| json!({}));
        let mut changed = false;
        // The anchor's own file, checked by pf before it is loaded, so a typo never leaves the
        // device with half a ruleset.
        // MyDM's own addresses first (docs/design/server-access-policy.md).
        let access = super::server_access::pf_lines(&super::server_access::held_allow(sys));
        let access = if access.is_empty() {
            String::new()
        } else {
            format!("{}\n", access.join("\n"))
        };
        let content = format!("# Managed by the MyDM agent (freebsd.pf@1)\n{access}{rules}\n");
        let wrote = match sys.read_string(Path::new(PF_RULES)) {
            Ok(Some(c)) if c == content => false,
            Ok(_) => {
                // FreeBSD 15's pfctl talks to pf over netlink and fails ("Failed to open netlink")
                // while pf isn't loaded, even for a dry run (found on mdm-fbsd15, 22 Dec 2026).
                let _ = sys.run("kldload", &["-n", "pf"]);
                let check = sys
                    .run_input(
                        "pfctl",
                        &["-n", "-a", "mydm", "-f", "-"],
                        content.as_bytes(),
                    )
                    .map_err(|e| e.to_string())
                    .and_then(|o| if o.ok() { Ok(()) } else { Err(o.text()) });
                if let Err(e) = check {
                    return Applied::failed(
                        format!("pf refuses the rules: {}", e.trim()),
                        Some(rec),
                    );
                }
                if let Err(e) = sys.write(Path::new(PF_RULES), content.as_bytes(), 0o600) {
                    return Applied::failed(e.to_string(), Some(rec));
                }
                true
            }
            Err(e) => return Applied::failed(e.to_string(), Some(rec)),
        };
        // pf.conf: created when there is none (recorded, removed on undo), else the two anchor
        // lines added in a marked block; the site's own rules are never touched.
        let cur = match sys.read_string(Path::new(PF_CONF)) {
            Ok(c) => c,
            Err(e) => return Applied::failed(e.to_string(), Some(rec)),
        };
        if cur.is_none() && rec.get("created_pf_conf").is_none() {
            rec["created_pf_conf"] = json!(true);
        }
        if let Some(new) = pf_conf_with_anchor(cur.as_deref().unwrap_or_default()) {
            if let Err(e) = sys.write(Path::new(PF_CONF), new.as_bytes(), 0o600) {
                return Applied::failed(e.to_string(), Some(rec));
            }
            changed = true;
        }
        if enable {
            if rec.get("pf_enable_before").is_none() {
                rec["pf_enable_before"] = json!(sysrc_get(sys, "pf_enable"));
            }
            if sysrc_get(sys, "pf_enable").as_deref() != Some("YES") {
                if let Err(e) = run_ok(sys, "sysrc", &["pf_enable=YES"]) {
                    return Applied::failed(e, Some(rec));
                }
                changed = true;
            }
            if !pf_enabled(sys) {
                if rec.get("pf_was_running").is_none() {
                    rec["pf_was_running"] = json!(false);
                }
                // `service pf start` loads pf.conf (with the anchor) and enables pf.
                if let Err(e) = service_ok(sys, "pf", "start") {
                    return Applied::failed(e, Some(rec));
                }
                changed = true;
            }
        }
        // Load the anchor when the file changed or what pf holds isn't what the agent loaded.
        let loaded = pf_loaded(sys);
        if wrote || loaded.is_none() || rec["loaded"].as_str() != loaded.as_deref() {
            if let Err(e) = run_ok(sys, "pfctl", &["-a", "mydm", "-f", PF_RULES]) {
                return Applied::failed(e, Some(rec));
            }
            rec["loaded"] = json!(pf_loaded(sys));
            changed = true;
        }
        if enable && !pf_enabled(sys) {
            return Applied::failed("pf is not enabled", Some(rec));
        }
        if !enable && !pf_enabled(sys) {
            let mut a = Applied::ok(changed, Some(rec));
            a.detail = Some("rules loaded; pf itself is off on this device".into());
            return a;
        }
        Applied::ok(changed, Some(rec))
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        let _ = sys.run("pfctl", &["-a", "mydm", "-F", "rules"]);
        sys.remove(Path::new(PF_RULES)).map_err(|e| e.to_string())?;
        if record["created_pf_conf"] == json!(true) {
            sys.remove(Path::new(PF_CONF)).map_err(|e| e.to_string())?;
        } else {
            conf::remove_keys(sys, PF_CONF).map_err(|e| e.to_string())?;
        }
        if record["pf_was_running"] == json!(false) {
            let _ = service_ok(sys, "pf", "onestop");
        }
        if let Some(b) = record.get("pf_enable_before") {
            sysrc_put(sys, "pf_enable", b.as_str())?;
        }
        Ok(())
    }
}

// ---- freebsd.updates@1 ----

pub struct Updates;

/// Whether `hour` (0–23) is in the window starting at `start` for `hours` hours (wraps midnight).
fn in_window(hour: u32, start: u32, hours: u32) -> bool {
    if hours >= 24 {
        return true;
    }
    (hour + 24 - start) % 24 < hours
}

/// Base system packages (pkgbase, FreeBSD 15): `/bin/sh` belongs to a package, so the base
/// system updates through pkg and `freebsd-update` refuses to run.
fn pkgbase(sys: &dyn Sys) -> bool {
    sys.run("pkg", &["which", "-q", "/bin/sh"])
        .is_ok_and(|o| o.ok() && !o.stdout.trim().is_empty() && !o.stdout.contains("not found"))
}

/// Packages `pkg upgrade -n` would upgrade.
fn pkg_pending(sys: &dyn Sys) -> Result<u32, String> {
    let o = sys
        .run("pkg", &["upgrade", "-n", "-q"])
        .map_err(|e| format!("pkg: {e}"))?;
    // Exit 1 with a list means "there is something to upgrade" in dry-run mode.
    Ok(o.stdout
        .lines()
        .filter(|l| {
            let t = l.trim_start();
            t.contains(": ")
                && (t.contains(" -> ") || t.contains("[new]") || t.starts_with("Installing"))
        })
        .count() as u32)
}

/// `freebsd-update updatesready`: 0 = updates fetched and ready, 2 = none.
fn base_ready(sys: &dyn Sys) -> bool {
    sys.run("freebsd-update", &["updatesready"])
        .is_ok_and(|o| o.code == 0)
}

/// Whether a kernel is installed that only runs after a restart.
pub fn new_kernel_waits(sys: &dyn Sys) -> bool {
    let v = |f: &str| run_ok(sys, "freebsd-version", &[f]).map(|s| s.trim().to_string());
    matches!((v("-k"), v("-r")), (Ok(a), Ok(b)) if !a.is_empty() && a != b)
}

/// Why updates wait although the window is open: business hours or a battery
/// (`mdm.update_schedule@1`, crate::schedule). `None`: go ahead.
fn held(kind: mdm_core::update_schedule::Kind, item: &str, security: bool) -> Option<String> {
    let d = crate::schedule::check(kind, item, security);
    (!d.goes()).then(|| d.detail().unwrap_or_else(|| "update schedule".into()))
}

impl Plugin for Updates {
    fn name(&self) -> &'static str {
        "freebsd.updates"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Freebsd]
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        use mdm_core::update_schedule::Kind;
        let mode = |k: &str| value[k].as_str().unwrap_or("notify");
        let (base, packages) = (mode("base"), mode("packages"));
        for m in [base, packages] {
            if !matches!(m, "off" | "notify" | "install") {
                return Applied::failed(format!("unknown mode {m:?}"), prev.cloned());
            }
        }
        let check_hours = value["check_hours"]
            .as_u64()
            .unwrap_or(24)
            .clamp(1, 24 * 30);
        let start = value["window"]["start_hour"].as_u64().unwrap_or(2) as u32 % 24;
        let hours = value["window"]["hours"].as_u64().unwrap_or(4).min(24) as u32;
        let reboot = value["reboot"].as_str() == Some("when_needed");
        let now = chrono::Utc::now();
        let local_hour = chrono::Local::now()
            .format("%H")
            .to_string()
            .parse::<u32>()
            .unwrap_or(0);
        let open = in_window(local_hour, start, hours);
        let mut rec = prev.cloned().unwrap_or_else(|| json!({}));
        let due = rec["checked"]
            .as_i64()
            .is_none_or(|t| now.timestamp() - t >= (check_hours * 3600) as i64);
        let pkgbase = pkgbase(sys);
        let mut notes = vec![];
        let mut errors = vec![];
        let mut changed = false;

        // Base system through freebsd-update (not on pkgbase systems: pkg carries the base).
        if base != "off" && !pkgbase {
            if due {
                if let Err(e) = run_ok(sys, "freebsd-update", &["fetch", "--not-running-from-cron"])
                {
                    errors.push(e);
                }
            }
            if base_ready(sys) {
                // Base system updates are security and errata fixes: the shorter deferral applies.
                let wait = (base == "install" && open)
                    .then(|| held(Kind::Os, "freebsd:base", true))
                    .flatten();
                if let Some(why) = wait {
                    notes.push(format!("base system updates waiting: {why}"));
                } else if base == "install" && open {
                    match run_ok(
                        sys,
                        "freebsd-update",
                        &["install", "--not-running-from-cron"],
                    ) {
                        Ok(_) => {
                            changed = true;
                            notes.push("base system updated".to_string());
                        }
                        Err(e) => errors.push(e),
                    }
                } else {
                    notes.push("base system updates waiting".to_string());
                }
            }
        }
        // Packages (and the base system on pkgbase).
        if packages != "off" || (pkgbase && base != "off") {
            if due {
                let _ = sys.run("pkg", &["update", "-q"]);
            }
            match pkg_pending(sys) {
                Ok(0) => {}
                Ok(n) if (packages == "install" || (pkgbase && base == "install")) && open => {
                    // With pkgbase the same upgrade carries the base system.
                    let kind = if pkgbase { Kind::Os } else { Kind::App };
                    if let Some(why) = held(kind, "freebsd:packages", pkgbase) {
                        notes.push(format!("{n} package upgrades waiting: {why}"));
                    } else {
                        match run_ok(sys, "pkg", &["upgrade", "-y", "-q"]) {
                            Ok(_) => {
                                changed = true;
                                notes.push(format!("{n} packages upgraded"));
                            }
                            Err(e) => errors.push(e),
                        }
                    }
                }
                Ok(n) => notes.push(format!("{n} package upgrades waiting")),
                Err(e) => errors.push(e),
            }
        }
        if due {
            rec["checked"] = json!(now.timestamp());
        }
        // A new kernel runs only after a restart.
        let needs_reboot = new_kernel_waits(sys);
        if needs_reboot {
            let wait = (reboot && open)
                .then(|| held(Kind::Restart, "", false))
                .flatten();
            if let Some(why) = wait {
                notes.push(format!("restart for the new kernel waiting: {why}"));
            } else if reboot && open {
                let _ = sys.run(
                    "shutdown",
                    &["-r", "+5", "MyDM: restarting for system updates"],
                );
                notes.push("restarting in 5 minutes for the new kernel".into());
            } else {
                notes.push("a restart finishes the update".into());
            }
        }
        if !errors.is_empty() {
            return Applied::failed(errors.join("; "), Some(rec));
        }
        let waiting = notes.iter().any(|n| n.contains("waiting")) || needs_reboot;
        Applied {
            state: if waiting && !changed {
                SettingState::Pending
            } else if changed {
                SettingState::Applied
            } else {
                SettingState::Compliant
            },
            detail: (!notes.is_empty()).then(|| notes.join("; ")),
            record: Some(rec),
        }
    }
    fn remove(&self, _sys: &dyn Sys, _record: &Value) -> Result<(), String> {
        // Updates aren't taken back; dropping the setting only stops the agent installing them.
        Ok(())
    }
}

// ---- desktop.password@1 on FreeBSD: login.conf ----

pub const LOGIN_CONF: &str = "/etc/login.conf";

/// The capability's name: `minpasswordlen=8` → `minpasswordlen`, `mixpasswordcase@` → itself.
fn cap_name(cap: &str) -> &str {
    cap.split(['=', '#', '@']).next().unwrap_or(cap)
}

/// `login.conf` with `caps` set in the `default` class: fields of the same names removed from
/// the class (returned, for undo), the agent's fields on one line right after `default:\`.
/// `None` when there is no `default` class.
pub fn login_conf_set(
    content: &str,
    caps: &[String],
    drop: &[&str],
) -> Option<(String, Vec<String>)> {
    let lines: Vec<&str> = content.lines().collect();
    let start = lines.iter().position(|l| {
        l.split(':')
            .next()
            .is_some_and(|names| names.split('|').any(|n| n == "default"))
            && !l.starts_with('#')
    })?;
    let mut end = start;
    while end + 1 < lines.len() && lines[end].trim_end().ends_with('\\') {
        end += 1;
    }
    let names: Vec<&str> = caps
        .iter()
        .map(|c| cap_name(c))
        .chain(drop.iter().copied())
        .collect();
    let mut removed = vec![];
    let mut out: Vec<String> = lines[..=start].iter().map(|s| s.to_string()).collect();
    if !caps.is_empty() {
        out.push(format!("\t:{}:\\", caps.join(":")));
    }
    for (i, l) in lines.iter().enumerate().take(end + 1).skip(start + 1) {
        let cont = l.trim_end().ends_with('\\');
        let body = l.trim_end().trim_end_matches('\\');
        let lead: String = body.chars().take_while(|c| c.is_whitespace()).collect();
        let fields: Vec<&str> = body.trim().split(':').collect();
        let mut kept = vec![];
        for f in &fields {
            if !f.is_empty() && names.contains(&cap_name(f)) {
                removed.push(f.to_string());
            } else {
                kept.push(*f);
            }
        }
        let joined = kept.join(":");
        // A line left with only colons is dropped, except the class's last line, which must
        // stay to end the entry.
        if joined.chars().all(|c| c == ':') && i != end {
            continue;
        }
        let line = if joined.chars().all(|c| c == ':') {
            format!("{lead}:")
        } else {
            format!("{lead}{joined}")
        };
        out.push(if cont { format!("{line}\\") } else { line });
    }
    out.extend(lines[end + 1..].iter().map(|s| s.to_string()));
    let mut s = out.join("\n");
    s.push('\n');
    Some((s, removed))
}

/// The password check of `passwd` itself. Since FreeBSD 14 nothing reads `minpasswordlen` and
/// `mixpasswordcase`: length and mix are pam_passwdqc's, which ships switched off.
pub const PAM_PASSWD: &str = "/etc/pam.d/passwd";
const PAM_MARK: &str = "# MyDM password rules (desktop.password@1): this line and the next";
/// Before a pam_passwdqc line of the site's own while MyDM's is in use.
const PAM_OFF: &str = "#MyDM-off# ";

/// The pam_passwdqc arguments for a policy, or `None` when it asks for neither length nor mix.
/// `min` counts for one kind of characters, two, a passphrase, three and four kinds. Root can
/// still set any password, as on Linux.
fn passwdqc_args(v: &Value) -> Option<String> {
    let n = v["min_length"].as_i64().filter(|n| *n > 0);
    let mix = v["complexity"].as_bool() == Some(true);
    let min = match (n, mix) {
        (None, false) => return None,
        (n, true) => {
            let n = n.unwrap_or(3);
            format!("disabled,disabled,disabled,{n},{n}")
        }
        (Some(n), false) => format!("{n},{n},{n},{n},{n}"),
    };
    Some(format!("min={min} max=128 enforce=users"))
}

/// `/etc/pam.d/passwd` with MyDM's pam_passwdqc line before the other password lines, or as the
/// site had it (`None`). A pam_passwdqc line of the site's own is switched off meanwhile: two
/// would ask twice. `None` back when the file has no password line.
pub fn passwdqc_set(content: &str, args: Option<&str>) -> Option<String> {
    let mut lines: Vec<String> = vec![];
    let mut it = content.lines();
    while let Some(l) = it.next() {
        if l == PAM_MARK {
            it.next();
        } else {
            lines.push(l.strip_prefix(PAM_OFF).unwrap_or(l).to_string());
        }
    }
    if let Some(args) = args {
        let password = |l: &str| l.split_whitespace().next() == Some("password");
        let at = lines.iter().position(|l| password(l))?;
        for l in &mut lines {
            if password(l) && l.contains("pam_passwdqc.so") {
                *l = format!("{PAM_OFF}{l}");
            }
        }
        lines.insert(at, format!("password\trequisite\tpam_passwdqc.so\t{args}"));
        lines.insert(at, PAM_MARK.to_string());
    }
    let mut s = lines.join("\n");
    s.push('\n');
    Some(s)
}

/// Write the rules of `passwd`; whether the file changed.
fn passwdqc_apply(sys: &dyn Sys, args: Option<&str>) -> Result<bool, String> {
    let Some(cur) = sys
        .read_string(Path::new(PAM_PASSWD))
        .map_err(|e| e.to_string())?
    else {
        return match args {
            Some(_) => Err(format!("no {PAM_PASSWD}: password length and mix not set")),
            None => Ok(false),
        };
    };
    let new = passwdqc_set(&cur, args).ok_or(format!("{PAM_PASSWD} has no password line"))?;
    if new.trim_end() == cur.trim_end() {
        return Ok(false);
    }
    sys.write(Path::new(PAM_PASSWD), new.as_bytes(), 0o644)
        .map_err(|e| e.to_string())?;
    Ok(true)
}

/// What `desktop.password@1` asks of FreeBSD: login.conf capabilities, and what FreeBSD can't do.
fn password_caps(v: &Value) -> (Vec<String>, Vec<&'static str>) {
    let mut caps = vec![];
    let mut missing = vec![];
    if let Some(n) = v["min_length"].as_i64() {
        caps.push(format!("minpasswordlen={n}"));
    }
    if v["complexity"].as_bool() == Some(true) {
        caps.push("mixpasswordcase".to_string());
    }
    if let Some(n) = v["max_age_days"].as_i64().filter(|n| *n > 0) {
        caps.push(format!("passwordtime={n}d"));
    }
    if v["history"].as_i64().is_some_and(|n| n > 0) {
        missing.push("password history");
    }
    if v["min_age_days"].as_i64().is_some_and(|n| n > 0) {
        missing.push("minimum password age");
    }
    if v["lockout_threshold"].as_i64().is_some_and(|n| n > 0) {
        missing.push("account lockout");
    }
    (caps, missing)
}

const MANAGED_CAPS: &[&str] = &["minpasswordlen", "mixpasswordcase", "passwordtime"];

pub fn password_apply(sys: &dyn Sys, v: &Value, prev: Option<&Value>) -> Applied {
    let (caps, missing) = password_caps(v);
    let cur = match sys.read_string(Path::new(LOGIN_CONF)) {
        Ok(Some(c)) => c,
        Ok(None) => return Applied::failed("no /etc/login.conf", prev.cloned()),
        Err(e) => return Applied::failed(e.to_string(), prev.cloned()),
    };
    // Start from the file as it was before the agent's fields, so the found values are kept once.
    let (base, mut before) = match prev.and_then(|p| p["before"].as_array()) {
        Some(b) => {
            let found: Vec<String> = b
                .iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect();
            let restored = login_conf_restore(&cur, &found);
            (restored, found)
        }
        None => (cur.clone(), vec![]),
    };
    let Some((new, removed)) = login_conf_set(&base, &caps, MANAGED_CAPS) else {
        return Applied::failed("login.conf has no default class", prev.cloned());
    };
    if prev.is_none() {
        before = removed;
    }
    let record = Some(json!({"login_conf": true, "before": before}));
    let mut changed = false;
    if new != cur {
        if let Err(e) = sys.write(Path::new(LOGIN_CONF), new.as_bytes(), 0o644) {
            return Applied::failed(e.to_string(), record);
        }
        if let Err(e) = run_ok(sys, "cap_mkdb", &[LOGIN_CONF]) {
            return Applied::failed(e, record);
        }
        changed = true;
    }
    match passwdqc_apply(sys, passwdqc_args(v).as_deref()) {
        Ok(c) => changed |= c,
        Err(e) => return Applied::failed(e, record),
    }
    if !missing.is_empty() {
        return Applied::failed(
            format!(
                "configured, but FreeBSD has no {} in its login rules",
                missing.join(", ")
            ),
            record,
        );
    }
    let mut a = Applied::ok(changed, record);
    if caps.iter().any(|c| c.starts_with("passwordtime")) {
        a.detail = Some("password age applies to passwords set from now on".into());
    }
    a
}

/// `login.conf` without the agent's fields and with the fields found before put back.
fn login_conf_restore(content: &str, before: &[String]) -> String {
    match login_conf_set(content, before, MANAGED_CAPS) {
        Some((s, _)) => s,
        None => content.to_string(),
    }
}

pub fn password_remove(sys: &dyn Sys, record: &Value) -> Result<(), String> {
    passwdqc_apply(sys, None)?;
    let before: Vec<String> = record["before"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|x| x.as_str().map(String::from))
        .collect();
    let Some(cur) = sys
        .read_string(Path::new(LOGIN_CONF))
        .map_err(|e| e.to_string())?
    else {
        return Ok(());
    };
    let new = login_conf_restore(&cur, &before);
    if new != cur {
        sys.write(Path::new(LOGIN_CONF), new.as_bytes(), 0o644)
            .map_err(|e| e.to_string())?;
        run_ok(sys, "cap_mkdb", &[LOGIN_CONF])?;
    }
    Ok(())
}

// ---- desktop.time@1 on FreeBSD: ntpd and tzsetup ----

pub const NTP_CONF: &str = "/etc/ntp.conf";
const ZONEINFO: &str = "/var/db/zoneinfo";

pub fn time_apply(
    sys: &dyn Sys,
    list: &[String],
    tz: Option<&str>,
    rec: &mut Value,
) -> Result<bool, String> {
    let mut changed = false;
    if !list.is_empty() {
        let keys: Vec<(String, String)> = list
            .iter()
            .map(|s| ("server".to_string(), format!("{s} iburst")))
            .collect();
        let cur = sys
            .read_string(Path::new(NTP_CONF))
            .map_err(|e| e.to_string())?
            .unwrap_or_default();
        let new = conf::set_off(&cur, &keys, " ", &["pool"]);
        rec["ntp"] = json!("ntpd");
        if rec.get("ntpd_enable_before").is_none() {
            rec["ntpd_enable_before"] = json!(sysrc_get(sys, "ntpd_enable"));
        }
        if sysrc_get(sys, "ntpd_enable").as_deref() != Some("YES") {
            run_ok(sys, "sysrc", &["ntpd_enable=YES"])?;
            changed = true;
        }
        if new != cur {
            sys.write(Path::new(NTP_CONF), new.as_bytes(), 0o644)
                .map_err(|e| e.to_string())?;
            service_ok(sys, "ntpd", "restart")?;
            changed = true;
        } else if !running(sys, "ntpd") {
            service_ok(sys, "ntpd", "start")?;
            changed = true;
        }
    }
    if let Some(tz) = tz {
        let cur = sys
            .read_string(Path::new(ZONEINFO))
            .ok()
            .flatten()
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        if rec.get("tz_before").is_none() && !cur.is_empty() {
            rec["tz_before"] = json!(cur);
        }
        if cur != tz {
            run_ok(sys, "tzsetup", &[tz])?;
            changed = true;
        }
    }
    Ok(changed)
}

pub fn time_remove(sys: &dyn Sys, rec: &Value) -> Result<(), String> {
    if rec["ntp"] == "ntpd" {
        conf::remove_keys(sys, NTP_CONF).map_err(|e| e.to_string())?;
        if let Some(b) = rec.get("ntpd_enable_before") {
            sysrc_put(sys, "ntpd_enable", b.as_str())?;
        }
        if b_yes(rec.get("ntpd_enable_before")) {
            let _ = service_ok(sys, "ntpd", "restart");
        } else {
            let _ = service_ok(sys, "ntpd", "onestop");
        }
    }
    if let Some(tz) = rec["tz_before"].as_str() {
        if valid_tz(tz) {
            run_ok(sys, "tzsetup", &[tz])?;
        }
    }
    Ok(())
}

fn b_yes(v: Option<&Value>) -> bool {
    v.and_then(Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("yes"))
}

fn valid_tz(tz: &str) -> bool {
    !tz.is_empty()
        && tz.len() <= 64
        && !tz.starts_with('-')
        && !tz.contains("..")
        && tz
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/_+-".contains(c))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    #[test]
    fn sysctl_writes_sets_and_puts_back() {
        let sys = FakeSys::new(Platform::Freebsd);
        sys.answer("sysctl -n net.inet.ip.forwarding", 0, "1\n");
        sys.answer("sysctl -n security.bsd.see_other_uids", 0, "1\n");
        let v =
            json!({"values": {"net.inet.ip.forwarding": 0, "security.bsd.see_other_uids": "0"}});
        // The fake kernel keeps its values: set, then reported as refused, with why.
        let a = Sysctl.apply(&sys, "default", &v, None);
        assert_eq!(a.state, SettingState::Failed);
        assert!(a
            .detail
            .as_deref()
            .unwrap()
            .contains("net.inet.ip.forwarding: is 1 (wanted 0)"));
        let file = "/etc/sysctl.conf.d/mydm-default.conf";
        assert_eq!(
            sys.file(file).unwrap(),
            "# Managed by the MyDM agent (freebsd.sysctl@1)\nnet.inet.ip.forwarding=0\nsecurity.bsd.see_other_uids=0\n"
        );
        assert!(sys
            .ran()
            .contains(&"sysctl net.inet.ip.forwarding=0".to_string()));
        // The kernel now has them: compliant, nothing runs but the reads.
        sys.answer("sysctl -n net.inet.ip.forwarding", 0, "0\n");
        sys.answer("sysctl -n security.bsd.see_other_uids", 0, "0\n");
        let rec = a.record.unwrap();
        assert_eq!(rec["before"]["net.inet.ip.forwarding"], "1");
        let r = Sysctl.apply(&sys, "default", &v, Some(&rec));
        assert_eq!(r.state, SettingState::Compliant);
        // One the setting no longer names goes back, and is forgotten.
        let less = json!({"values": {"net.inet.ip.forwarding": 0}});
        let r = Sysctl.apply(&sys, "default", &less, Some(&rec));
        assert_eq!(
            sys.ran().last().unwrap(),
            "sysctl -n net.inet.ip.forwarding"
        );
        assert!(sys
            .ran()
            .contains(&"sysctl security.bsd.see_other_uids=1".to_string()));
        assert_eq!(
            r.record.unwrap()["before"],
            json!({"net.inet.ip.forwarding": "1"})
        );
        sys.put("/etc/sysctl.conf", "");
        Sysctl.remove(&sys, &rec).unwrap();
        assert!(sys.file(file).is_none());
        let ran = sys.ran();
        assert!(
            ran.contains(&"sysctl net.inet.ip.forwarding=1".to_string()),
            "{ran:?}"
        );
        assert_eq!(ran.last().unwrap(), "sysctl -q -f /etc/sysctl.conf");
        // Names that could be options or paths are refused.
        let bad = json!({"values": {"-w": 1}});
        assert_eq!(
            Sysctl.apply(&sys, "x", &bad, None).state,
            SettingState::Failed
        );
    }

    #[test]
    fn rc_conf_sets_starts_and_undoes() {
        let sys = FakeSys::new(Platform::Freebsd);
        sys.answer("sysrc -n", 1, "");
        sys.answer("service sshd status", 1, "sshd is not running.\n");
        sys.answer("service ntpd status", 0, "ntpd is running as pid 5.\n");
        let v = json!({
            "services": {"sshd": {"enable": true, "flags": "-4"}, "ntpd": {"enable": false}},
            "variables": {"clear_tmp_enable": "YES"}
        });
        let a = RcConf.apply(&sys, "default", &v, None);
        let ran = sys.ran();
        for c in [
            "sysrc sshd_enable=YES",
            "sysrc sshd_flags=-4",
            "sysrc ntpd_enable=NO",
            "sysrc clear_tmp_enable=YES",
            "service sshd start",
            "service ntpd stop",
        ] {
            assert!(ran.contains(&c.to_string()), "{c} in {ran:?}");
        }
        // The fake services don't change state, so it says so.
        assert_eq!(a.state, SettingState::Failed);
        let rec = a.record.unwrap();
        assert_eq!(rec["before"]["sshd_enable"], Value::Null);
        assert_eq!(rec["running"]["ntpd"], true);
        // Undo: every variable back (unset ones removed), services as found.
        sys.answer("service ntpd status", 1, "ntpd is not running.\n");
        RcConf.remove(&sys, &rec).unwrap();
        let ran = sys.ran();
        assert!(ran.contains(&"sysrc -x sshd_enable".to_string()));
        assert!(ran.contains(&"sysrc -x clear_tmp_enable".to_string()));
        assert!(ran.contains(&"service ntpd onestart".to_string()));
        // Shell-looking names are refused before anything runs.
        let bad = json!({"variables": {"a;b": "x"}});
        assert_eq!(
            RcConf.apply(&sys, "x", &bad, None).state,
            SettingState::Failed
        );
    }

    #[test]
    fn pf_checks_loads_the_anchor_and_leaves_site_rules() {
        let sys = FakeSys::new(Platform::Freebsd);
        sys.put(PF_CONF, "set skip on lo0\npass all\n");
        sys.answer("sysrc -n pf_enable", 1, "");
        sys.answer("pfctl -s info", 0, "Status: Disabled\n");
        let v = json!({"rules": "block in quick proto tcp to port 23"});
        let a = Pf.apply(&sys, "default", &v, None);
        let ran = sys.ran();
        let check = ran
            .iter()
            .position(|c| c == "pfctl -n -a mydm -f -")
            .unwrap();
        let load = ran
            .iter()
            .position(|c| c == "pfctl -a mydm -f /etc/pf.mydm.conf")
            .unwrap();
        assert!(check < load);
        assert!(ran.contains(&"sysrc pf_enable=YES".to_string()));
        assert!(ran.contains(&"service pf start".to_string()));
        let conf_now = sys.file(PF_CONF).unwrap();
        assert!(conf_now.starts_with("set skip on lo0\npass all\n"));
        assert!(
            conf_now.contains("anchor \"mydm\"\nload anchor \"mydm\" from \"/etc/pf.mydm.conf\"\n")
        );
        // The fake pf stays disabled: reported.
        assert_eq!(a.state, SettingState::Failed);
        let rec = a.record.unwrap();
        // Rules pf refuses are never written or loaded.
        sys.answer("pfctl -n", 1, "syntax error");
        let n = sys.ran().len();
        let bad = Pf.apply(&sys, "default", &json!({"rules": "nonsense"}), Some(&rec));
        assert_eq!(bad.state, SettingState::Failed);
        assert!(!sys.ran()[n..]
            .iter()
            .any(|c| c.starts_with("pfctl -a mydm -f")));
        // Undo: anchor flushed, our lines out, the site's pf.conf as it was.
        Pf.remove(&sys, &rec).unwrap();
        assert_eq!(sys.file(PF_CONF).unwrap(), "set skip on lo0\npass all\n");
        assert!(sys.file(PF_RULES).is_none());
        assert!(sys.ran().contains(&"pfctl -a mydm -F rules".to_string()));
        assert!(sys.ran().contains(&"sysrc -x pf_enable".to_string()));
    }

    #[test]
    fn updates_wait_outside_the_window() {
        assert!(in_window(3, 2, 4));
        assert!(!in_window(6, 2, 4));
        assert!(in_window(1, 23, 4));
        assert!(!in_window(3, 23, 4));
        let sys = FakeSys::new(Platform::Freebsd);
        sys.answer("pkg which", 1, "");
        sys.answer("freebsd-update updatesready", 2, "");
        sys.answer(
            "pkg upgrade -n",
            1,
            "Installed packages to be UPGRADED:\n\tcurl: 8.10.1 -> 8.11.0\n\tsudo: 1.9.15 -> 1.9.16\n",
        );
        sys.answer("freebsd-version -k", 0, "14.3-RELEASE-p2\n");
        sys.answer("freebsd-version -r", 0, "14.3-RELEASE-p2\n");
        // A window that is never open: nothing installed, the upgrades reported as waiting.
        let v = json!({"base": "install", "packages": "install", "window": {"start_hour": 0, "hours": 0}});
        let a = Updates.apply(&sys, "default", &v, None);
        assert_eq!(a.state, SettingState::Pending, "{:?}", a.detail);
        assert_eq!(a.detail.as_deref(), Some("2 package upgrades waiting"));
        assert!(sys
            .ran()
            .contains(&"freebsd-update fetch --not-running-from-cron".to_string()));
        assert!(!sys.ran().iter().any(|c| c == "pkg upgrade -y -q"));
        // Open, but held by `mdm.update_schedule@1` while the machine runs on its battery.
        let v = json!({"base": "install", "packages": "install", "window": {"start_hour": 0, "hours": 24}});
        {
            use mdm_core::update_schedule::{Activity, Schedule};
            let gate = crate::schedule::Gate::with(
                Some(Schedule::from_value(
                    &json!({"hold_while": {"on_battery": true}}),
                )),
                Activity {
                    on_battery: Some(true),
                    ..Default::default()
                },
                chrono::Utc::now(),
                0,
            );
            let _g = crate::schedule::enter(std::sync::Arc::new(gate));
            let a = Updates.apply(&sys, "default", &v, a.record.as_ref());
            assert_eq!(a.state, SettingState::Pending);
            let d = a.detail.unwrap();
            assert!(d.starts_with("2 package upgrades waiting: "), "{d}");
            assert!(d.contains("battery"), "{d}");
            assert!(!sys.ran().iter().any(|c| c == "pkg upgrade -y -q"));
        }
        // Always open: installed.
        let v = json!({"base": "install", "packages": "install", "window": {"start_hour": 0, "hours": 24}});
        let a = Updates.apply(&sys, "default", &v, a.record.as_ref());
        assert_eq!(a.state, SettingState::Applied);
        assert!(sys.ran().contains(&"pkg upgrade -y -q".to_string()));
    }

    #[test]
    fn login_conf_default_class_round_trip() {
        let original = "# comment\ndefault:\\\n\t:passwd_format=sha512:\\\n\t:minpasswordlen=6:\\\n\t:umask=022:\n\nstandard:\\\n\t:tc=default:\n";
        let sys = FakeSys::new(Platform::Freebsd);
        sys.put(LOGIN_CONF, original);
        let pam = "# password\n#password\trequisite\tpam_passwdqc.so\tenforce=users\npassword\trequired\tpam_unix.so\tno_warn try_first_pass nullok\n";
        sys.put(PAM_PASSWD, pam);
        let v = json!({"min_length": 12, "complexity": true, "lockout_threshold": 5});
        let a = password_apply(&sys, &v, None);
        let now = sys.file(LOGIN_CONF).unwrap();
        assert_eq!(
            now,
            "# comment\ndefault:\\\n\t:minpasswordlen=12:mixpasswordcase:\\\n\t:passwd_format=sha512:\\\n\t:umask=022:\n\nstandard:\\\n\t:tc=default:\n"
        );
        assert!(sys.ran().contains(&"cap_mkdb /etc/login.conf".to_string()));
        let rules = sys.file(PAM_PASSWD).unwrap();
        assert!(
            rules.contains("\npassword\trequisite\tpam_passwdqc.so\tmin=disabled,disabled,disabled,12,12 max=128 enforce=users\npassword\trequired\tpam_unix.so"),
            "{rules}"
        );
        // Lockout can't be done on FreeBSD: the device is not protected, so it fails, saying so.
        assert_eq!(a.state, SettingState::Failed);
        assert!(a.detail.unwrap().contains("account lockout"));
        let rec = a.record.unwrap();
        assert_eq!(rec["before"], json!(["minpasswordlen=6"]));
        // Applied again: no change, the found value still remembered.
        let v = json!({"min_length": 12, "complexity": true});
        let n = sys.ran().len();
        let b = password_apply(&sys, &v, Some(&rec));
        assert_eq!(b.state, SettingState::Compliant, "{:?}", b.detail);
        assert_eq!(sys.ran().len(), n);
        assert_eq!(
            b.record.as_ref().unwrap()["before"],
            json!(["minpasswordlen=6"])
        );
        // Undo gives the old length back (on the agent's line, which pam_unix reads the same).
        password_remove(&sys, &b.record.unwrap()).unwrap();
        let back = sys.file(LOGIN_CONF).unwrap();
        assert!(back.contains(":minpasswordlen=6:"), "{back}");
        assert!(!back.contains("mixpasswordcase"));
        assert!(!back.contains("minpasswordlen=12"));
        assert_eq!(sys.file(PAM_PASSWD).unwrap(), pam);
    }

    #[test]
    fn passwdqc_replaces_the_sites_line_and_gives_it_back() {
        let site = "password\trequisite\tpam_passwdqc.so\tmin=disabled,16,16,16,16\npassword\trequired\tpam_unix.so\n";
        let args = passwdqc_args(&json!({"min_length": 10})).unwrap();
        assert_eq!(args, "min=10,10,10,10,10 max=128 enforce=users");
        let ours = passwdqc_set(site, Some(&args)).unwrap();
        assert_eq!(
            ours.lines().filter(|l| l.starts_with("password")).count(),
            2
        );
        assert!(ours.contains("#MyDM-off# password\trequisite"));
        assert_eq!(passwdqc_set(&ours, Some(&args)).unwrap(), ours);
        assert_eq!(passwdqc_set(&ours, None).unwrap(), site);
        assert_eq!(passwdqc_args(&json!({"max_age_days": 90})), None);
        assert_eq!(passwdqc_set("# nothing\n", Some(&args)), None);
    }

    #[test]
    fn a_service_is_switched_by_the_variable_its_script_reads() {
        let sys = FakeSys::new(Platform::Freebsd);
        sys.answer("sysrc -n", 1, "");
        sys.answer("service nfsd status", 1, "nfsd is not running.\n");
        sys.answer(
            "service nfsd rcvar",
            0,
            "# nfsd : Remote NFS server\n#\nnfs_server_enable=\"NO\"\n#   (default: \"\")\n",
        );
        let v = json!({"services": {"nfsd": {"enable": false}}, "variables": {"nfs_server_enable": "NO"}});
        // A record of an older agent, which set the name's own variable: that one goes.
        let old = json!({"before": {"nfsd_enable": null}, "running": {"nfsd": false}});
        let a = RcConf.apply(&sys, "x", &v, Some(&old));
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        let ran = sys.ran();
        let set: Vec<_> = ran.iter().filter(|c| c.contains("_enable=")).collect();
        assert_eq!(set, ["sysrc nfs_server_enable=NO"]);
        assert!(ran.contains(&"sysrc -x nfsd_enable".to_string()));
    }

    #[test]
    fn ntpd_servers_and_time_zone() {
        let sys = FakeSys::new(Platform::Freebsd);
        sys.put(
            NTP_CONF,
            "tos minclock 3 maxclock 6\npool 0.freebsd.pool.ntp.org iburst\n",
        );
        sys.put(ZONEINFO, "UTC\n");
        sys.answer("sysrc -n ntpd_enable", 0, "NO\n");
        let mut rec = json!({});
        let changed = time_apply(
            &sys,
            &["ntp.example.com".to_string()],
            Some("Asia/Singapore"),
            &mut rec,
        )
        .unwrap();
        assert!(changed);
        let conf_now = sys.file(NTP_CONF).unwrap();
        assert!(conf_now.contains("#mydm# pool 0.freebsd.pool.ntp.org iburst"));
        assert!(conf_now.contains("server ntp.example.com iburst"));
        let ran = sys.ran();
        for c in [
            "sysrc ntpd_enable=YES",
            "service ntpd restart",
            "tzsetup Asia/Singapore",
        ] {
            assert!(ran.contains(&c.to_string()), "{c}: {ran:?}");
        }
        assert_eq!(rec["tz_before"], "UTC");
        time_remove(&sys, &rec).unwrap();
        assert_eq!(
            sys.file(NTP_CONF).unwrap(),
            "tos minclock 3 maxclock 6\npool 0.freebsd.pool.ntp.org iburst\n"
        );
        let ran = sys.ran();
        assert!(ran.contains(&"sysrc ntpd_enable=NO".to_string()));
        assert!(ran.contains(&"service ntpd onestop".to_string()));
        assert_eq!(ran.last().unwrap(), "tzsetup UTC");
    }
}
