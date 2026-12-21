// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Compliance checks on this device: the agent's [`Probe`] for the shared compliance engine
//! (`mdm_core::compliance`), and a local audit of a profile file (PLAN.md, Compliance
//! configuration: "Check types the agent understands").
//!
//! The probe only reads: registry values and keys, file metadata and content, service state,
//! sysctl values from `/proc/sys`, and installed packages. Everything goes through [`Sys`], so
//! the probe runs in unit tests against `FakeSys` on any platform. Names from a profile never
//! reach a shell unchecked: service and package names are limited to the characters those
//! systems allow (and may not start with `-`), and the Windows package name travels to
//! PowerShell as base64.
//!
//! Not yet: receiving signed profiles from the server (`compliance_profile@1` is still a draft,
//! not in the frozen contracts), enforce mode through the plugins, reporting results. Until
//! then `mdm-agent compliance <profile.json>` audits a profile locally.

use crate::sys::{RegValue, Sys};
use base64::Engine;
use mdm_core::compliance::{
    evaluate, FileInfo, Observed, Probe, ProbeError, Profile, RegistryHive, Report, ServiceInfo,
    ServiceState, StartMode,
};
use mdm_core::compliance::{AntimalwareInfo, ModuleInfo, MountInfo};
use mdm_core::Platform;
use std::collections::BTreeMap;
use std::io;
use std::path::Path;

/// Largest file whose content a check reads (configuration files are far smaller).
const MAX_CONTENT: usize = 4 << 20;

/// Read-only access to this device for the compliance engine.
pub struct AgentProbe<'a> {
    sys: &'a dyn Sys,
    /// One `secedit /export` and one `auditpol /backup` per evaluation.
    secpol: Option<Result<SecPol, String>>,
    audit: Option<Result<BTreeMap<String, u8>, String>>,
}

type SecPol = BTreeMap<String, BTreeMap<String, String>>;

impl<'a> AgentProbe<'a> {
    pub fn new(sys: &'a dyn Sys) -> Self {
        AgentProbe {
            sys,
            secpol: None,
            audit: None,
        }
    }
}

/// `/proc/mounts` escapes space, tab, newline and backslash as octal.
fn unescape_mount(s: &str) -> String {
    s.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// The last entry mounted exactly at `path` in `/proc/mounts` (the one on top).
pub fn find_mount(mounts: &str, path: &str) -> Option<MountInfo> {
    let want = if path.len() > 1 {
        path.trim_end_matches('/')
    } else {
        path
    };
    mounts
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 4 && unescape_mount(f[1]) == want).then(|| MountInfo {
                fstype: f[2].to_string(),
                options: f[3].split(',').map(String::from).collect(),
            })
        })
        .next_back()
}

fn failed(e: impl std::fmt::Display) -> ProbeError {
    ProbeError::Failed(e.to_string())
}

fn io_err(e: io::Error) -> ProbeError {
    if e.kind() == io::ErrorKind::Unsupported {
        ProbeError::Unsupported(e.to_string())
    } else {
        failed(e)
    }
}

/// Service and package names: what systemd, the Windows service manager, dpkg and rpm allow,
/// never an option (`-x`) or a path.
fn safe_name(name: &str) -> Result<(), ProbeError> {
    let ok = !name.is_empty()
        && name.len() <= 256
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "@._:+-$".contains(c));
    if ok {
        Ok(())
    } else {
        Err(failed(format!("invalid name `{name}`")))
    }
}

fn powershell(sys: &dyn Sys, script: &str) -> Result<crate::sys::Output, ProbeError> {
    sys.run(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", script],
    )
    .map_err(io_err)
}

/// A PowerShell expression that yields `s`, without quoting rules to get wrong.
fn ps_string(s: &str) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(s.as_bytes());
    format!("[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{b64}'))")
}

fn observed(v: RegValue) -> Observed {
    match v {
        RegValue::Dword(d) => Observed::Int(d as i64),
        RegValue::Qword(q) => match i64::try_from(q) {
            Ok(i) => Observed::Int(i),
            Err(_) => Observed::Text(q.to_string()),
        },
        RegValue::String(s) | RegValue::ExpandString(s) => Observed::Text(s),
        RegValue::MultiString(v) => Observed::Multi(v),
    }
}

impl Probe for AgentProbe<'_> {
    fn registry(
        &mut self,
        hive: RegistryHive,
        key: &str,
        value_name: Option<&str>,
    ) -> Result<Option<Observed>, ProbeError> {
        let hive = match hive {
            RegistryHive::LocalMachine => "HKLM",
            RegistryHive::Users => "HKU",
            RegistryHive::CurrentUser => {
                // The agent runs as SYSTEM: its HKCU is not the user's.
                return Err(ProbeError::Unsupported(
                    "HKCU is per user; use HKU with a SID".into(),
                ));
            }
            _ => {
                return Err(ProbeError::Unsupported(
                    "registry hive not supported".into(),
                ))
            }
        };
        let full = format!("{hive}\\{}", key.trim_matches('\\'));
        match value_name {
            Some(name) => Ok(self.sys.reg_get(&full, name).map_err(io_err)?.map(observed)),
            None => Ok(self
                .sys
                .reg_key_exists(&full)
                .map_err(io_err)?
                .then_some(Observed::Present)),
        }
    }

    fn file(&mut self, path: &str, with_content: bool) -> Result<Option<FileInfo>, ProbeError> {
        let p = Path::new(path);
        let mut info = FileInfo::default();
        match self.sys.platform() {
            Platform::Linux => {
                if !path.starts_with('/') {
                    return Err(failed("path must be absolute"));
                }
                // `stat` sees directories and unreadable files too; it fails only when the
                // path doesn't exist (the agent runs as root).
                let o = self
                    .sys
                    .run("stat", &["-L", "-c", "%a %U %G", "--", path])
                    .map_err(io_err)?;
                if !o.ok() {
                    return Ok(None);
                }
                let mut parts = o.stdout.split_whitespace();
                info.mode = parts.next().and_then(|m| u32::from_str_radix(m, 8).ok());
                info.owner = parts.next().map(String::from);
                info.group = parts.next().map(String::from);
                if info.mode.is_none() {
                    return Err(failed(format!("unexpected stat output `{}`", o.text())));
                }
            }
            Platform::Freebsd => {
                if !path.starts_with('/') {
                    return Err(failed("path must be absolute"));
                }
                // BSD stat: permission bits in octal, owner and group names.
                let o = self
                    .sys
                    .run("stat", &["-L", "-f", "%Lp %Su %Sg", "--", path])
                    .map_err(io_err)?;
                if !o.ok() {
                    return Ok(None);
                }
                let mut parts = o.stdout.split_whitespace();
                info.mode = parts.next().and_then(|m| u32::from_str_radix(m, 8).ok());
                info.owner = parts.next().map(String::from);
                info.group = parts.next().map(String::from);
                if info.mode.is_none() {
                    return Err(failed(format!("unexpected stat output `{}`", o.text())));
                }
            }
            _ => {
                if !self.sys.exists(p) {
                    return Ok(None);
                }
            }
        }
        if with_content {
            let data = self.sys.read(p).map_err(io_err)?;
            match data {
                Some(d) if d.len() > MAX_CONTENT => {
                    return Err(failed(format!("file larger than {MAX_CONTENT} bytes")))
                }
                Some(d) => info.content = Some(String::from_utf8_lossy(&d).into_owned()),
                None => return Err(failed("file content could not be read")),
            }
        }
        Ok(Some(info))
    }

    fn service(&mut self, name: &str) -> Result<Option<ServiceInfo>, ProbeError> {
        safe_name(name)?;
        match self.sys.platform() {
            Platform::Linux => {
                let o = self
                    .sys
                    .run(
                        "systemctl",
                        &[
                            "show",
                            "--property=LoadState,ActiveState,UnitFileState",
                            "--",
                            name,
                        ],
                    )
                    .map_err(io_err)?;
                if !o.ok() {
                    return Err(failed(format!("systemctl show: {}", o.text())));
                }
                let prop = |k: &str| {
                    o.stdout
                        .lines()
                        .find_map(|l| l.trim().strip_prefix(k)?.strip_prefix('='))
                        .unwrap_or("")
                        .to_string()
                };
                if prop("LoadState") == "not-found" {
                    return Ok(None);
                }
                let state = match prop("ActiveState").as_str() {
                    "active" | "reloading" | "activating" => ServiceState::Running,
                    _ => ServiceState::Stopped,
                };
                let start = match prop("UnitFileState").as_str() {
                    "enabled" | "enabled-runtime" | "alias" => StartMode::Automatic,
                    "disabled" | "masked" | "masked-runtime" => StartMode::Disabled,
                    "static" | "indirect" | "generated" | "transient" | "linked" => {
                        StartMode::Manual
                    }
                    _ => StartMode::Unknown,
                };
                Ok(Some(ServiceInfo { state, start }))
            }
            Platform::Windows => {
                // sc.exe prints fixed English keys and numeric codes in every language.
                let q = self.sys.run("sc.exe", &["query", name]).map_err(io_err)?;
                if q.code == 1060 {
                    return Ok(None); // ERROR_SERVICE_DOES_NOT_EXIST
                }
                if !q.ok() {
                    return Err(failed(format!("sc query: {}", q.text())));
                }
                let c = self.sys.run("sc.exe", &["qc", name]).map_err(io_err)?;
                if !c.ok() {
                    return Err(failed(format!("sc qc: {}", c.text())));
                }
                let code = |out: &str, key: &str| -> Option<u32> {
                    out.lines()
                        .find(|l| l.trim_start().starts_with(key))
                        .and_then(|l| l.split(':').nth(1))
                        .and_then(|v| v.split_whitespace().next())
                        .and_then(|v| v.parse().ok())
                };
                let state = match code(&q.stdout, "STATE") {
                    Some(4) => ServiceState::Running,
                    Some(_) => ServiceState::Stopped,
                    None => ServiceState::Unknown,
                };
                let start = match code(&c.stdout, "START_TYPE") {
                    Some(0..=2) => StartMode::Automatic,
                    Some(3) => StartMode::Manual,
                    Some(4) => StartMode::Disabled,
                    _ => StartMode::Unknown,
                };
                Ok(Some(ServiceInfo { state, start }))
            }
            Platform::Freebsd => {
                // An rc.d script in the base system or from a package; `status` exits 0 while it
                // runs, `enabled` while rc.conf starts it at boot.
                let exists = ["/etc/rc.d", "/usr/local/etc/rc.d"]
                    .iter()
                    .any(|d| self.sys.exists(Path::new(&format!("{d}/{name}"))));
                if !exists {
                    return Ok(None);
                }
                let ok = |arg: &str| {
                    self.sys
                        .run("service", &[name, arg])
                        .map(|o| o.ok())
                        .map_err(io_err)
                };
                let state = if ok("status")? {
                    ServiceState::Running
                } else {
                    ServiceState::Stopped
                };
                let start = if ok("enabled")? {
                    StartMode::Automatic
                } else {
                    StartMode::Disabled
                };
                Ok(Some(ServiceInfo { state, start }))
            }
            _ => Err(ProbeError::Unsupported("services on this platform".into())),
        }
    }

    fn sysctl(&mut self, key: &str) -> Result<Option<String>, ProbeError> {
        if !matches!(self.sys.platform(), Platform::Linux | Platform::Freebsd) {
            return Err(ProbeError::Unsupported(
                "sysctl is Linux and FreeBSD only".into(),
            ));
        }
        let ok = !key.is_empty()
            && key
                .split(['.', '/'])
                .all(|p| !p.is_empty() && p != ".." && !p.starts_with('-'));
        if !ok {
            return Err(failed(format!("invalid sysctl key `{key}`")));
        }
        if self.sys.platform() == Platform::Freebsd {
            // An unknown OID makes sysctl exit non-zero: not there.
            let o = self.sys.run("sysctl", &["-n", key]).map_err(io_err)?;
            return Ok(o.ok().then(|| o.stdout.trim().to_string()));
        }
        let path = format!("/proc/sys/{}", key.replace('.', "/"));
        Ok(self
            .sys
            .read_string(Path::new(&path))
            .map_err(io_err)?
            .map(|s| s.trim().to_string()))
    }

    fn package(&mut self, name: &str) -> Result<Option<String>, ProbeError> {
        match self.sys.platform() {
            Platform::Linux => {
                safe_name(name)?;
                let missing = |r: &io::Result<crate::sys::Output>| match r {
                    Err(e) => e.kind() == io::ErrorKind::NotFound,
                    Ok(o) => o.code == 127,
                };
                let d = self
                    .sys
                    .run("dpkg-query", &["-W", "-f=${Status}\t${Version}", name]);
                if !missing(&d) {
                    let o = d.map_err(io_err)?;
                    if !o.ok() {
                        return Ok(None); // "no packages found matching"
                    }
                    let (status, version) = o.stdout.split_once('\t').unwrap_or((&o.stdout, ""));
                    return Ok(status
                        .trim()
                        .ends_with(" installed")
                        .then(|| version.trim().to_string()));
                }
                let r = self
                    .sys
                    .run("rpm", &["-q", "--qf", "%{VERSION}-%{RELEASE}", name]);
                if missing(&r) {
                    return Err(ProbeError::Unsupported("neither dpkg nor rpm found".into()));
                }
                let o = r.map_err(io_err)?;
                Ok(o.ok().then(|| o.stdout.trim().to_string()))
            }
            Platform::Windows => {
                if name.is_empty() || name.len() > 256 {
                    return Err(failed("invalid program name"));
                }
                let script = format!(
                    "$n = {}; Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' -ErrorAction SilentlyContinue | Where-Object {{ $_.DisplayName -eq $n }} | Select-Object -First 1 | ForEach-Object {{ 'found:' + $_.DisplayVersion }}",
                    ps_string(name)
                );
                let o = powershell(self.sys, &script)?;
                if !o.ok() {
                    return Err(failed(format!("installed programs: {}", o.text())));
                }
                Ok(o.stdout
                    .lines()
                    .find_map(|l| l.trim().strip_prefix("found:"))
                    .map(|v| v.trim().to_string()))
            }
            Platform::Freebsd => {
                safe_name(name)?;
                let o = self
                    .sys
                    .run("pkg", &["query", "%v", name])
                    .map_err(io_err)?;
                let v = o.stdout.trim();
                Ok((o.ok() && !v.is_empty()).then(|| v.to_string()))
            }
            _ => Err(ProbeError::Unsupported("packages on this platform".into())),
        }
    }

    fn security_policy(&mut self, section: &str, key: &str) -> Result<Option<String>, ProbeError> {
        if self.sys.platform() != Platform::Windows {
            return Err(ProbeError::Unsupported(
                "security policy is Windows only".into(),
            ));
        }
        let sys = self.sys;
        let pol = self
            .secpol
            .get_or_insert_with(|| crate::plugins::security_policy::secedit_export(sys));
        let pol = pol.as_ref().map_err(failed)?;
        Ok(pol
            .iter()
            .find(|(s, _)| s.eq_ignore_ascii_case(section))
            .and_then(|(_, keys)| {
                keys.iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(key))
                    .map(|(_, v)| v.trim().to_string())
            }))
    }

    fn audit_policy(&mut self, subcategory: &str) -> Result<Option<u8>, ProbeError> {
        if self.sys.platform() != Platform::Windows {
            return Err(ProbeError::Unsupported(
                "audit policy is Windows only".into(),
            ));
        }
        let Some(g) = crate::plugins::security_policy::guid(subcategory) else {
            return Err(failed(format!("`{subcategory}` is not a GUID")));
        };
        let sys = self.sys;
        let map = self
            .audit
            .get_or_insert_with(|| crate::plugins::security_policy::audit_get(sys));
        let map = map.as_ref().map_err(failed)?;
        Ok(map.get(&g).copied())
    }

    fn mount(&mut self, path: &str) -> Result<Option<MountInfo>, ProbeError> {
        if self.sys.platform() == Platform::Freebsd {
            // `mount -p` prints the mounts in fstab form: device, mount point, type, options.
            let o = self.sys.run("mount", &["-p"]).map_err(io_err)?;
            if !o.ok() {
                return Err(failed(format!("mount -p: {}", o.text())));
            }
            return Ok(find_mount(&o.stdout, path));
        }
        if self.sys.platform() != Platform::Linux {
            return Err(ProbeError::Unsupported(
                "mount checks are Linux only".into(),
            ));
        }
        let mounts = self
            .sys
            .read_string(Path::new("/proc/mounts"))
            .map_err(io_err)?
            .ok_or_else(|| failed("/proc/mounts not readable"))?;
        Ok(find_mount(&mounts, path))
    }

    fn kernel_module(&mut self, name: &str) -> Result<ModuleInfo, ProbeError> {
        if self.sys.platform() == Platform::Freebsd {
            safe_name(name)?;
            if name.contains(['/', ':', '@', '$']) {
                return Err(failed(format!("invalid name `{name}`")));
            }
            let loaded = self
                .sys
                .run("kldstat", &["-q", "-n", name])
                .map_err(io_err)?
                .ok();
            // Loadable when its .ko file is in the kernel's or the packages' module folder.
            let loadable = ["/boot/kernel", "/boot/modules"]
                .iter()
                .any(|d| self.sys.exists(Path::new(&format!("{d}/{name}.ko"))));
            return Ok(ModuleInfo { loaded, loadable });
        }
        if self.sys.platform() != Platform::Linux {
            return Err(ProbeError::Unsupported(
                "kernel modules are Linux only".into(),
            ));
        }
        safe_name(name)?;
        let modules = self
            .sys
            .read_string(Path::new("/proc/modules"))
            .map_err(io_err)?
            .unwrap_or_default();
        let norm = name.replace('-', "_");
        let loaded = modules
            .lines()
            .any(|l| l.split_whitespace().next() == Some(norm.as_str()));
        // `modprobe -n -v` prints what it would do without doing it: an `install /bin/false`
        // (or true) line means the module is turned off; an error means it isn't there.
        let o = self
            .sys
            .run("modprobe", &["-n", "-v", "--", name])
            .map_err(io_err)?;
        let text = format!("{}\n{}", o.stdout, o.stderr);
        let disabled = text.lines().any(|l| {
            let l = l.trim();
            l.starts_with("install ") && (l.ends_with("/bin/false") || l.ends_with("/bin/true"))
        });
        let loadable = o.ok() && !disabled;
        Ok(ModuleInfo { loaded, loadable })
    }

    fn antimalware(&mut self) -> Result<AntimalwareInfo, ProbeError> {
        crate::security_tools::antimalware(self.sys)
    }
}

/// Audits this device against a profile (audit mode: nothing changes).
pub fn audit(sys: &dyn Sys, profile: &Profile) -> anyhow::Result<Report> {
    profile.validate()?;
    let mut probe = AgentProbe::new(sys);
    Ok(evaluate(
        profile,
        sys.platform(),
        &mut probe,
        &[],
        chrono::Utc::now(),
    ))
}

/// A report as text for the terminal: one line per rule, then the score and state.
pub fn render(profile: &Profile, report: &Report) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for r in &report.results {
        let title = profile
            .rules
            .iter()
            .find(|x| x.id == r.rule_id)
            .map(|x| x.title.as_str())
            .unwrap_or("");
        let outcome = serde_json::to_value(r.outcome)
            .ok()
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_default();
        let _ = write!(out, "{outcome:<15} {}  {title}", r.rule_id);
        if let Some(a) = &r.actual {
            let _ = write!(out, "  [found: {a}]");
        }
        if let Some(d) = &r.detail {
            let _ = write!(out, "  ({d})");
        }
        out.push('\n');
    }
    let c = &report.counts;
    let _ = writeln!(
        out,
        "\n{} passed, {} failed, {} errors, {} exempt, {} not applicable, {} unsupported, {} disabled",
        c.pass, c.fail, c.error, c.exempt, c.not_applicable, c.unsupported, c.disabled
    );
    let state = serde_json::to_value(report.state)
        .ok()
        .and_then(|v| v.as_str().map(String::from))
        .unwrap_or_default();
    let _ = writeln!(
        out,
        "score: {}  state: {state}",
        report
            .score
            .map(|s| format!("{s}%"))
            .unwrap_or_else(|| "-".into())
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;
    use mdm_core::compliance::{ProfileState, RuleOutcome};
    use serde_json::json;

    fn linux_profile() -> Profile {
        serde_json::from_value(json!({
            "id": "lab", "version": 1, "name": "Lab",
            "rules": [
                {"id": "ip_forward", "title": "IP forwarding off",
                 "check": {"type": "sysctl", "key": "net.ipv4.ip_forward", "expect": {"op": "equals", "value": 0}}},
                {"id": "shadow", "title": "shadow permissions",
                 "check": {"type": "file", "path": "/etc/shadow", "expect": {"mode_max": "0640", "owner": "root"}}},
                {"id": "ssh_root", "title": "no root ssh",
                 "check": {"type": "file", "path": "/etc/ssh/sshd_config", "expect": {"line": "PermitRootLogin no"}}},
                {"id": "telnet", "title": "telnet absent",
                 "check": {"type": "package", "name": "telnet", "installed": false}},
                {"id": "avahi", "title": "avahi off",
                 "check": {"type": "service", "name": "avahi-daemon",
                           "expect": {"state": "stopped", "start": "disabled", "absent_ok": true}}},
                {"id": "lsa", "title": "windows only",
                 "check": {"type": "registry", "hive": "HKLM", "key": "SYSTEM\\X", "value_name": "Y", "expect": {"op": "exists"}}}
            ]
        }))
        .unwrap()
    }

    fn outcome(r: &Report, id: &str) -> RuleOutcome {
        r.results.iter().find(|x| x.rule_id == id).unwrap().outcome
    }

    #[test]
    fn linux_device_passes() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/proc/sys/net/ipv4/ip_forward", "0\n");
        sys.answer("stat -L -c %a %U %G -- /etc/shadow", 0, "640 root shadow\n");
        sys.answer(
            "stat -L -c %a %U %G -- /etc/ssh/sshd_config",
            0,
            "644 root root\n",
        );
        sys.put("/etc/ssh/sshd_config", "Port 22\nPermitRootLogin no\n");
        sys.answer("dpkg-query -W -f=${Status}\t${Version} telnet", 1, "");
        sys.answer(
            "systemctl show",
            0,
            "LoadState=not-found\nActiveState=inactive\nUnitFileState=\n",
        );
        let p = linux_profile();
        let r = audit(&sys, &p).unwrap();
        for id in ["ip_forward", "shadow", "ssh_root", "telnet", "avahi"] {
            assert_eq!(outcome(&r, id), RuleOutcome::Pass, "{id}: {:?}", r.results);
        }
        assert_eq!(outcome(&r, "lsa"), RuleOutcome::NotApplicable);
        assert_eq!(r.state, ProfileState::Compliant);
        let text = render(&p, &r);
        assert!(text.contains("score: 100%  state: compliant"), "{text}");
        assert!(sys.ran().iter().any(|c| c
            == "systemctl show --property=LoadState,ActiveState,UnitFileState -- avahi-daemon"));
    }

    #[test]
    fn linux_device_fails() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put("/proc/sys/net/ipv4/ip_forward", "1\n");
        sys.answer("stat -L -c %a %U %G -- /etc/shadow", 0, "644 root root\n");
        sys.answer(
            "stat -L -c %a %U %G -- /etc/ssh/sshd_config",
            0,
            "600 root root\n",
        );
        sys.put("/etc/ssh/sshd_config", "PermitRootLogin yes\n");
        sys.answer(
            "dpkg-query -W -f=${Status}\t${Version} telnet",
            0,
            "install ok installed\t0.17-44build1",
        );
        sys.answer(
            "systemctl show",
            0,
            "LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n",
        );
        let r = audit(&sys, &linux_profile()).unwrap();
        assert_eq!(r.counts.fail, 5, "{:?}", r.results);
        assert_eq!(r.score, Some(0));
        let tel = r.results.iter().find(|x| x.rule_id == "telnet").unwrap();
        assert_eq!(tel.actual.as_deref(), Some("installed 0.17-44build1"));
        let svc = r.results.iter().find(|x| x.rule_id == "avahi").unwrap();
        assert_eq!(svc.actual.as_deref(), Some("running, automatic"));
    }

    #[test]
    fn missing_files_and_rpm_systems() {
        let sys = FakeSys::new(Platform::Linux);
        sys.answer("stat", 1, "");
        sys.answer("dpkg-query", 127, "");
        sys.answer("rpm -q --qf %{VERSION}-%{RELEASE} telnet", 0, "0.17-85.el9");
        let mut probe = AgentProbe::new(&sys);
        assert_eq!(probe.file("/etc/nope", false).unwrap(), None);
        assert_eq!(
            probe.package("telnet").unwrap().as_deref(),
            Some("0.17-85.el9")
        );
        sys.answer(
            "rpm -q --qf %{VERSION}-%{RELEASE} ftp",
            1,
            "package ftp is not installed",
        );
        assert_eq!(probe.package("ftp").unwrap(), None);
        assert_eq!(probe.sysctl("kernel.missing").unwrap(), None);
    }

    #[test]
    fn hostile_names_never_reach_a_command() {
        let sys = FakeSys::new(Platform::Linux);
        let mut probe = AgentProbe::new(&sys);
        for bad in ["-x", "a b", "a;rm", "../x", ""] {
            assert!(probe.package(bad).is_err(), "{bad}");
            assert!(probe.service(bad).is_err(), "{bad}");
        }
        for bad in ["..", "net/../../etc/passwd", "a..b", "-p"] {
            assert!(probe.sysctl(bad).is_err(), "{bad}");
        }
        assert!(probe.file("relative/path", false).is_err());
        assert!(sys.ran().is_empty(), "{:?}", sys.ran());

        // On Windows the program name goes to PowerShell as base64 only.
        let win = FakeSys::new(Platform::Windows);
        let mut probe = AgentProbe::new(&win);
        let _ = probe.package("x'; Remove-Item C:\\ -Recurse; '");
        let cmd = win.ran().pop().unwrap();
        assert!(!cmd.contains("Remove-Item"), "{cmd}");
        assert!(cmd.contains("FromBase64String"));
    }

    #[test]
    fn windows_registry_service_and_programs() {
        let sys = FakeSys::new(Platform::Windows);
        let lsa = r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa";
        sys.reg_set(lsa, "LmCompatibilityLevel", &RegValue::Dword(5))
            .unwrap();
        sys.reg_set(
            lsa,
            "Notification Packages",
            &RegValue::MultiString(vec!["scecli".into()]),
        )
        .unwrap();
        let mut probe = AgentProbe::new(&sys);
        let get = |p: &mut AgentProbe, k: &str, v: Option<&str>| {
            p.registry(RegistryHive::LocalMachine, k, v).unwrap()
        };
        assert_eq!(
            get(
                &mut probe,
                r"SYSTEM\CurrentControlSet\Control\Lsa",
                Some("LmCompatibilityLevel")
            ),
            Some(Observed::Int(5))
        );
        assert_eq!(
            get(
                &mut probe,
                r"SYSTEM\CurrentControlSet\Control\Lsa",
                Some("Notification Packages")
            ),
            Some(Observed::Multi(vec!["scecli".into()]))
        );
        assert_eq!(
            get(
                &mut probe,
                r"SYSTEM\CurrentControlSet\Control\Lsa",
                Some("nope")
            ),
            None
        );
        assert_eq!(
            get(&mut probe, r"SYSTEM\CurrentControlSet", None),
            Some(Observed::Present)
        );
        assert_eq!(get(&mut probe, r"SOFTWARE\Nope", None), None);
        assert!(matches!(
            probe.registry(RegistryHive::CurrentUser, "x", Some("y")),
            Err(ProbeError::Unsupported(_))
        ));

        sys.answer(
            "sc.exe query Spooler",
            0,
            "SERVICE_NAME: Spooler\n        TYPE               : 110  WIN32_OWN_PROCESS\n        STATE              : 4  RUNNING\n",
        );
        sys.answer(
            "sc.exe qc Spooler",
            0,
            "[SC] QueryServiceConfig SUCCESS\n\nSERVICE_NAME: Spooler\n        START_TYPE         : 2   AUTO_START\n",
        );
        sys.answer("sc.exe query Nope", 1060, "");
        assert_eq!(
            probe.service("Spooler").unwrap(),
            Some(ServiceInfo {
                state: ServiceState::Running,
                start: StartMode::Automatic
            })
        );
        assert_eq!(probe.service("Nope").unwrap(), None);

        sys.answer("powershell.exe", 0, "found:24.08\n");
        assert_eq!(
            probe.package("7-Zip 24.08 (x64)").unwrap().as_deref(),
            Some("24.08")
        );
        sys.answer("powershell.exe", 0, "");
        assert_eq!(probe.package("Not There").unwrap(), None);

        sys.put(r"C:\Windows\win.ini", "[fonts]\n");
        assert!(probe
            .file(r"C:\Windows\win.ini", true)
            .unwrap()
            .unwrap()
            .content
            .is_some());
        assert_eq!(probe.file(r"C:\nope.txt", false).unwrap(), None);
        assert!(matches!(
            probe.sysctl("x.y"),
            Err(ProbeError::Unsupported(_))
        ));
    }

    #[test]
    fn invalid_profiles_are_refused() {
        let sys = FakeSys::new(Platform::Linux);
        let mut p = linux_profile();
        p.rules.push(p.rules[0].clone());
        assert!(audit(&sys, &p).is_err());
    }

    fn mdm_dir() -> std::path::PathBuf {
        std::path::PathBuf::from(
            std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into()),
        )
        .join("MyDM")
    }

    #[test]
    fn windows_security_and_audit_policy() {
        let sys = FakeSys::new(Platform::Windows);
        let inf = "[Unicode]\r\nUnicode=yes\r\n[System Access]\r\nMinimumPasswordLength = 14\r\nLockoutBadCount = 0\r\n[Privilege Rights]\r\nSeRemoteInteractiveLogonRight = *S-1-5-32-544,*S-1-5-32-555\r\n[Version]\r\n";
        let mut b = vec![0xFF, 0xFE];
        b.extend(inf.encode_utf16().flat_map(|u| u.to_le_bytes()));
        sys.files
            .lock()
            .unwrap()
            .insert(mdm_dir().join("secpol-export.inf"), b);
        sys.put(
            &mdm_dir().join("auditpol-backup.csv").to_string_lossy(),
            "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\nPC,System,Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Success,,1\r\n",
        );
        let p: Profile = serde_json::from_value(json!({"id": "w", "version": 1, "name": "w", "rules": [
            {"id": "len", "title": "t", "check": {"type": "security_policy", "section": "System Access", "key": "MinimumPasswordLength", "expect": {"op": "at_least", "value": 14}}},
            {"id": "lockout", "title": "t", "check": {"type": "security_policy", "section": "system access", "key": "lockoutbadcount", "expect": {"op": "between", "min": 1, "max": 5}}},
            {"id": "rdp", "title": "t", "check": {"type": "security_policy", "section": "Privilege Rights", "key": "SeRemoteInteractiveLogonRight", "expect": {"op": "set_equals", "values": ["S-1-5-32-555", "S-1-5-32-544"]}}},
            {"id": "tcb", "title": "t", "check": {"type": "security_policy", "section": "Privilege Rights", "key": "SeTcbPrivilege", "expect": {"op": "set_equals", "values": []}}},
            {"id": "logon", "title": "t", "check": {"type": "audit_policy", "subcategory": "{0CCE9215-69AE-11D9-BED3-505054503030}", "expect": {"success": true, "failure": true}}}
        ]})).unwrap();
        let r = audit(&sys, &p).unwrap();
        assert_eq!(outcome(&r, "len"), RuleOutcome::Pass, "{:?}", r.results);
        assert_eq!(outcome(&r, "lockout"), RuleOutcome::Fail);
        assert_eq!(outcome(&r, "rdp"), RuleOutcome::Pass);
        assert_eq!(outcome(&r, "tcb"), RuleOutcome::Pass, "no one holds it");
        assert_eq!(outcome(&r, "logon"), RuleOutcome::Fail);
        let logon = r.results.iter().find(|x| x.rule_id == "logon").unwrap();
        assert_eq!(logon.actual.as_deref(), Some("success"));
        // One export and one audit backup for the whole profile.
        let ran = sys.ran();
        assert_eq!(
            ran.iter()
                .filter(|c| c.starts_with("secedit.exe /export"))
                .count(),
            1
        );
        assert_eq!(
            ran.iter()
                .filter(|c| c.starts_with("auditpol.exe /backup"))
                .count(),
            1
        );
    }

    #[test]
    fn linux_mounts_and_modules() {
        let sys = FakeSys::new(Platform::Linux);
        sys.put(
            "/proc/mounts",
            "/dev/sda1 / ext4 rw,relatime 0 0\ntmpfs /tmp tmpfs rw,nosuid,nodev 0 0\ntmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec 0 0\n/dev/sdb1 /mnt/my\\040disk ext4 rw 0 0\n",
        );
        sys.put(
            "/proc/modules",
            "usb_storage 81920 0 - Live 0x0\next4 1 0 - Live 0x0\n",
        );
        sys.answer("modprobe -n -v -- cramfs", 0, "install /bin/false\n");
        sys.answer(
            "modprobe -n -v -- usb-storage",
            0,
            "insmod /lib/modules/x/usb-storage.ko\n",
        );
        sys.answer("modprobe -n -v -- dccp", 1, "");
        let mut probe = AgentProbe::new(&sys);
        let tmp = probe.mount("/tmp/").unwrap().unwrap();
        assert_eq!(tmp.fstype, "tmpfs");
        assert!(tmp.options.contains(&"nodev".to_string()));
        assert!(probe.mount("/var/tmp").unwrap().is_none());
        assert!(probe.mount("/mnt/my disk").unwrap().is_some());
        assert_eq!(
            probe.kernel_module("cramfs").unwrap(),
            ModuleInfo {
                loaded: false,
                loadable: false
            }
        );
        assert_eq!(
            probe.kernel_module("usb-storage").unwrap(),
            ModuleInfo {
                loaded: true,
                loadable: true
            }
        );
        assert_eq!(
            probe.kernel_module("dccp").unwrap(),
            ModuleInfo {
                loaded: false,
                loadable: false
            }
        );
        assert!(probe.kernel_module("-x").is_err());
        assert!(matches!(
            probe.security_policy("System Access", "x"),
            Err(ProbeError::Unsupported(_))
        ));
    }

    #[test]
    fn freebsd_probes() {
        let sys = FakeSys::new(Platform::Freebsd);
        // The fake takes the last matching answer: the general one first.
        sys.answer("stat -L -f", 1, "");
        sys.answer(
            "stat -L -f %Lp %Su %Sg -- /etc/master.passwd",
            0,
            "600 root wheel\n",
        );
        sys.answer("sysctl -n security.bsd.see_other_uids", 0, "0\n");
        sys.answer("sysctl -n nope.nope", 1, "unknown oid");
        sys.put("/etc/rc.d/sshd", "");
        sys.answer("service sshd status", 0, "sshd is running as pid 9.\n");
        sys.answer("service sshd enabled", 1, "");
        sys.answer("pkg query %v sudo", 0, "1.9.16\n");
        sys.answer("pkg query %v telnet", 1, "");
        sys.answer(
            "mount -p",
            0,
            "/dev/gpt/rootfs\t/\tufs\trw\t1\t1\ntmpfs\t/tmp\ttmpfs\trw,nosuid,noexec\t0\t0\n",
        );
        sys.answer("kldstat -q -n pf", 0, "");
        sys.answer("kldstat -q -n dtraceall", 1, "");
        sys.put("/boot/kernel/pf.ko", "");
        let mut probe = AgentProbe::new(&sys);
        let f = probe.file("/etc/master.passwd", false).unwrap().unwrap();
        assert_eq!((f.mode, f.owner.as_deref()), (Some(0o600), Some("root")));
        assert!(probe.file("/nowhere", false).unwrap().is_none());
        assert_eq!(
            probe
                .sysctl("security.bsd.see_other_uids")
                .unwrap()
                .as_deref(),
            Some("0")
        );
        assert!(probe.sysctl("nope.nope").unwrap().is_none());
        let s = probe.service("sshd").unwrap().unwrap();
        assert_eq!(
            (s.state, s.start),
            (ServiceState::Running, StartMode::Disabled)
        );
        assert!(probe.service("nothere").unwrap().is_none());
        assert_eq!(probe.package("sudo").unwrap().as_deref(), Some("1.9.16"));
        assert!(probe.package("telnet").unwrap().is_none());
        let tmp = probe.mount("/tmp").unwrap().unwrap();
        assert!(tmp.options.contains(&"noexec".to_string()));
        assert_eq!(
            probe.kernel_module("pf").unwrap(),
            ModuleInfo {
                loaded: true,
                loadable: true
            }
        );
        assert_eq!(
            probe.kernel_module("dtraceall").unwrap(),
            ModuleInfo {
                loaded: false,
                loadable: false
            }
        );
    }
}
