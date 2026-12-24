// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Changing the computer's own host name (command `set_hostname`, docs/contracts/v1.md §65). A
//! computer whose name others rely on is left alone: a domain member, a machine with a Kerberos
//! keytab, a Kubernetes node, a Proxmox VE host. Windows uses the new name after a restart, Linux
//! and FreeBSD at once.

use crate::sys::Sys;
use mdm_core::device_name::{check_host, SetHostname};
use mdm_core::policy::CommandStatus;
use mdm_core::Platform;
use std::path::Path;

/// Files that say something else depends on this machine's name, and what that is.
const TIED: &[(&str, &str)] = &[
    (
        "/etc/krb5.keytab",
        "it is joined to a domain or has a Kerberos keytab for its name",
    ),
    (
        "/usr/local/etc/krb5.keytab",
        "it is joined to a domain or has a Kerberos keytab for its name",
    ),
    ("/etc/kubernetes/kubelet.conf", KUBERNETES),
    ("/var/lib/rancher/k3s/agent/kubelet.kubeconfig", KUBERNETES),
    ("/var/lib/rancher/rke2/agent/kubelet.kubeconfig", KUBERNETES),
    ("/var/lib/k0s/kubelet.conf", KUBERNETES),
    (
        "/var/snap/microk8s/current/credentials/kubelet.config",
        KUBERNETES,
    ),
    ("/etc/pve/.version", "it is a Proxmox VE host"),
];
const KUBERNETES: &str = "it is a Kubernetes node, which its cluster knows by this name";

/// Carry out `set_hostname`. Also says whether the name waits for a restart.
pub fn command(sys: &dyn Sys, params: &serde_json::Value) -> (CommandStatus, String, bool) {
    match change(sys, params) {
        Ok((detail, restart)) => (CommandStatus::Done, detail, restart),
        Err(e) => (CommandStatus::Failed, e, false),
    }
}

fn change(sys: &dyn Sys, params: &serde_json::Value) -> Result<(String, bool), String> {
    let p: SetHostname =
        serde_json::from_value(params.clone()).map_err(|_| "`hostname` is missing".to_string())?;
    let platform = sys.platform();
    // The server checked the same; the device decides.
    check_host(platform, &p.hostname)?;
    if platform == Platform::Windows {
        if let Some(domain) = sys
            .joined_domain()
            .map_err(|e| format!("could not tell whether this PC is in a domain: {e}"))?
        {
            return Err(format!(
                "not changed: this PC is joined to the domain {domain}; rename it with the domain's tools"
            ));
        }
        sys.set_computer_name(&p.hostname)
            .map_err(|e| format!("Windows refused the name: {e}"))?;
        return Ok((
            format!("Windows uses the name {} after a restart", p.hostname),
            true,
        ));
    }
    if let Some((_, why)) = TIED.iter().find(|(f, _)| sys.exists(Path::new(f))) {
        return Err(format!("not changed: {why}"));
    }
    let old = current(sys);
    let new = match old.as_deref().and_then(|o| o.split_once('.')) {
        // A full name keeps its domain part (usual on FreeBSD).
        Some((_, domain)) if !domain.is_empty() => format!("{}.{domain}", p.hostname),
        _ => p.hostname.clone(),
    };
    // A failure here doesn't stop the change; it is said in the answer.
    let hosts = update_hosts(sys, old.as_deref(), &new);
    if platform == Platform::Freebsd {
        run(sys, "sysrc", &[&format!("hostname={new}")])?;
        run(sys, "hostname", &[&new])?;
    } else if run(sys, "hostnamectl", &["set-hostname", &new]).is_err() {
        // No systemd: the file every init system reads at boot, and the running kernel.
        sys.write(
            Path::new("/etc/hostname"),
            format!("{new}\n").as_bytes(),
            0o644,
        )
        .map_err(|e| format!("/etc/hostname: {e}"))?;
        run(sys, "hostname", &[&new])?;
    }
    Ok(match hosts {
        Ok(()) => (format!("the host name is now {new}"), false),
        Err(e) => (
            format!("the host name is now {new}; /etc/hosts was not updated: {e}"),
            false,
        ),
    })
}

fn run(sys: &dyn Sys, program: &str, args: &[&str]) -> Result<(), String> {
    match sys.run(program, args) {
        Ok(o) if o.ok() => Ok(()),
        Ok(o) => Err(format!("{program} exited {}: {}", o.code, o.text())),
        Err(e) => Err(format!("{program}: {e}")),
    }
}

fn current(sys: &dyn Sys) -> Option<String> {
    // Small Linux installs have no `hostname` program.
    let kernel = sys
        .read_string(Path::new("/proc/sys/kernel/hostname"))
        .ok()
        .flatten();
    let name = match kernel {
        Some(n) => n,
        None => sys.run("hostname", &[]).ok().filter(|o| o.ok())?.stdout,
    };
    let name = name.trim().to_string();
    (!name.is_empty()).then_some(name)
}

/// Loopback lines of `/etc/hosts` that name this machine get the new name instead of the old one
/// (Debian's `127.0.1.1`). Without it `sudo` and others wait for a name that doesn't resolve. A
/// file that doesn't name the machine stays as it is.
fn update_hosts(sys: &dyn Sys, old: Option<&str>, new: &str) -> Result<(), String> {
    let Some(old) = old else { return Ok(()) };
    let path = Path::new("/etc/hosts");
    let Some(text) = sys.read_string(path).map_err(|e| e.to_string())? else {
        return Ok(());
    };
    let changed = renamed_hosts(&text, old, new);
    if changed == text {
        return Ok(());
    }
    sys.write(path, changed.as_bytes(), 0o644)
        .map_err(|e| e.to_string())
}

fn renamed_hosts(text: &str, old: &str, new: &str) -> String {
    let short = |n: &str| n.split('.').next().unwrap_or(n).to_string();
    let (old_short, new_short) = (short(old), short(new));
    // `localhost` stays, whatever the machine was called.
    if old_short.eq_ignore_ascii_case("localhost") {
        return text.to_string();
    }
    text.split_inclusive('\n')
        .map(|line| {
            let (body, comment) = line.split_at(line.find('#').unwrap_or(line.len()));
            let address = body.split_whitespace().next().unwrap_or("");
            if !(address.starts_with("127.") || address == "::1") {
                return line.to_string();
            }
            // Word by word, so the file's own spacing stays.
            let mut out = String::new();
            let mut word = String::new();
            for c in body.chars().chain(Some('\0')) {
                if c != '\0' && !c.is_whitespace() {
                    word.push(c);
                    continue;
                }
                if word.eq_ignore_ascii_case(&old_short) {
                    out.push_str(&new_short);
                } else if word.eq_ignore_ascii_case(old) {
                    out.push_str(new);
                } else if let Some(rest) = strip_label(&word, &old_short) {
                    out.push_str(&new_short);
                    out.push_str(rest);
                } else {
                    out.push_str(&word);
                }
                word.clear();
                if c != '\0' {
                    out.push(c);
                }
            }
            out + comment
        })
        .collect()
}

/// `.example.org` of `pc-1.example.org` when its first label is `label`.
fn strip_label<'a>(word: &'a str, label: &str) -> Option<&'a str> {
    let dot = word.find('.')?;
    word[..dot]
        .eq_ignore_ascii_case(label)
        .then(|| &word[dot..])
}

/// The domain this PC is a member of (Active Directory, not Entra ID).
#[cfg(windows)]
pub fn joined_domain() -> std::io::Result<Option<String>> {
    use windows_sys::Win32::NetworkManagement::NetManagement::{
        NetApiBufferFree, NetGetJoinInformation, NetSetupDomainName,
    };
    let mut name: *mut u16 = std::ptr::null_mut();
    let mut status = 0;
    // SAFETY: out-parameters of the right types; the buffer is copied and freed once.
    unsafe {
        let rc = NetGetJoinInformation(std::ptr::null(), &mut name, &mut status);
        if rc != 0 {
            return Err(std::io::Error::from_raw_os_error(rc as i32));
        }
        let mut text = String::new();
        if !name.is_null() {
            let len = (0..).take_while(|i| *name.add(*i) != 0).count();
            text = String::from_utf16_lossy(std::slice::from_raw_parts(name, len));
            NetApiBufferFree(name as *const _);
        }
        Ok((status == NetSetupDomainName).then_some(text))
    }
}

/// Set the DNS host name, and the NetBIOS name with it, used from the next start on.
#[cfg(windows)]
pub fn set_computer_name(name: &str) -> std::io::Result<()> {
    use windows_sys::Win32::System::SystemInformation::{
        ComputerNamePhysicalDnsHostname, SetComputerNameExW,
    };
    let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    // SAFETY: a NUL-terminated string that outlives the call.
    if unsafe { SetComputerNameExW(ComputerNamePhysicalDnsHostname, wide.as_ptr()) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;
    use serde_json::json;

    #[test]
    fn linux_changes_the_name_and_its_hosts_line() {
        let s = FakeSys::new(Platform::Linux);
        s.answer("hostname", 0, "old-pc\n");
        s.put(
            "/etc/hosts",
            "127.0.0.1\tlocalhost\n127.0.1.1  old-pc.lan old-pc # old-pc\n10.0.0.5 old-pc\n",
        );
        let (st, detail, restart) = command(&s, &json!({"hostname": "new-pc", "restart": true}));
        assert_eq!(st, CommandStatus::Done, "{detail}");
        assert!(!restart, "Linux needs no restart");
        assert!(s.ran().contains(&"hostnamectl set-hostname new-pc".into()));
        assert_eq!(
            s.file("/etc/hosts").unwrap(),
            "127.0.0.1\tlocalhost\n127.0.1.1  new-pc.lan new-pc # old-pc\n10.0.0.5 old-pc\n"
        );
    }

    #[test]
    fn without_systemd_the_file_is_written() {
        let s = FakeSys::new(Platform::Linux);
        s.answer("hostname", 0, "old-pc\n");
        s.answer("hostnamectl", 127, ""); // the later answer wins
        assert_eq!(
            command(&s, &json!({"hostname": "new-pc"})).0,
            CommandStatus::Done
        );
        assert_eq!(s.file("/etc/hostname").unwrap(), "new-pc\n");
        assert!(s.ran().contains(&"hostname new-pc".into()));
    }

    #[test]
    fn freebsd_keeps_the_domain_part() {
        let s = FakeSys::new(Platform::Freebsd);
        s.answer("hostname", 0, "old.example.org\n");
        assert_eq!(
            command(&s, &json!({"hostname": "new"})).0,
            CommandStatus::Done
        );
        let ran = s.ran();
        assert!(
            ran.contains(&"sysrc hostname=new.example.org".into()),
            "{ran:?}"
        );
        assert!(ran.contains(&"hostname new.example.org".into()), "{ran:?}");
    }

    #[test]
    fn a_name_others_rely_on_stays() {
        for (file, _) in TIED {
            let s = FakeSys::new(Platform::Linux);
            s.put(file, "x");
            let (st, detail, _) = command(&s, &json!({"hostname": "new-pc"}));
            assert_eq!(st, CommandStatus::Failed);
            assert!(detail.starts_with("not changed"), "{detail}");
            assert!(s.ran().is_empty(), "{:?}", s.ran());
        }
    }

    #[test]
    fn windows_waits_for_a_restart_and_refuses_in_a_domain() {
        let s = FakeSys::new(Platform::Windows);
        let (st, _, restart) = command(&s, &json!({"hostname": "PC-0042"}));
        assert_eq!((st, restart), (CommandStatus::Done, true));
        assert_eq!(s.computer_name.lock().unwrap().as_deref(), Some("PC-0042"));

        let s = FakeSys::new(Platform::Windows);
        *s.domain.lock().unwrap() = Some("CORP".into());
        let (st, detail, _) = command(&s, &json!({"hostname": "PC-0042"}));
        assert_eq!(st, CommandStatus::Failed);
        assert!(detail.contains("CORP"), "{detail}");
        assert!(s.computer_name.lock().unwrap().is_none());
    }

    #[test]
    fn bad_names_change_nothing() {
        for p in [Platform::Windows, Platform::Linux] {
            let s = FakeSys::new(p);
            for bad in [
                json!({}),
                json!({"hostname": "a b"}),
                json!({"hostname": "x;reboot"}),
            ] {
                assert_eq!(command(&s, &bad).0, CommandStatus::Failed);
            }
            assert!(s.ran().is_empty() && s.computer_name.lock().unwrap().is_none());
        }
    }
}
