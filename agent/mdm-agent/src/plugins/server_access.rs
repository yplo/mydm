// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `mdm.server_access@1`: keeping the device able to reach MyDM (docs/design/server-access-policy.md).
//! Runs first in every round (`plugins::apply_all`), so what it writes is there before the
//! firewall settings apply.
//!
//! - Works out the addresses each endpoint opens (`mdm_core::server_access::open_addresses`): the
//!   signed policy's, and on a real device what the names resolve to now, kept
//!   `keep_learnt_hours` after last seen (`server-access.json`).
//! - Writes the allow list (`server-access-allow.json`) that MyDM's own firewall settings read:
//!   `desktop.firewall@1` puts an accept rule at the top of the output chain of every
//!   `inet mydm_*` table (a drop in any nftables table wins over an accept in another), and
//!   `freebsd.pf@1` a `pass out quick` at the top of the `mydm` anchor. Both reload when the list
//!   changes.
//! - Windows: outbound allow rules for the agent's own program in the local group policy store,
//!   which Windows applies even where a policy turns local rules off. Linux with ufw: `ufw allow
//!   out` rules marked with a comment.
//! - Hosts entries in MyDM's marked block, only when the policy turns them on; routes an admin
//!   entered, undone when MyDM can't be reached after them.
//!
//! Everything is outbound only and only to MyDM's own addresses; undo removes all of it.
//! Security path: owner's review needed.

use super::{Applied, Plugin};
use crate::sys::Sys;
use mdm_core::policy::SettingState;
use mdm_core::server_access::{self as sa, Learnt, ServerAccess};
use mdm_core::Platform;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::PathBuf;

pub struct ServerAccessPlugin;

const GROUP: &str = "MyDM connection";
const UFW_COMMENT: &str = "mydm-connection";

fn learnt_path() -> PathBuf {
    crate::state::machine_dir().join("server-access.json")
}

/// The allow list MyDM's firewall settings read: address and TCP port pairs.
pub fn allow_path() -> PathBuf {
    crate::state::machine_dir().join("server-access-allow.json")
}

fn hosts_path(sys: &dyn Sys) -> PathBuf {
    if sys.platform() == Platform::Windows {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        PathBuf::from(root).join(r"System32\drivers\etc\hosts")
    } else {
        PathBuf::from("/etc/hosts")
    }
}

/// The server the agent itself syncs with, kept open while no MyDM connection policy is held.
fn fallback_path() -> PathBuf {
    crate::state::machine_dir().join("server-access-fallback.json")
}

/// What MyDM's firewall settings keep open: the MyDM connection policy's allow list, or, while
/// none is held (a new server that hasn't made the policy yet, an older server, after undo), the
/// address and port of the server the agent enrolled with (`note_own_server`). So a firewall
/// setting never cuts the agent off from its own server, policy or not.
pub fn held_allow(sys: &dyn Sys) -> Vec<(IpAddr, u16)> {
    let read = |p: PathBuf| {
        sys.read(&p)
            .ok()
            .flatten()
            .and_then(|b| serde_json::from_slice::<Vec<(IpAddr, u16)>>(&b).ok())
    };
    read(allow_path())
        .or_else(|| read(fallback_path()))
        .unwrap_or_default()
}

/// Host and port of an `http(s)://host[:port]/…` address.
fn host_port(url: &str) -> Option<(String, u16)> {
    let (scheme, rest) = url.split_once("://")?;
    let default = match scheme.to_ascii_lowercase().as_str() {
        "https" => 443,
        "http" => 80,
        _ => return None,
    };
    let auth = rest.split(['/', '?', '#']).next()?;
    let auth = auth.rsplit_once('@').map_or(auth, |(_, h)| h);
    if let Some(v6) = auth.strip_prefix('[') {
        let (host, after) = v6.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if after.is_empty() => default,
            None => return None,
        };
        return Some((host.to_string(), port));
    }
    match auth.rsplit_once(':') {
        Some((h, p)) => Some((h.to_string(), p.parse().ok()?)),
        None => Some((auth.to_string(), default)),
    }
}

/// Before each round: notes where the agent's own server is (its address, or what its name
/// resolves to now on a real device), for `held_allow` while no MyDM connection policy is held.
/// Keeps the last list when the name doesn't resolve (offline), so the firewall keeps it open.
pub fn note_own_server(sys: &dyn Sys, server: &str) {
    let Some((host, port)) = host_port(server) else {
        return;
    };
    let mut addrs: BTreeSet<(IpAddr, u16)> = BTreeSet::new();
    if let Some(ip) = sa::valid_address(&host) {
        addrs.insert((ip, port));
    } else if sys.is_real() {
        if let Ok(found) = crate::net::resolve_blocking(&host, port) {
            addrs.extend(
                found
                    .into_iter()
                    .filter_map(|a| sa::valid_address(&a.ip().to_string()))
                    .map(|ip| (ip, port)),
            );
        }
    }
    if addrs.is_empty() {
        return;
    }
    let list: Vec<(IpAddr, u16)> = addrs.into_iter().collect();
    let Ok(body) = serde_json::to_vec(&list) else {
        return;
    };
    if sys.read(&fallback_path()).ok().flatten().as_deref() != Some(body.as_slice()) {
        if let Err(e) = sys.write(&fallback_path(), &body, 0o600) {
            tracing::warn!(error = %e, "could not note the server's address for the firewall");
        }
    }
}

/// nftables lines for the output chain of a MyDM table: accept to MyDM's addresses first.
pub fn nft_lines(allow: &[(IpAddr, u16)]) -> Vec<String> {
    let mut out = vec![];
    for (fam, v4) in [("ip", true), ("ip6", false)] {
        let pairs: Vec<String> = allow
            .iter()
            .filter(|(a, _)| a.is_ipv4() == v4)
            .map(|(a, p)| format!("{a} . {p}"))
            .collect();
        if !pairs.is_empty() {
            out.push(format!(
                "{fam} daddr . tcp dport {{ {} }} accept comment \"MyDM connection\"",
                pairs.join(", ")
            ));
        }
    }
    out
}

/// pf lines for the top of the `mydm` anchor.
pub fn pf_lines(allow: &[(IpAddr, u16)]) -> Vec<String> {
    allow
        .iter()
        .map(|(a, p)| format!("pass out quick proto tcp to {a} port {p} keep state"))
        .collect()
}

/// What the device's resolver says for the named endpoints now (a real device only).
fn resolve_now(sys: &dyn Sys, v: &ServerAccess, learnt: &mut Learnt, now: i64) {
    if !sys.is_real() {
        return;
    }
    for e in &v.endpoints {
        if sa::valid_address(&e.host).is_some() || e.mode == sa::Mode::Pinned {
            continue;
        }
        if let Ok(addrs) = crate::net::resolve_blocking(&e.host, e.port) {
            let seen = learnt.entry(e.host.to_ascii_lowercase()).or_default();
            for a in addrs {
                if sa::valid_address(&a.ip().to_string()).is_some() {
                    seen.insert(a.ip(), now);
                }
            }
        }
    }
    // Forget names the policy no longer has, and addresses long gone.
    let keep = i64::from(v.keep_learnt_hours.max(1)) * 3600;
    let names: BTreeSet<String> = v
        .endpoints
        .iter()
        .map(|e| e.host.to_ascii_lowercase())
        .collect();
    learnt.retain(|h, _| names.contains(h));
    for m in learnt.values_mut() {
        m.retain(|_, t| now - *t <= keep);
    }
}

/// Address and port pairs to open, sorted.
pub fn allow_list(v: &ServerAccess, learnt: &Learnt, now: i64) -> Vec<(IpAddr, u16)> {
    let mut out: BTreeSet<(IpAddr, u16)> = BTreeSet::new();
    for e in &v.endpoints {
        for a in sa::open_addresses(e, learnt, v.keep_learnt_hours, now) {
            out.insert((a, e.port));
        }
    }
    out.into_iter().collect()
}

fn ps(sys: &dyn Sys, script: &str) -> Result<String, String> {
    match sys.run(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", script],
    ) {
        Ok(o) if o.ok() => Ok(o.stdout),
        Ok(o) => Err(o.text()),
        Err(e) => Err(e.to_string()),
    }
}

/// PowerShell that replaces the group's rules in the local group policy store.
fn ps_windows(allow: &[(IpAddr, u16)], program: &str) -> String {
    let mut s = format!(
        "$ErrorActionPreference='Stop'; \
         Get-NetFirewallRule -PolicyStore localhost -Group '{GROUP}' -ErrorAction SilentlyContinue | Remove-NetFirewallRule; "
    );
    let ports: BTreeSet<u16> = allow.iter().map(|(_, p)| *p).collect();
    for (n, port) in ports.iter().enumerate() {
        let addrs: Vec<String> = allow
            .iter()
            .filter(|(_, p)| p == port)
            .map(|(a, _)| a.to_string())
            .collect();
        s += &format!(
            "New-NetFirewallRule -PolicyStore localhost -Group '{GROUP}' -Name 'MyDM-connection-{n:02}' -DisplayName 'MyDM connection ({port})' \
             -Direction Outbound -Action Allow -Protocol TCP -RemotePort {port} -RemoteAddress {} -Program '{}' | Out-Null; ",
            addrs.join(","),
            program.replace('\'', "''")
        );
    }
    s
}

const PS_READ: &str = "Get-NetFirewallRule -PolicyStore localhost -Group 'MyDM connection' -ErrorAction SilentlyContinue | Sort-Object Name | \
     ForEach-Object { $a = $_ | Get-NetFirewallAddressFilter; $p = $_ | Get-NetFirewallPortFilter; \"$($_.Name) $($_.Enabled) $($p.RemotePort) $(@($a.RemoteAddress) -join ',')\" }";

fn agent_program() -> String {
    std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| r"C:\Program Files\MyDM\mydm-agent.exe".into())
}

fn ufw_active(sys: &dyn Sys) -> bool {
    sys.run("ufw", &["status"])
        .is_ok_and(|o| o.ok() && o.stdout.contains("Status: active"))
}

fn ufw_rule(a: &IpAddr, p: u16) -> Vec<String> {
    [
        "allow",
        "out",
        "to",
        &a.to_string(),
        "port",
        &p.to_string(),
        "proto",
        "tcp",
        "comment",
        UFW_COMMENT,
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

fn route_args(sys: &dyn Sys, r: &sa::Route, add: bool) -> (&'static str, Vec<String>) {
    match sys.platform() {
        Platform::Windows => {
            let (net, len) = r.network.split_once('/').unwrap_or((&r.network, "32"));
            let mask = mask_of(len.parse().unwrap_or(32));
            if add {
                (
                    "route",
                    vec![
                        "-p".into(),
                        "add".into(),
                        net.into(),
                        "mask".into(),
                        mask,
                        r.gateway.clone(),
                    ],
                )
            } else {
                ("route", vec!["delete".into(), net.into()])
            }
        }
        Platform::Freebsd => (
            "route",
            vec![
                if add { "add" } else { "delete" }.into(),
                "-net".into(),
                r.network.clone(),
                r.gateway.clone(),
            ],
        ),
        _ => {
            let mut a = vec![
                "route".into(),
                if add { "replace" } else { "del" }.into(),
                r.network.clone(),
                "via".into(),
                r.gateway.clone(),
            ];
            if let Some(i) = &r.interface {
                a.extend(["dev".into(), i.clone()]);
            }
            ("ip", a)
        }
    }
}

/// An IPv4 netmask from a prefix length (Windows `route` wants the mask).
fn mask_of(len: u8) -> String {
    let m: u32 = if len == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(len.min(32)))
    };
    std::net::Ipv4Addr::from(m).to_string()
}

/// Whether MyDM answers on one of the open addresses (a real device only; tests: yes).
fn reachable(sys: &dyn Sys, allow: &[(IpAddr, u16)]) -> bool {
    if !sys.is_real() || allow.is_empty() {
        return true;
    }
    allow.iter().take(4).any(|(a, p)| {
        std::net::TcpStream::connect_timeout(
            &std::net::SocketAddr::new(*a, *p),
            std::time::Duration::from_secs(5),
        )
        .is_ok()
    })
}

impl Plugin for ServerAccessPlugin {
    fn name(&self) -> &'static str {
        "mdm.server_access"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux, Platform::Freebsd]
    }
    fn unavailable(&self, sys: &dyn Sys) -> Option<String> {
        // The NetSecurity cmdlets came with Windows 8; the rule store with Windows 10.
        crate::winver::needs_windows_10(sys)
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let v: ServerAccess = match serde_json::from_value(value.clone()) {
            Ok(v) => v,
            Err(e) => return Applied::failed(format!("not a valid value: {e}"), prev.cloned()),
        };
        if let Some(p) = sa::check(&v).into_iter().next() {
            return Applied::failed(p, prev.cloned());
        }
        let now = chrono::Utc::now().timestamp();
        let mut learnt: Learnt = sys
            .read(&learnt_path())
            .ok()
            .flatten()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        resolve_now(sys, &v, &mut learnt, now);
        let _ = sys.write(
            &learnt_path(),
            &serde_json::to_vec(&learnt).unwrap_or_default(),
            0o600,
        );
        let allow = allow_list(&v, &learnt, now);
        let mut rec = prev.cloned().unwrap_or_else(|| json!({}));
        let mut changed = false;
        let mut notes: Vec<String> = vec![];

        // 1. The allow list for MyDM's own firewall settings.
        let list = serde_json::to_vec(&allow).unwrap_or_default();
        if sys.read(&allow_path()).ok().flatten().as_deref() != Some(list.as_slice()) {
            if let Err(e) = sys.write(&allow_path(), &list, 0o600) {
                return Applied::failed(e.to_string(), Some(rec));
            }
            changed = true;
        }
        rec["allow_file"] = json!(true);

        // 2. The platform's own firewall.
        match sys.platform() {
            Platform::Windows => {
                let want = ps_windows(&allow, &agent_program());
                let listing = ps(sys, PS_READ).unwrap_or_default();
                if rec["windows_script"].as_str() != Some(want.as_str())
                    || rec["windows_listing"].as_str() != Some(listing.trim())
                {
                    if let Err(e) = ps(sys, &want) {
                        return Applied::failed(format!("firewall rules: {e}"), Some(rec));
                    }
                    rec["windows_script"] = json!(want);
                    rec["windows_listing"] = json!(ps(sys, PS_READ).unwrap_or_default().trim());
                    changed = true;
                }
            }
            Platform::Linux if ufw_active(sys) => {
                let had: Vec<(IpAddr, u16)> =
                    serde_json::from_value(rec["ufw"].clone()).unwrap_or_default();
                if had != allow {
                    for (a, p) in had.iter().filter(|x| !allow.contains(x)) {
                        let mut args = vec!["delete".to_string()];
                        args.extend(ufw_rule(a, *p));
                        let argv: Vec<&str> = args.iter().map(String::as_str).collect();
                        let _ = sys.run("ufw", &argv);
                    }
                    for (a, p) in &allow {
                        let args = ufw_rule(a, *p);
                        let argv: Vec<&str> = args.iter().map(String::as_str).collect();
                        match sys.run("ufw", &argv) {
                            Ok(o) if o.ok() => {}
                            Ok(o) => {
                                return Applied::failed(format!("ufw: {}", o.text()), Some(rec))
                            }
                            Err(e) => return Applied::failed(format!("ufw: {e}"), Some(rec)),
                        }
                    }
                    rec["ufw"] = json!(allow);
                    changed = true;
                }
            }
            _ => {}
        }

        // 3. Hosts entries in MyDM's block (only when turned on; the block goes when off).
        let lines = sa::hosts_lines(&v);
        let path = hosts_path(sys);
        match sys.read_string(&path) {
            Ok(cur) => {
                let cur = cur.unwrap_or_default();
                let next = sa::with_hosts_block(&cur, &lines);
                if next != cur && (!lines.is_empty() || cur.contains(sa::HOSTS_BEGIN)) {
                    if let Err(e) = sys.write(&path, next.as_bytes(), 0o644) {
                        return Applied::failed(format!("hosts file: {e}"), Some(rec));
                    }
                    changed = true;
                }
                rec["hosts"] = json!(!lines.is_empty());
            }
            Err(e) => notes.push(format!("hosts file not read: {e}")),
        }

        // 4. Routes an admin entered; undone when MyDM isn't reachable after them.
        let had: Vec<sa::Route> = serde_json::from_value(rec["routes"].clone()).unwrap_or_default();
        for r in had.iter().filter(|r| !v.routes.contains(r)) {
            let (prog, args) = route_args(sys, r, false);
            let argv: Vec<&str> = args.iter().map(String::as_str).collect();
            let _ = sys.run(prog, &argv);
            changed = true;
        }
        let mut kept: Vec<sa::Route> = vec![];
        for r in &v.routes {
            if had.contains(r) {
                kept.push(r.clone());
                continue;
            }
            let (prog, args) = route_args(sys, r, true);
            let argv: Vec<&str> = args.iter().map(String::as_str).collect();
            match sys.run(prog, &argv) {
                Ok(o) if o.ok() => {}
                Ok(o) => {
                    notes.push(format!("route {}: {}", r.network, o.text().trim()));
                    continue;
                }
                Err(e) => {
                    notes.push(format!("route {}: {e}", r.network));
                    continue;
                }
            }
            if !reachable(sys, &allow) {
                let (prog, args) = route_args(sys, r, false);
                let argv: Vec<&str> = args.iter().map(String::as_str).collect();
                let _ = sys.run(prog, &argv);
                notes.push(format!(
                    "route {} undone: MyDM was not reachable after it",
                    r.network
                ));
                continue;
            }
            kept.push(r.clone());
            changed = true;
        }
        rec["routes"] = json!(kept);

        if !notes.is_empty() {
            return Applied {
                state: SettingState::Failed,
                detail: Some(notes.join("; ")),
                record: Some(rec),
            };
        }
        Applied::ok(changed, Some(rec))
    }
    fn remove(&self, sys: &dyn Sys, record: &Value) -> Result<(), String> {
        let _ = sys.remove(&allow_path());
        let _ = sys.remove(&learnt_path());
        if record.get("windows_script").is_some() {
            ps(sys, &format!("Get-NetFirewallRule -PolicyStore localhost -Group '{GROUP}' -ErrorAction SilentlyContinue | Remove-NetFirewallRule"))?;
        }
        let ufw: Vec<(IpAddr, u16)> =
            serde_json::from_value(record["ufw"].clone()).unwrap_or_default();
        for (a, p) in ufw {
            let mut args = vec!["delete".to_string()];
            args.extend(ufw_rule(&a, p));
            let argv: Vec<&str> = args.iter().map(String::as_str).collect();
            let _ = sys.run("ufw", &argv);
        }
        if record["hosts"] == json!(true) {
            let path = hosts_path(sys);
            if let Ok(Some(cur)) = sys.read_string(&path) {
                let next = sa::with_hosts_block(&cur, &[]);
                if next != cur {
                    sys.write(&path, next.as_bytes(), 0o644)
                        .map_err(|e| e.to_string())?;
                }
            }
        }
        let routes: Vec<sa::Route> =
            serde_json::from_value(record["routes"].clone()).unwrap_or_default();
        for r in &routes {
            let (prog, args) = route_args(sys, r, false);
            let argv: Vec<&str> = args.iter().map(String::as_str).collect();
            let _ = sys.run(prog, &argv);
        }
        Ok(())
    }
}

/// `mdm.network_recovery@1`: read by the troubleshooter (`crate::netcheck::config`); applying it
/// only checks the value.
pub struct NetworkRecoveryPlugin;

impl Plugin for NetworkRecoveryPlugin {
    fn name(&self) -> &'static str {
        "mdm.network_recovery"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux, Platform::Freebsd]
    }
    fn apply(&self, _sys: &dyn Sys, _id: &str, value: &Value, _prev: Option<&Value>) -> Applied {
        match serde_json::from_value::<mdm_core::netcheck::Config>(value.clone()) {
            Ok(_) => Applied::ok(false, None),
            Err(e) => Applied::failed(format!("not a valid value: {e}"), None),
        }
    }
    fn remove(&self, _sys: &dyn Sys, _record: &Value) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    fn value(hosts: bool) -> Value {
        json!({
            "endpoints": [
                {"host": "mdm.example.org", "port": 443, "protocol": "https", "mode": "both",
                 "addresses": ["203.0.113.5"], "pinned": ["198.51.100.7"]},
                {"host": "mdm.example.org", "port": 8883, "protocol": "mqtts", "mode": "dynamic",
                 "addresses": ["203.0.113.5", "2001:db8::5"]}
            ],
            "hosts_entries": hosts,
            "routes": [{"network": "10.20.0.0/16", "gateway": "10.0.0.1"}]
        })
    }

    #[test]
    fn host_and_port_of_the_server_address() {
        assert_eq!(
            host_port("https://mdm.example.org"),
            Some(("mdm.example.org".into(), 443))
        );
        assert_eq!(
            host_port("http://10.88.0.1:18899/x"),
            Some(("10.88.0.1".into(), 18899))
        );
        assert_eq!(
            host_port("https://[2001:db8::5]:8443/"),
            Some(("2001:db8::5".into(), 8443))
        );
        assert_eq!(
            host_port("https://[2001:db8::5]"),
            Some(("2001:db8::5".into(), 443))
        );
        assert_eq!(host_port("ftp://x"), None);
        assert_eq!(host_port("https://x:notaport"), None);
    }

    /// Without a MyDM connection policy (a new server before it makes one, an older server, after
    /// undo), MyDM's firewalls still keep the agent's own server open; the policy's list wins once held.
    #[test]
    fn own_server_stays_open_without_the_policy() {
        let sys = FakeSys::new(Platform::Linux);
        assert!(held_allow(&sys).is_empty());
        note_own_server(&sys, "http://10.88.0.1:18899");
        let own = vec![("10.88.0.1".parse().unwrap(), 18899)];
        assert_eq!(held_allow(&sys), own);
        // A name that doesn't resolve (FakeSys never resolves) keeps the last list.
        note_own_server(&sys, "https://mdm.example.org");
        assert_eq!(held_allow(&sys), own);
        let a = ServerAccessPlugin.apply(&sys, "mydm-connection-linux", &value(false), None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        assert_eq!(held_allow(&sys).len(), 4);
        ServerAccessPlugin.remove(&sys, &a.record.unwrap()).unwrap();
        assert_eq!(held_allow(&sys), own);
    }

    #[test]
    fn lists_for_the_firewalls() {
        let v: ServerAccess = serde_json::from_value(value(false)).unwrap();
        let a = allow_list(&v, &Learnt::new(), 0);
        assert_eq!(a.len(), 4);
        let n = nft_lines(&a);
        assert_eq!(n.len(), 2);
        assert!(n[0].starts_with("ip daddr . tcp dport { 198.51.100.7 . 443, 203.0.113.5 . 443, 203.0.113.5 . 8883 }"), "{}", n[0]);
        assert!(n[1].contains("2001:db8::5 . 8883"));
        assert_eq!(
            pf_lines(&a)[0],
            "pass out quick proto tcp to 198.51.100.7 port 443 keep state"
        );
        assert_eq!(mask_of(16), "255.255.0.0");
    }

    #[test]
    fn linux_applies_and_undoes() {
        let sys = FakeSys::new(Platform::Linux);
        sys.answer("ufw status", 0, "Status: active");
        sys.put("/etc/hosts", "127.0.0.1 localhost\n");
        let a = ServerAccessPlugin.apply(&sys, "mydm-connection-linux", &value(true), None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        assert_eq!(held_allow(&sys).len(), 4);
        let ran = sys.ran();
        assert!(
            ran.contains(
                &"ufw allow out to 198.51.100.7 port 443 proto tcp comment mydm-connection"
                    .to_string()
            ),
            "{ran:?}"
        );
        assert!(
            ran.contains(&"ip route replace 10.20.0.0/16 via 10.0.0.1".to_string()),
            "{ran:?}"
        );
        assert!(sys
            .file("/etc/hosts")
            .unwrap()
            .contains("198.51.100.7 mdm.example.org"));
        // Again: nothing to do.
        let rec = a.record.unwrap();
        let b = ServerAccessPlugin.apply(&sys, "mydm-connection-linux", &value(true), Some(&rec));
        assert_eq!(b.state, SettingState::Compliant, "{:?}", b.detail);
        ServerAccessPlugin.remove(&sys, &b.record.unwrap()).unwrap();
        assert!(held_allow(&sys).is_empty());
        assert_eq!(sys.file("/etc/hosts").unwrap(), "127.0.0.1 localhost\n");
        assert!(sys
            .ran()
            .contains(&"ip route del 10.20.0.0/16 via 10.0.0.1".to_string()));
        assert!(sys
            .ran()
            .iter()
            .any(|c| c.starts_with("ufw delete allow out to 198.51.100.7")));
    }

    #[test]
    fn bad_values_fail() {
        let sys = FakeSys::new(Platform::Linux);
        let a = ServerAccessPlugin.apply(
            &sys,
            "x",
            &json!({"endpoints": [{"host": "bad host", "port": 1}]}),
            None,
        );
        assert_eq!(a.state, SettingState::Failed);
    }
}
