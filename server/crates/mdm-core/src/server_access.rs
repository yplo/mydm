// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `mdm.server_access@1`: keeping devices able to reach MyDM (docs/design/server-access-policy.md).
//! Shared by the server (which fills the endpoints at publish) and the agents (which open the
//! firewall for them): the value, the address checks, which addresses an endpoint opens now,
//! and the hosts-file block MyDM owns.
//!
//! Addresses only ever come from the signed policy and from the device's own resolution of a name
//! the policy names; a device report never adds one.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

pub const SETTING_TYPE: &str = "mdm.server_access@1";

/// First and last line of the hosts-file block MyDM writes. Lines outside it are never touched.
pub const HOSTS_BEGIN: &str = "# BEGIN MyDM connection (managed by MyDM; do not edit)";
pub const HOSTS_END: &str = "# END MyDM connection";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Dynamic,
    Pinned,
    Both,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    #[serde(default = "https")]
    pub protocol: String,
    #[serde(default)]
    pub mode: Mode,
    /// What the server resolved at publish.
    #[serde(default)]
    pub addresses: Vec<String>,
    /// What an admin entered.
    #[serde(default)]
    pub pinned: Vec<String>,
}

fn https() -> String {
    "https".into()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route {
    pub network: String,
    pub gateway: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ServerAccess {
    #[serde(default)]
    pub endpoints: Vec<Endpoint>,
    #[serde(default)]
    pub hosts_entries: bool,
    #[serde(default)]
    pub routes: Vec<Route>,
    #[serde(default = "day")]
    pub keep_learnt_hours: u32,
}

fn day() -> u32 {
    24
}

/// An address the policy may name: a plain IPv4 or IPv6 address, not unspecified, not multicast,
/// not broadcast. Loopback is allowed (lab servers).
pub fn valid_address(s: &str) -> Option<IpAddr> {
    let ip: IpAddr = s.trim().parse().ok()?;
    let bad = ip.is_unspecified()
        || ip.is_multicast()
        || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast());
    (!bad).then_some(ip)
}

/// A host name the policy may name (letters, digits, hyphens and dots; or an address).
pub fn valid_host(s: &str) -> bool {
    if valid_address(s).is_some() {
        return true;
    }
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

/// A CIDR network (`10.1.0.0/16`, `fd00::/8`).
pub fn valid_network(s: &str) -> bool {
    let Some((a, len)) = s.split_once('/') else {
        return false;
    };
    match (a.parse::<IpAddr>(), len.parse::<u8>()) {
        (Ok(IpAddr::V4(_)), Ok(l)) => l <= 32,
        (Ok(IpAddr::V6(_)), Ok(l)) => l <= 128,
        _ => false,
    }
}

/// Problems with a value, in words (empty: fine).
pub fn check(v: &ServerAccess) -> Vec<String> {
    let mut out = vec![];
    for e in &v.endpoints {
        if !valid_host(&e.host) {
            out.push(format!("`{}` is not a host name or address", e.host));
        }
        if e.mode == Mode::Unknown {
            out.push(format!("{}: unknown address mode", e.host));
        }
        for a in e.addresses.iter().chain(&e.pinned) {
            if valid_address(a).is_none() {
                out.push(format!("{}: `{a}` is not an address", e.host));
            }
        }
        if e.mode == Mode::Pinned && e.pinned.is_empty() && valid_address(&e.host).is_none() {
            out.push(format!("{}: pinned, but no address entered", e.host));
        }
    }
    for r in &v.routes {
        if !valid_network(&r.network) {
            out.push(format!("route `{}`: not a network in CIDR form", r.network));
        }
        if valid_address(&r.gateway).is_none() {
            out.push(format!(
                "route `{}`: `{}` is not a gateway address",
                r.network, r.gateway
            ));
        }
    }
    out
}

/// Addresses the device resolved itself, with when it last saw each (Unix seconds).
pub type Learnt = BTreeMap<String, BTreeMap<IpAddr, i64>>;

/// The addresses an endpoint opens now: pinned ones always (pinned, both), the server's and the
/// device's own resolution (dynamic, both; the device's kept `keep_learnt_hours` after it was
/// last seen), and the host itself when it is an address.
pub fn open_addresses(
    e: &Endpoint,
    learnt: &Learnt,
    keep_learnt_hours: u32,
    now: i64,
) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = vec![];
    if let Some(ip) = valid_address(&e.host) {
        out.push(ip);
    }
    if matches!(e.mode, Mode::Pinned | Mode::Both) {
        out.extend(e.pinned.iter().filter_map(|a| valid_address(a)));
    }
    if matches!(e.mode, Mode::Dynamic | Mode::Both) {
        out.extend(e.addresses.iter().filter_map(|a| valid_address(a)));
        let keep = i64::from(keep_learnt_hours.max(1)) * 3600;
        if let Some(seen) = learnt.get(&e.host.to_ascii_lowercase()) {
            out.extend(
                seen.iter()
                    .filter(|(_, t)| now - **t <= keep)
                    .map(|(ip, _)| *ip),
            );
        }
    }
    out.sort();
    out.dedup();
    out
}

/// The hosts-file lines MyDM writes: pinned addresses of named endpoints only (a dynamic address
/// would freeze there).
pub fn hosts_lines(v: &ServerAccess) -> Vec<String> {
    if !v.hosts_entries {
        return vec![];
    }
    let mut lines = vec![];
    for e in &v.endpoints {
        if valid_address(&e.host).is_some() || !matches!(e.mode, Mode::Pinned | Mode::Both) {
            continue;
        }
        for a in e.pinned.iter().filter_map(|a| valid_address(a)) {
            let line = format!("{a} {}", e.host.to_ascii_lowercase());
            if !lines.contains(&line) {
                lines.push(line);
            }
        }
    }
    lines
}

/// `text` (a hosts file) with MyDM's block replaced by `lines` (removed when empty). Everything
/// outside the block stays byte for byte; a block missing its end line is closed at the end.
pub fn with_hosts_block(text: &str, lines: &[String]) -> String {
    let nl = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let mut out: Vec<&str> = vec![];
    let mut inside = false;
    for l in text.lines() {
        let t = l.trim_end_matches('\r');
        if t == HOSTS_BEGIN {
            inside = true;
            continue;
        }
        if inside {
            if t == HOSTS_END {
                inside = false;
            }
            continue;
        }
        out.push(l.trim_end_matches('\r'));
    }
    while out.last().is_some_and(|l| l.is_empty()) {
        out.pop();
    }
    let mut s = out.join(nl);
    if !lines.is_empty() {
        if !s.is_empty() {
            s.push_str(nl);
        }
        s.push_str(HOSTS_BEGIN);
        for l in lines {
            s.push_str(nl);
            s.push_str(l);
        }
        s.push_str(nl);
        s.push_str(HOSTS_END);
    }
    if !s.is_empty() {
        s.push_str(nl);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ep(host: &str, mode: Mode) -> Endpoint {
        Endpoint {
            host: host.into(),
            port: 443,
            protocol: "https".into(),
            mode,
            addresses: vec!["203.0.113.5".into()],
            pinned: vec!["198.51.100.7".into()],
        }
    }

    #[test]
    fn checks() {
        assert!(valid_host("mdm.example.org"));
        assert!(valid_host("10.0.0.1"));
        assert!(!valid_host("bad host"));
        assert!(!valid_host("-x.example"));
        assert!(valid_address("0.0.0.0").is_none());
        assert!(valid_address("224.0.0.1").is_none());
        assert!(valid_network("10.1.0.0/16") && valid_network("fd00::/8"));
        assert!(!valid_network("10.1.0.0/33") && !valid_network("10.1.0.0"));
        let mut v = ServerAccess {
            endpoints: vec![ep("mdm.example.org", Mode::Pinned)],
            ..Default::default()
        };
        assert!(check(&v).is_empty());
        v.endpoints[0].pinned.clear();
        assert_eq!(check(&v).len(), 1);
    }

    #[test]
    fn open_addresses_follow_the_mode() {
        let now = 1_000_000;
        let mut learnt = Learnt::new();
        learnt
            .entry("mdm.example.org".into())
            .or_default()
            .insert("192.0.2.9".parse().unwrap(), now - 3600);
        learnt
            .entry("mdm.example.org".into())
            .or_default()
            .insert("192.0.2.10".parse().unwrap(), now - 25 * 3600);
        let d = open_addresses(&ep("mdm.example.org", Mode::Dynamic), &learnt, 24, now);
        assert_eq!(
            d,
            vec![
                "192.0.2.9".parse::<IpAddr>().unwrap(),
                "203.0.113.5".parse().unwrap()
            ]
        );
        let p = open_addresses(&ep("mdm.example.org", Mode::Pinned), &learnt, 24, now);
        assert_eq!(p, vec!["198.51.100.7".parse::<IpAddr>().unwrap()]);
        assert_eq!(
            open_addresses(&ep("mdm.example.org", Mode::Both), &learnt, 24, now).len(),
            3
        );
    }

    #[test]
    fn hosts_block_is_ours_alone() {
        let v = ServerAccess {
            endpoints: vec![
                ep("MDM.example.org", Mode::Both),
                ep("other.example", Mode::Dynamic),
            ],
            hosts_entries: true,
            ..Default::default()
        };
        let lines = hosts_lines(&v);
        assert_eq!(lines, vec!["198.51.100.7 mdm.example.org".to_string()]);
        let text = "127.0.0.1 localhost\r\n::1 localhost\r\n";
        let with = with_hosts_block(text, &lines);
        assert_eq!(with, format!("127.0.0.1 localhost\r\n::1 localhost\r\n{HOSTS_BEGIN}\r\n198.51.100.7 mdm.example.org\r\n{HOSTS_END}\r\n"));
        assert_eq!(
            with_hosts_block(&with, &lines),
            with,
            "writing twice changes nothing"
        );
        assert_eq!(with_hosts_block(&with, &[]), text);
        assert!(hosts_lines(&ServerAccess {
            hosts_entries: false,
            ..v
        })
        .is_empty());
    }
}
