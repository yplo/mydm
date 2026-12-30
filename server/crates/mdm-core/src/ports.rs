// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Listening ports (docs/design/listening-ports.md): the inventory section `listening_ports`, the
//! setting `desktop.port_exceptions@1`, and what devices report about incoming connections while
//! they train or close ports. Shared by the server and the agent, so both decide the same way
//! which exception covers a port.
//!
//! Hardened is the rule and an exception is a policy: in `enforce` a device drops every incoming
//! connection that no exception covers. In `train`, the default, nothing is dropped. A mode this
//! build doesn't know counts as `train`: an agent never closes a port in a mode it doesn't know.

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::IpAddr;

pub const SECTION: &str = "listening_ports";
pub const SETTING: &str = "desktop.port_exceptions@1";
pub const SETTING_NAME: &str = "desktop.port_exceptions";
/// The setting id an admin's policy gets when none is typed. Publishing replaces it
/// ([`own_id`]), so the exceptions of several policies add up instead of replacing each other.
pub const DEFAULT_ID: &str = "default";
/// The agent can close ports (`mdm` inventory section, `capabilities`).
pub const CAPABILITY: &str = "port_hardening";

/// Most ports one device may report.
pub const MAX_PORTS: usize = 1_000;
pub const MAX_RULES: usize = 200;
/// Most lines of one observation batch, and most networks of one line.
pub const MAX_OBSERVATIONS: usize = 2_000;
pub const MAX_NETWORKS: usize = 32;
pub const MAX_NAME: usize = 64;
const MAX_TEXT: usize = 500;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Nothing is recorded or closed. The list of ports is still reported.
    Off,
    /// Records which ports are used and from where; closes nothing.
    #[default]
    Train,
    /// Drops incoming connections that no exception covers.
    Enforce,
}

impl Mode {
    pub fn parse(s: Option<&str>) -> Mode {
        match s {
            Some("off") => Mode::Off,
            Some("enforce") => Mode::Enforce,
            _ => Mode::Train,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Off => "off",
            Mode::Train => "train",
            Mode::Enforce => "enforce",
        }
    }
}

// ---- The inventory section -------------------------------------------------------------------

/// The port is reachable from other machines.
pub const OPEN: &str = "open";
/// Hardening drops new connections to it.
pub const CLOSED: &str = "closed";

/// One program listening on one port that other machines can address.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Port {
    /// `tcp` or `udp`.
    pub protocol: String,
    /// 0 with `dynamic`: Windows and Linux hand such ports out anew, so their numbers say nothing.
    pub port: u16,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dynamic: bool,
    /// The addresses it listens on; empty = every address of the device.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<String>,
    /// The program's file name, or `system` for the kernel itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The Windows service or systemd unit it belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// [`OPEN`] or [`CLOSED`]; `None`: the device can't tell (its firewall isn't MyDM's).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// The exception that covers it, by name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exception: Option<String>,
}

impl Port {
    /// What makes it the same port on the next report: not its addresses, which follow DHCP.
    pub fn key(&self) -> String {
        format!(
            "{}/{} {}",
            self.protocol,
            if self.dynamic {
                "dynamic".to_string()
            } else {
                self.port.to_string()
            },
            self.service
                .as_deref()
                .or(self.program.as_deref())
                .unwrap_or("?")
        )
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Ports {
    #[serde(default)]
    pub ports: Vec<Port>,
    /// Listeners only the device itself can reach; counted, not listed.
    #[serde(default)]
    pub local_only: u32,
    /// `off`, `train` or `enforce`, as the device carries it out now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// Why ports aren't recorded or closed as `mode` says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    /// Exceptions the device can't carry out, one sentence each. Their ports are closed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// Since when the device has been recording use without a break.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub training_since: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

fn clip(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

impl Ports {
    /// Sorted, one line per [`Port::key`], cut to what the server takes.
    pub fn fit(mut self) -> Ports {
        let mut by: BTreeMap<(String, bool, u16, String), Port> = BTreeMap::new();
        for mut p in std::mem::take(&mut self.ports) {
            p.program = p.program.as_deref().map(|s| clip(s, 200));
            p.path = p.path.as_deref().map(|s| clip(s, MAX_TEXT));
            p.service = p.service.as_deref().map(|s| clip(s, 200));
            if p.dynamic {
                p.port = 0;
                p.addresses.clear();
            }
            p.addresses.sort();
            p.addresses.dedup();
            p.addresses.truncate(20);
            let k = (p.protocol.clone(), p.dynamic, p.port, p.key());
            match by.get_mut(&k) {
                // Every address wins over a list; two lists become one.
                Some(o) if o.addresses.is_empty() || p.addresses.is_empty() => o.addresses.clear(),
                Some(o) => {
                    o.addresses.extend(p.addresses);
                    o.addresses.sort();
                    o.addresses.dedup();
                    o.addresses.truncate(20);
                }
                None => {
                    by.insert(k, p);
                }
            }
        }
        self.warnings.truncate(20);
        for w in &mut self.warnings {
            *w = clip(w, 300);
        }
        self.truncated |= by.len() > MAX_PORTS;
        self.ports = by.into_values().take(MAX_PORTS).collect();
        self
    }
}

/// Checks a section and returns it sorted, without doubles.
pub fn parse(value: &Value) -> Result<Ports, String> {
    if !value.is_object() {
        return Err(format!("section `{SECTION}` must be an object"));
    }
    let p: Ports = serde_json::from_value(value.clone())
        .map_err(|e| format!("section `{SECTION}` is malformed: {e}"))?;
    if p.ports.len() > MAX_PORTS {
        return Err(format!(
            "section `{SECTION}` has more than {MAX_PORTS} ports"
        ));
    }
    for x in &p.ports {
        if !matches!(x.protocol.as_str(), "tcp" | "udp") {
            return Err(format!("section `{SECTION}`: unknown protocol"));
        }
        if x.port == 0 && !x.dynamic {
            return Err(format!("section `{SECTION}`: a port needs its number"));
        }
    }
    Ok(p.fit())
}

/// What the change log compares: a port that appears, goes, is closed or gets an exception.
pub fn items(p: &Ports) -> BTreeMap<String, Value> {
    p.ports
        .iter()
        .map(|x| {
            let mut y = x.clone();
            if !y.addresses.is_empty() {
                // DHCP changes them; that isn't another port.
                y.addresses = vec!["some".into()];
            }
            (x.key(), serde_json::to_value(y).unwrap_or_default())
        })
        .collect()
}

// ---- Exceptions ------------------------------------------------------------------------------

/// One way in: `desktop.port_exceptions@1` `rules[]`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    pub name: String,
    /// `tcp`, `udp` or `ping`.
    pub protocol: String,
    /// `"22"` or `"8000-8100"`; empty = every port of `program` or `service` (Windows), refused
    /// at publish without one of them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<String>,
    /// Only while this program listens there: a file name, or a full path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    /// Only for this Windows service or systemd unit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// Networks that may connect; empty = every address.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote: Vec<String>,
    /// The exception ends by itself, also on a device that is offline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Exceptions {
    #[serde(default)]
    pub rules: Vec<Rule>,
}

pub fn port_range(s: &str) -> Option<(u16, u16)> {
    let (a, b) = s.split_once('-').unwrap_or((s, s));
    let (a, b) = (a.trim().parse().ok()?, b.trim().parse().ok()?);
    (a >= 1 && a <= b).then_some((a, b))
}

/// An address or network, as written into firewall rules.
pub fn network(s: &str) -> Option<(IpAddr, u8)> {
    let (ip, len) = match s.split_once('/') {
        Some((ip, l)) => (ip, Some(l)),
        None => (s, None),
    };
    let ip: IpAddr = ip.trim().parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let len = match len {
        None => max,
        Some(l) => l.trim().parse::<u8>().ok().filter(|l| *l <= max)?,
    };
    Some((ip, len))
}

fn file_name(p: &str) -> &str {
    p.rsplit(['/', '\\']).next().unwrap_or(p)
}

impl Rule {
    pub fn check(&self) -> Result<(), String> {
        let n = &self.name;
        // The name ends up in firewall rules: letters any shell and firewall takes as they are.
        if n.trim().is_empty()
            || n.chars().count() > MAX_NAME
            || !n
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || " ._()-/".contains(c))
        {
            return Err(format!(
                "invalid exception name {n:?}: 1 to {MAX_NAME} letters, digits, spaces and ._()-/"
            ));
        }
        match self.protocol.as_str() {
            "tcp" | "udp" => {}
            "ping" => {
                if !self.ports.is_empty() || self.program.is_some() || self.service.is_some() {
                    return Err(format!("{n}: ping has no ports, program or service"));
                }
            }
            p => return Err(format!("{n}: unknown protocol {p:?}")),
        }
        if self.ports.len() > 50 {
            return Err(format!("{n}: at most 50 ports or ranges"));
        }
        for p in &self.ports {
            port_range(p).ok_or_else(|| format!("{n}: invalid port {p:?}"))?;
        }
        if self.ports.is_empty()
            && self.protocol != "ping"
            && self.program.is_none()
            && self.service.is_none()
        {
            return Err(format!("{n}: name a port, a program or a service"));
        }
        for v in [&self.program, &self.service].into_iter().flatten() {
            if v.trim().is_empty()
                || v.chars().count() > MAX_TEXT
                || v.chars()
                    .any(|c| c.is_control() || "\"'`$*?;|<>".contains(c))
            {
                return Err(format!("{n}: invalid program or service {v:?}"));
            }
        }
        if self.remote.len() > 100 {
            return Err(format!("{n}: at most 100 networks"));
        }
        for r in &self.remote {
            network(r).ok_or_else(|| format!("{n}: invalid network {r:?}"))?;
        }
        Ok(())
    }

    pub fn active(&self, now: DateTime<Utc>) -> bool {
        self.until.is_none_or(|u| u > now)
    }

    /// Whether the exception is for what listens there.
    pub fn covers(&self, p: &Port) -> bool {
        if self.protocol != p.protocol {
            return false;
        }
        let port = if p.dynamic {
            // Only an exception for the program as a whole covers ports without a fixed number.
            self.ports.is_empty()
        } else {
            self.ports.is_empty()
                || self
                    .ports
                    .iter()
                    .filter_map(|r| port_range(r))
                    .any(|(a, b)| (a..=b).contains(&p.port))
        };
        port && self.same_listener(p)
    }

    /// Whether `p`'s program and service are the ones the exception names, if it names any.
    pub fn same_listener(&self, p: &Port) -> bool {
        let program = self.program.as_deref().is_none_or(|want| {
            let have = if want.contains(['/', '\\']) {
                p.path.as_deref()
            } else {
                p.program.as_deref().map(file_name)
            };
            have.is_some_and(|h| h.eq_ignore_ascii_case(want))
        });
        let service = self.service.as_deref().is_none_or(|want| {
            let bare = |s: &str| s.trim_end_matches(".service").to_ascii_lowercase();
            p.service.as_deref().is_some_and(|h| bare(h) == bare(want))
        });
        program && service
    }
}

/// Publish check of a `desktop.port_exceptions@1` value (beside its JSON Schema).
pub fn check(value: &Value) -> Result<(), String> {
    let e: Exceptions = serde_json::from_value(value.clone()).map_err(|e| e.to_string())?;
    if e.rules.len() > MAX_RULES {
        return Err(format!("at most {MAX_RULES} exceptions in one policy"));
    }
    e.rules.iter().try_for_each(Rule::check)
}

/// The id a policy's exceptions are published under.
pub fn own_id(policy_id: uuid::Uuid) -> String {
    format!("policy-{}", policy_id.simple())
}

// ---- What devices saw ------------------------------------------------------------------------

/// Incoming connections to one port on one day: totals of the day so far, so sending a day again
/// never counts twice.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Observation {
    pub day: NaiveDate,
    pub protocol: String,
    /// 0 with `dynamic`, as in [`Port`].
    #[serde(default)]
    pub port: u16,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dynamic: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(default)]
    pub connections: u64,
    /// Dropped by hardening.
    #[serde(default)]
    pub blocked: u64,
    /// Where they came from, as /24 (IPv4) and /64 (IPv6) networks: never a single address.
    #[serde(default)]
    pub networks: Vec<String>,
    pub last_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ObservationBatch {
    #[serde(default)]
    pub items: Vec<Observation>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ObservationAnswer {
    pub accepted: usize,
}

/// The network an address is reported as.
pub fn coarse(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        IpAddr::V6(v) => match v.to_ipv4_mapped() {
            Some(v4) => coarse(IpAddr::V4(v4)),
            None => format!("{}/64", std::net::Ipv6Addr::from(u128::from(v) >> 64 << 64)),
        },
    }
}

/// Whether a reported network is on the inside: private, link-local or unique local.
pub fn is_private(net: &str) -> bool {
    match network(net) {
        Some((IpAddr::V4(v), _)) => v.is_private() || v.is_link_local() || v.is_loopback(),
        Some((IpAddr::V6(v), _)) => {
            v.is_loopback()
                || v.segments()[0] & 0xfe00 == 0xfc00
                || v.segments()[0] & 0xffc0 == 0xfe80
        }
        None => false,
    }
}

// ---- What to look at twice -------------------------------------------------------------------

/// Ports that give someone control of the machine.
const REMOTE_ACCESS: &[u16] = &[22, 23, 3389, 4899, 5800, 5900, 5901, 5938, 5985, 5986, 7070];
/// Ports known for services that should hardly ever face a network: databases and caches without
/// a password, container and Kubernetes control, old file and name services.
const SENSITIVE: &[u16] = &[
    21, 69, 111, 135, 137, 138, 139, 445, 512, 513, 514, 873, 1433, 2049, 2375, 2376, 3306, 5432,
    5984, 6379, 6443, 8009, 9200, 10250, 11211, 27017,
];

/// What an admin should know before making an exception.
pub fn flags(
    port: u16,
    dynamic: bool,
    path: Option<&str>,
    networks: &[String],
) -> Vec<&'static str> {
    let mut out = vec![];
    if !dynamic && REMOTE_ACCESS.contains(&port) {
        out.push("remote_access");
    }
    if !dynamic && SENSITIVE.contains(&port) {
        out.push("sensitive");
    }
    if networks.iter().any(|n| !is_private(n)) {
        out.push("from_internet");
    }
    if path.is_some_and(in_user_folder) {
        out.push("user_folder");
    }
    out
}

/// A folder people can write to: anyone can put another program there.
fn in_user_folder(p: &str) -> bool {
    let p = p.replace('\\', "/").to_ascii_lowercase();
    p.starts_with("/home/")
        || p.starts_with("/tmp/")
        || p.starts_with("/var/tmp/")
        || p.starts_with("/dev/shm/")
        || p.contains(":/users/")
        || p.contains(":/windows/temp/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn port(protocol: &str, port: u16, program: &str) -> Port {
        Port {
            protocol: protocol.into(),
            port,
            program: Some(program.into()),
            path: Some(format!("/usr/sbin/{program}")),
            service: Some(format!("{program}.service")),
            ..Default::default()
        }
    }

    fn rule(v: Value) -> Rule {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn unknown_modes_never_close_anything() {
        assert_eq!(Mode::parse(None), Mode::Train);
        assert_eq!(Mode::parse(Some("lockdown")), Mode::Train);
        assert_eq!(Mode::parse(Some("enforce")), Mode::Enforce);
    }

    #[test]
    fn a_listener_on_two_families_is_one_line() {
        let mut a = port("tcp", 22, "sshd");
        a.addresses = vec!["192.0.2.5".into()];
        let b = port("tcp", 22, "sshd");
        let mut d = port("udp", 50123, "avahi");
        d.dynamic = true;
        let p = Ports {
            ports: vec![a.clone(), b, d.clone(), {
                d.port = 50999;
                d
            }],
            ..Default::default()
        }
        .fit();
        assert_eq!(p.ports.len(), 2);
        assert!(p.ports[0].addresses.is_empty());
        assert_eq!((p.ports[1].port, p.ports[1].dynamic), (0, true));
        // Another address is no other port in the change log.
        let one = |ip: &str| {
            let mut x = a.clone();
            x.addresses = vec![ip.into()];
            items(&Ports {
                ports: vec![x],
                ..Default::default()
            })
        };
        assert_eq!(one("192.0.2.5"), one("192.0.2.77"));
    }

    #[test]
    fn refuses_sections_that_make_no_sense() {
        assert!(parse(&json!([])).is_err());
        assert!(parse(&json!({"ports": [{"protocol": "sctp", "port": 1}]})).is_err());
        assert!(parse(&json!({"ports": [{"protocol": "tcp", "port": 0}]})).is_err());
        let p =
            parse(&json!({"ports": [{"protocol": "tcp", "port": 80, "new_field": 1}], "later": 2}));
        assert_eq!(p.unwrap().ports.len(), 1);
    }

    #[test]
    fn an_exception_covers_its_port_program_and_nothing_else() {
        let ssh =
            rule(json!({"name": "SSH", "protocol": "tcp", "ports": ["22"], "program": "sshd"}));
        assert!(ssh.covers(&port("tcp", 22, "sshd")));
        assert!(!ssh.covers(&port("udp", 22, "sshd")));
        assert!(!ssh.covers(&port("tcp", 2222, "sshd")));
        assert!(!ssh.covers(&port("tcp", 22, "nc")));
        let unit =
            rule(json!({"name": "SSH", "protocol": "tcp", "ports": ["20-30"], "service": "sshd"}));
        assert!(unit.covers(&port("tcp", 22, "sshd")));
        let path =
            rule(json!({"name": "x", "protocol": "tcp", "ports": ["22"], "program": "/opt/sshd"}));
        assert!(!path.covers(&port("tcp", 22, "sshd")));
        // A number says nothing about a port that is handed out anew.
        let mut dynamic = port("tcp", 0, "rpc");
        dynamic.dynamic = true;
        assert!(
            !rule(json!({"name": "x", "protocol": "tcp", "ports": ["1-65535"]})).covers(&dynamic)
        );
        assert!(rule(json!({"name": "x", "protocol": "tcp", "program": "rpc"})).covers(&dynamic));
    }

    #[test]
    fn checks_what_goes_into_firewall_rules() {
        let ok = json!({"rules": [
            {"name": "SSH from admins", "protocol": "tcp", "ports": ["22", "8000-8100"], "remote": ["10.0.0.0/8", "fd00::/8", "192.0.2.4"]},
            {"name": "Ping", "protocol": "ping"},
            {"name": "Printer", "protocol": "udp", "program": "C:\\Program Files (x86)\\P\\p.exe"}]});
        check(&ok).unwrap();
        for bad in [
            json!({"name": "a'; rm", "protocol": "tcp", "ports": ["1"]}),
            json!({"name": "x", "protocol": "icmp"}),
            json!({"name": "x", "protocol": "ping", "ports": ["1"]}),
            json!({"name": "x", "protocol": "tcp"}),
            json!({"name": "x", "protocol": "tcp", "ports": ["0"]}),
            json!({"name": "x", "protocol": "tcp", "ports": ["9-1"]}),
            json!({"name": "x", "protocol": "tcp", "ports": ["1"], "remote": ["10.0.0.0/33"]}),
            json!({"name": "x", "protocol": "tcp", "program": "a\" b"}),
        ] {
            assert!(check(&json!({"rules": [bad]})).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_exception_ends_by_itself() {
        let now = Utc::now();
        let mut r = rule(json!({"name": "x", "protocol": "tcp", "ports": ["1"]}));
        assert!(r.active(now));
        r.until = Some(now);
        assert!(!r.active(now));
    }

    #[test]
    fn reports_networks_not_addresses() {
        assert_eq!(coarse("192.0.2.77".parse().unwrap()), "192.0.2.0/24");
        assert_eq!(coarse("::ffff:192.0.2.77".parse().unwrap()), "192.0.2.0/24");
        assert_eq!(
            coarse("2001:db8:1:2:3::4".parse().unwrap()),
            "2001:db8:1:2::/64"
        );
        assert!(is_private("10.1.2.0/24") && is_private("fd00::/64") && !is_private("8.8.8.0/24"));
    }

    #[test]
    fn points_out_what_needs_a_second_look() {
        let f = |p, path, n: &[&str]| {
            flags(
                p,
                false,
                path,
                &n.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            )
        };
        assert_eq!(
            f(22, Some("/usr/sbin/sshd"), &["10.0.0.0/24"]),
            ["remote_access"]
        );
        assert_eq!(
            f(6379, None, &["8.8.8.0/24"]),
            ["sensitive", "from_internet"]
        );
        assert_eq!(
            f(8123, Some(r"C:\Users\ana\AppData\Local\x.exe"), &[]),
            ["user_folder"]
        );
        assert!(f(8123, Some("/usr/bin/x"), &[]).is_empty());
    }
}
