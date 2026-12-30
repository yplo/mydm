// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Listening ports on Linux: who listens (`/proc`), and one nftables table, `inet mydm_ports`,
//! that counts new incoming connections and, in `enforce`, drops the ones no exception covers.
//!
//! - It hooks after other firewalls (`filter + 20`), so what they drop is never counted as used,
//!   and it only ever adds drops: a port another firewall closes stays closed.
//! - Outgoing traffic and answers to it aren't touched, so the device always reaches MyDM.
//! - Only TCP, UDP, SCTP and ping are closed. ICMP errors, IPv6 neighbour discovery, DHCP answers
//!   and other protocols (VPN tunnels, routing) pass.
//! - Ports of containers go through the forward chain. Kubernetes manages those itself, so they
//!   are counted there and never dropped.

use super::{Listener, Resolved, Seen};
use mdm_core::ports::{network, Mode};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

pub const TABLE: &str = "mydm_ports";
/// Networks containers and local VMs sit on: their own traffic isn't "from outside".
const BRIDGES: &[&str] = &[
    "docker", "br-", "podman", "cni", "veth", "virbr", "lxcbr", "lxdbr", "incusbr",
];

// ---- Who listens ----------------------------------------------------------------------------

fn hex_addr(s: &str) -> Option<IpAddr> {
    // The kernel prints each 32-bit word in the machine's byte order.
    let word = |h: &str| u32::from_str_radix(h, 16).ok().map(u32::to_ne_bytes);
    match s.len() {
        8 => Some(Ipv4Addr::from(word(s)?).into()),
        32 => {
            let mut b = [0u8; 16];
            for i in 0..4 {
                b[i * 4..i * 4 + 4].copy_from_slice(&word(s.get(i * 8..i * 8 + 8)?)?);
            }
            let v6 = Ipv6Addr::from(b);
            Some(v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4))
        }
        _ => None,
    }
}

/// `(address, port, inode)` of the listening sockets in one of `/proc/net/{tcp,tcp6,udp,udp6}`.
pub fn sockets(text: &str, tcp: bool) -> Vec<(IpAddr, u16, u64)> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let (local, remote, state) = (f.get(1)?, f.get(2)?, f.get(3)?);
            // TCP LISTEN, or a UDP socket that isn't bound to one partner.
            if *state != if tcp { "0A" } else { "07" } || !remote.ends_with(":0000") {
                return None;
            }
            let (a, p) = local.split_once(':')?;
            Some((
                hex_addr(a)?,
                u16::from_str_radix(p, 16).ok()?,
                f.get(9)?.parse().ok()?,
            ))
        })
        .collect()
}

/// The system service of a process, from `/proc/<pid>/cgroup`; `None` for people's own programs.
pub fn unit(cgroup: &str) -> Option<String> {
    cgroup.lines().find_map(|l| {
        let path = l.splitn(3, ':').nth(2)?;
        let rest = path.trim_start_matches('/').strip_prefix("system.slice/")?;
        rest.split('/')
            .find(|s| s.ends_with(".service"))
            .map(|s| s.replace("\\x2d", "-"))
    })
}

struct Owner {
    pid: u32,
    path: Option<String>,
    program: Option<String>,
    service: Option<String>,
}

/// The process that holds each socket. systemd holds the sockets of services it starts on demand:
/// the service itself wins once it runs.
fn owners(proc: &Path, wanted: &BTreeSet<u64>) -> BTreeMap<u64, u32> {
    let mut out: BTreeMap<u64, u32> = BTreeMap::new();
    for e in fs::read_dir(proc).into_iter().flatten().flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        for fd in fs::read_dir(e.path().join("fd"))
            .into_iter()
            .flatten()
            .flatten()
        {
            let Ok(to) = fs::read_link(fd.path()) else {
                continue;
            };
            let Some(inode) = to
                .to_str()
                .and_then(|s| s.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok())
            else {
                continue;
            };
            if wanted.contains(&inode) {
                let have = out.entry(inode).or_insert(pid);
                if *have == 1 || (pid != 1 && pid < *have) {
                    *have = pid;
                }
            }
        }
    }
    out
}

fn owner(proc: &Path, pid: u32) -> Owner {
    let dir = proc.join(pid.to_string());
    let path = fs::read_link(dir.join("exe")).ok().map(|p| {
        let p = p.to_string_lossy().into_owned();
        p.strip_suffix(" (deleted)").unwrap_or(&p).to_string()
    });
    let program = path
        .as_deref()
        .and_then(|p| p.rsplit('/').next())
        .map(str::to_string)
        .or_else(|| {
            fs::read_to_string(dir.join("comm"))
                .ok()
                .map(|s| s.trim().to_string())
        });
    let service = fs::read_to_string(dir.join("cgroup"))
        .ok()
        .and_then(|c| unit(&c));
    Owner {
        pid,
        path,
        program,
        service,
    }
}

/// `systemctl list-sockets --all --no-legend --plain`: port to the service systemd starts for it.
pub fn activated(text: &str) -> BTreeMap<u16, String> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let port = f.first()?.rsplit_once(':')?.1.parse().ok()?;
            Some((
                port,
                f.iter()
                    .rev()
                    .find(|s| s.ends_with(".service"))?
                    .to_string(),
            ))
        })
        .collect()
}

/// Every TCP and UDP listener below `root` (`/`), the loopback ones too.
pub fn listeners(root: &Path, activated: &BTreeMap<u16, String>) -> Result<Vec<Listener>, String> {
    let proc = root.join("proc");
    let mut found = vec![];
    for (file, tcp) in [
        ("tcp", true),
        ("tcp6", true),
        ("udp", false),
        ("udp6", false),
    ] {
        match fs::read_to_string(proc.join("net").join(file)) {
            Ok(t) => found.extend(sockets(&t, tcp).into_iter().map(|s| (tcp, s))),
            // No IPv6 in this kernel.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && file.ends_with('6') => {}
            Err(e) => return Err(format!("reading the list of ports: {e}")),
        }
    }
    let inodes: BTreeSet<u64> = found.iter().map(|(_, s)| s.2).filter(|i| *i > 0).collect();
    let pids = owners(&proc, &inodes);
    let mut known: BTreeMap<u32, Owner> = BTreeMap::new();
    for pid in pids.values() {
        known.entry(*pid).or_insert_with(|| owner(&proc, *pid));
    }
    let range = fs::read_to_string(proc.join("sys/net/ipv4/ip_local_port_range"))
        .ok()
        .and_then(|s| {
            let mut n = s.split_whitespace().filter_map(|x| x.parse::<u16>().ok());
            Some((n.next()?, n.next()?))
        })
        .unwrap_or((32768, 60999));
    Ok(found
        .into_iter()
        .filter(|(_, (_, port, _))| *port > 0)
        .map(|(tcp, (address, port, inode))| {
            let o = pids.get(&inode).and_then(|p| known.get(p));
            let waiting = o.filter(|o| o.pid == 1).and_then(|_| activated.get(&port));
            Listener {
                protocol: if tcp { "tcp" } else { "udp" }.into(),
                address,
                port,
                pid: o.map_or(0, |o| o.pid),
                // No process holds it: the kernel itself (NFS, WireGuard).
                program: o.map_or(Some("system".into()), |o| match waiting {
                    Some(s) => Some(s.trim_end_matches(".service").to_string()),
                    None => o.program.clone(),
                }),
                path: o.filter(|_| waiting.is_none()).and_then(|o| o.path.clone()),
                service: waiting
                    .cloned()
                    .or_else(|| o.and_then(|o| o.service.clone())),
                dynamic: (range.0..=range.1).contains(&port),
            }
        })
        .collect())
}

/// Kubernetes runs its own rules for published ports.
pub fn kubernetes(root: &Path) -> bool {
    [
        "var/lib/kubelet/config.yaml",
        "etc/rancher/k3s",
        "var/lib/rancher/k3s/agent",
    ]
    .iter()
    .any(|p| root.join(p).exists())
}

// ---- The table --------------------------------------------------------------------------------

fn spans(r: &[(u16, u16)]) -> String {
    r.iter()
        .map(|(a, b)| {
            if a == b {
                a.to_string()
            } else {
                format!("{a}-{b}")
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Address part of a rule, once per family; empty = every address. Networks are written from
/// their first address, as nftables wants them.
fn sources(remote: &[String]) -> Vec<String> {
    if remote.is_empty() {
        return vec![String::new()];
    }
    let mut v4 = vec![];
    let mut v6 = vec![];
    for (ip, len) in remote.iter().filter_map(|r| network(r)) {
        match ip {
            IpAddr::V4(a) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
                v4.push(format!("{}/{len}", Ipv4Addr::from(u32::from(a) & mask)));
            }
            IpAddr::V6(a) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
                v6.push(format!("{}/{len}", Ipv6Addr::from(u128::from(a) & mask)));
            }
        }
    }
    // One network inside another is an error in a plain set; a line of its own never is.
    v4.into_iter()
        .map(|n| format!("ip saddr {n} "))
        .chain(v6.into_iter().map(|n| format!("ip6 saddr {n} ")))
        .collect()
}

const NEVER_CLOSED: &str = "    icmp type { destination-unreachable, time-exceeded, parameter-problem } accept
    icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, mld-listener-query, mld-listener-report, mld-listener-done, mld2-listener-report, nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, nd-redirect } accept
    udp sport 67 udp dport 68 accept comment \"DHCP\"
    udp sport 547 udp dport 546 accept comment \"DHCPv6\"
";

/// The whole table. `ports`: what listens for others now, the only ports whose use is counted, so
/// a port scan can't fill the sets.
pub fn ruleset(
    mode: Mode,
    ports: &BTreeSet<(String, u16)>,
    open: &[Resolved],
    kubernetes: bool,
) -> String {
    let mut s = format!(
        "# Managed by the MyDM agent (listening ports)\ntable inet {TABLE}\ndelete table inet {TABLE}\ntable inet {TABLE} {{\n"
    );
    for set in ["seen", "closed"] {
        for (v, t) in [("4", "ipv4_addr"), ("6", "ipv6_addr")] {
            s += &format!(
                "  set {set}{v} {{ type inet_proto . inet_service . {t}; size 16384; flags dynamic; }}\n"
            );
        }
    }
    let list: Vec<String> = ports.iter().map(|(p, n)| format!("{p} . {n}")).collect();
    s += "  set listening { type inet_proto . inet_service;";
    if !list.is_empty() {
        s += &format!(" elements = {{ {} }};", list.join(", "));
    }
    s += " }\n";
    let count = |set: &str, port: &str| {
        format!(
            "    {port}meta nfproto ipv4 update @{set}4 {{ meta l4proto . th dport . ip saddr & 255.255.255.0 counter }}\n    {port}meta nfproto ipv6 update @{set}6 {{ meta l4proto . th dport . ip6 saddr & ffff:ffff:ffff:ffff:: counter }}\n"
        )
    };
    let known = "meta l4proto { tcp, udp } meta l4proto . th dport @listening ";
    s += "  chain input {\n    type filter hook input priority filter + 20; policy accept;\n    iif \"lo\" accept\n    ct state established,related accept\n";
    if mode == Mode::Enforce {
        s += NEVER_CLOSED;
        for r in open {
            for from in sources(&r.remote) {
                let what = match r.protocol.as_str() {
                    "ping" => "meta l4proto { icmp, ipv6-icmp } ".to_string(),
                    p => format!("{p} dport {{ {} }} ", spans(&r.ports)),
                };
                if r.protocol != "ping" {
                    if r.ports.is_empty() {
                        continue;
                    }
                    s += &count("seen", &format!("{from}{what}"));
                }
                s += &format!("    {from}{what}accept comment \"{}\"\n", r.name);
            }
        }
        s += &count("closed", known);
        s += "    meta l4proto { tcp, udp, sctp, dccp, icmp, ipv6-icmp } drop\n";
    } else {
        s += &count("seen", known);
    }
    s += "  }\n";
    // Published ports of containers: `ct original` holds the port the sender asked for.
    s += "  chain forward {\n    type filter hook forward priority filter + 20; policy accept;\n    ct state established,related accept\n    ct status dnat jump published\n  }\n  chain published {\n";
    for b in BRIDGES {
        s += &format!("    iifname \"{b}*\" accept\n");
    }
    let fcount = |set: &str| {
        format!(
            "    meta l4proto {{ tcp, udp }} meta nfproto ipv4 update @{set}4 {{ meta l4proto . ct original proto-dst . ip saddr & 255.255.255.0 counter }}\n    meta l4proto {{ tcp, udp }} meta nfproto ipv6 update @{set}6 {{ meta l4proto . ct original proto-dst . ip6 saddr & ffff:ffff:ffff:ffff:: counter }}\n"
        )
    };
    if mode == Mode::Enforce && !kubernetes {
        for r in open
            .iter()
            .filter(|r| r.protocol != "ping" && !r.ports.is_empty())
        {
            for from in sources(&r.remote) {
                s += &format!(
                    "    {from}meta l4proto {} ct original proto-dst {{ {} }} goto counted\n",
                    r.protocol,
                    spans(&r.ports)
                );
            }
        }
        s += &fcount("closed");
        s += "    drop\n  }\n  chain counted {\n";
    }
    s += &fcount("seen");
    s += "    accept\n  }\n}\n";
    s
}

/// `nft -j list set` of one of the counting sets.
pub fn counts(json: &str, blocked: bool) -> Vec<Seen> {
    let v: serde_json::Value = serde_json::from_str(json).unwrap_or_default();
    v["nftables"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|x| x["set"]["elem"].as_array())
        .flatten()
        .filter_map(|e| {
            let e = &e["elem"];
            let c = e["val"]["concat"].as_array()?;
            let n = e["counter"]["packets"].as_u64().filter(|n| *n > 0)?;
            // A port nftables knows by name stays a number with -n; a protocol may be either.
            let protocol = match &c.first()? {
                p if p.as_str() == Some("tcp") || p.as_u64() == Some(6) => "tcp",
                p if p.as_str() == Some("udp") || p.as_u64() == Some(17) => "udp",
                _ => return None,
            };
            Some(Seen {
                protocol: protocol.into(),
                port: u16::try_from(c.get(1)?.as_u64()?).ok()?,
                from: c.get(2)?.as_str()?.parse().ok()?,
                count: n,
                blocked,
            })
        })
        .collect()
}
