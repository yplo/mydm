// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Listening ports against the real kernel (docs/design/listening-ports.md): a device, its
//! network and a container as three network namespaces, with real connections between them.
//! Needs root, `ip` and `nft`; run by hand:
//! `sudo -E cargo test -p mdm-agent --test ports_netns -- --ignored`
#![cfg(target_os = "linux")]

use mdm_agent::ports::linux::{counts, ruleset, TABLE};
use mdm_agent::ports::Resolved;
use mdm_core::ports::Mode;
use std::collections::BTreeSet;
use std::io::Write;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::process::{Command, Stdio};
use std::time::Duration;

const CLONE_NEWNET: i32 = 0x4000_0000;
extern "C" {
    fn setns(fd: i32, kind: i32) -> i32;
}

fn sh(cmd: &str) {
    let o = Command::new("sh").args(["-ec", cmd]).output().unwrap();
    assert!(
        o.status.success(),
        "{cmd}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
}

/// Runs `f` in a network namespace, on a thread of its own.
fn inside<T: Send + 'static>(ns: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    let ns = std::fs::File::open(format!("/run/netns/{ns}")).unwrap();
    std::thread::spawn(move || {
        // SAFETY: plain system call on a descriptor that stays open for it.
        assert_eq!(unsafe { setns(ns.as_raw_fd(), CLONE_NEWNET) }, 0);
        f()
    })
    .join()
    .unwrap()
}

fn listen(ns: &str, addr: &'static str) -> TcpListener {
    inside(ns, move || TcpListener::bind(addr).unwrap())
}

fn reaches(ns: &str, addr: &str) -> bool {
    let a: SocketAddr = addr.parse().unwrap();
    inside(ns, move || {
        TcpStream::connect_timeout(&a, Duration::from_millis(700)).is_ok()
    })
}

fn nft(input: &str) {
    let mut c = Command::new("ip")
        .args(["netns", "exec", "pdev", "nft", "-f", "-"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    let o = c.wait_with_output().unwrap();
    assert!(
        o.status.success(),
        "{}\n{input}",
        String::from_utf8_lossy(&o.stderr)
    );
}

fn counted(set: &str, blocked: bool) -> Vec<(u16, String, u64)> {
    let o = Command::new("ip")
        .args([
            "netns", "exec", "pdev", "nft", "-nj", "list", "set", "inet", TABLE, set,
        ])
        .output()
        .unwrap();
    let mut v: Vec<_> = counts(&String::from_utf8_lossy(&o.stdout), blocked)
        .into_iter()
        .map(|s| (s.port, s.from.to_string(), s.count))
        .collect();
    v.sort();
    v
}

struct Lab;
impl Drop for Lab {
    fn drop(&mut self) {
        for n in ["pdev", "plan", "pcon"] {
            let _ = Command::new("ip").args(["netns", "del", n]).status();
        }
    }
}

fn open(name: &str, port: u16, remote: &[&str]) -> Resolved {
    Resolved {
        name: name.into(),
        protocol: "tcp".into(),
        ports: vec![(port, port)],
        remote: remote.iter().map(|s| s.to_string()).collect(),
        program: None,
        service: None,
    }
}

#[test]
#[ignore = "needs root, ip and nft"]
fn closing_ports_keeps_exceptions_and_the_way_out() {
    let _lab = Lab;
    sh(
        "for n in pdev plan pcon; do ip netns add $n; ip -n $n link set lo up; done
        ip link add eth0 netns pdev type veth peer name eth0 netns plan
        ip link add docker0 netns pdev type veth peer name eth0 netns pcon
        ip -n pdev addr add 192.0.2.7/24 dev eth0; ip -n plan addr add 192.0.2.8/24 dev eth0
        ip -n pdev addr add 172.17.0.1/24 dev docker0; ip -n pcon addr add 172.17.0.2/24 dev eth0
        for n in pdev plan pcon; do ip -n $n link set eth0 up; done; ip -n pdev link set docker0 up
        ip -n pcon route add default via 172.17.0.1
        ip netns exec pdev sysctl -qw net.ipv4.ip_forward=1",
    );
    // A kernel without IPv6 proves the IPv4 half only, and says so.
    let v6 = std::path::Path::new("/proc/sys/net/ipv6").exists();
    if v6 {
        sh("ip -n pdev addr add 2001:db8::7/64 dev eth0 nodad; ip -n plan addr add 2001:db8::8/64 dev eth0 nodad");
    } else {
        eprintln!("no IPv6 in this kernel: only IPv4 is tested");
    }
    nft(
        "table ip nat { chain pre { type nat hook prerouting priority dstnat; policy accept
        iifname \"eth0\" tcp dport 8080 dnat to 172.17.0.2:80
        iifname \"eth0\" tcp dport 8081 dnat to 172.17.0.2:80
        }\n}\n",
    );
    let any: [&str; 3] = if v6 {
        ["[::]:22", "[::]:5432", "[::]:443"]
    } else {
        ["0.0.0.0:22", "0.0.0.0:5432", "0.0.0.0:443"]
    };
    let usable = |a: &&&str| v6 || !a.starts_with('[');
    let _held = [
        listen("pdev", any[0]),
        listen("pdev", any[1]),
        listen("pdev", any[2]),
        listen("pcon", "0.0.0.0:80"),
        listen("plan", "0.0.0.0:8443"),
    ];
    let ports: BTreeSet<(String, u16)> = [22, 443, 5432]
        .iter()
        .map(|p| ("tcp".to_string(), *p))
        .collect();

    // Training: everything works as before, and each use is counted once with its network.
    nft(&ruleset(Mode::Train, &ports, &[], false));
    for a in [
        "192.0.2.7:22",
        "192.0.2.7:5432",
        "192.0.2.7:5432",
        "192.0.2.7:8080",
        "[2001:db8::7]:22",
    ]
    .iter()
    .filter(usable)
    {
        assert!(reaches("plan", a), "{a} while training");
    }
    assert!(!reaches("plan", "192.0.2.7:9999"), "nothing listens there");
    assert!(reaches("pdev", "127.0.0.1:5432"));
    let net = || "192.0.2.0".to_string();
    assert_eq!(
        counted("seen4", false),
        [(22, net(), 1), (5432, net(), 2), (8080, net(), 1)]
    );
    if v6 {
        assert_eq!(counted("seen6", false), [(22, "2001:db8::".into(), 1)]);
    }

    // Closed: only the exceptions, only from their networks; the way out stays open.
    let rules = [
        open("ssh", 22, &["192.0.2.0/24"]),
        open("web", 443, &[]),
        open("container", 8080, &["192.0.2.0/25"]),
    ];
    nft(&ruleset(Mode::Enforce, &ports, &rules, false));
    for a in [
        "192.0.2.7:22",
        "192.0.2.7:443",
        "[2001:db8::7]:443",
        "192.0.2.7:8080",
    ]
    .iter()
    .filter(usable)
    {
        assert!(reaches("plan", a), "{a} has an exception");
    }
    for a in [
        "192.0.2.7:5432",
        "192.0.2.7:8081",
        "[2001:db8::7]:22",
        "[2001:db8::7]:5432",
    ]
    .iter()
    .filter(usable)
    {
        assert!(!reaches("plan", a), "{a} has none");
    }
    assert!(
        reaches("pdev", "192.0.2.8:8443"),
        "the device reaches its server"
    );
    assert!(reaches("pdev", "127.0.0.1:5432"), "and itself");
    let ping = |ns: &str, to: &str| {
        Command::new("ip")
            .args(["netns", "exec", ns, "ping", "-c1", "-W1", to])
            .output()
            .is_ok_and(|o| o.status.success())
    };
    assert!(!ping("plan", "192.0.2.7"));
    let shut: Vec<u16> = counted("closed4", true).iter().map(|c| c.0).collect();
    assert_eq!(shut, [5432, 8081]);
    let used: Vec<u16> = counted("seen4", false).iter().map(|c| c.0).collect();
    assert_eq!(used, [22, 443, 8080]);

    // Kubernetes looks after its published ports itself.
    nft(&ruleset(Mode::Enforce, &ports, &rules, true));
    assert!(reaches("plan", "192.0.2.7:8081"));
    assert!(!reaches("plan", "192.0.2.7:5432"));

    // Opened again.
    nft(&format!("delete table inet {TABLE}"));
    assert!(reaches("plan", "192.0.2.7:5432"));
}
