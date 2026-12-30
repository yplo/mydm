// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
use super::*;
use crate::sys::FakeSys;
use mdm_core::policy::{MergedSetting, Setting};
use serde_json::json;

fn listener(
    protocol: &str,
    address: &str,
    port: u16,
    program: &str,
    service: Option<&str>,
) -> Listener {
    Listener {
        protocol: protocol.into(),
        address: address.parse().unwrap(),
        port,
        pid: u32::from(port),
        program: Some(program.into()),
        path: Some(format!("/usr/sbin/{program}")),
        service: service.map(Into::into),
        dynamic: port >= 32768,
    }
}

fn policy(settings: &[(&str, Value)]) -> MergedPolicy {
    MergedPolicy {
        settings: settings
            .iter()
            .map(|(t, v)| MergedSetting {
                setting: Setting {
                    setting_type: t.to_string(),
                    id: "default".into(),
                    value: v.clone(),
                    platforms: Default::default(),
                    scope: Default::default(),
                },
                policy_id: uuid::Uuid::nil(),
                policy_version: 1,
                priority: 0,
            })
            .collect(),
        overridden: vec![],
    }
}

fn enforce(rules: Value) -> MergedPolicy {
    policy(&[
        ("mdm.agent_config@1", json!({"port_hardening": "enforce"})),
        ("desktop.port_exceptions@1", json!({"rules": rules})),
    ])
}

fn here() -> Vec<Listener> {
    vec![
        listener("tcp", "0.0.0.0", 22, "sshd", Some("ssh.service")),
        listener("tcp", "::", 5432, "postgres", Some("postgresql.service")),
        listener("tcp", "127.0.0.1", 631, "cupsd", Some("cups.service")),
        listener("udp", "192.0.2.7", 41000, "avahi", None),
        listener("udp", "0.0.0.0", 68, "dhclient", None),
    ]
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("mydm-ports-{name}-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn takes(dir: &Path) {
    save(
        dir,
        &Book {
            server_takes: true,
            ..Default::default()
        },
    )
    .unwrap();
}

#[test]
fn only_an_explicit_enforce_closes_ports() {
    assert_eq!(mode(&policy(&[])), Mode::Train);
    for v in [
        json!({}),
        json!({"port_hardening": "later"}),
        json!({"port_hardening": 1}),
    ] {
        assert_eq!(mode(&policy(&[("mdm.agent_config@1", v)])), Mode::Train);
    }
    let d = dir("train");
    takes(&d);
    let sys = FakeSys::new(Platform::Linux);
    assert!(round_linux(&d, &sys, &policy(&[]), &here(), false, Utc::now()).is_empty());
    let rules = load(&d).rules.unwrap();
    assert!(!rules.contains(" drop"), "{rules}");
    let s = load(&d).section.unwrap();
    assert_eq!((s.mode.as_deref(), s.local_only), (Some("train"), 1));
    assert!(
        s.ports.iter().all(|p| p.state.is_none()),
        "nothing is closed, so nothing is claimed"
    );
    assert!(s.training_since.is_some());
}

#[test]
fn an_older_server_gets_no_rules_and_no_recording() {
    let d = dir("old");
    let sys = FakeSys::new(Platform::Linux);
    round_linux(&d, &sys, &policy(&[]), &here(), false, Utc::now());
    assert!(!sys
        .commands
        .lock()
        .unwrap()
        .iter()
        .any(|c| c.contains("-f")));
    let s = load(&d).section.unwrap();
    assert_eq!(s.training_since, None);
    assert_eq!(s.ports.len(), 4, "the ports are listed all the same");
}

#[test]
fn enforce_opens_only_exceptions_and_says_what_is_closed() {
    let d = dir("enforce");
    let sys = FakeSys::new(Platform::Linux);
    let m = enforce(json!([
        {"name": "ssh", "protocol": "tcp", "ports": ["22"], "service": "ssh", "remote": ["192.0.2.9/24", "2001:db8::5/64"]},
        {"name": "old", "protocol": "tcp", "ports": ["5432"], "until": "2020-01-01T00:00:00Z"},
        {"name": "bad", "protocol": "tcp"}]));
    let p = round_linux(&d, &sys, &m, &here(), false, Utc::now());
    assert_eq!(
        p.len(),
        1,
        "a rule for everything is refused and named: {p:?}"
    );
    let rules = load(&d).rules.unwrap();
    assert!(
        rules.contains("ip saddr 192.0.2.0/24 tcp dport { 22 } accept comment \"ssh\""),
        "{rules}"
    );
    assert!(rules.contains("ip6 saddr 2001:db8::/64 tcp dport { 22 } accept"));
    assert!(!rules.contains("dport { 5432 }"), "it ran out");
    assert!(rules.contains("icmp, ipv6-icmp } drop"));
    let s = load(&d).section.unwrap();
    let of = |port: u16| s.ports.iter().find(|p| p.port == port).unwrap();
    assert_eq!(
        (of(22).state.as_deref(), of(22).exception.as_deref()),
        (Some("open"), Some("ssh"))
    );
    assert_eq!(of(5432).state.as_deref(), Some("closed"));
    assert_eq!(
        of(68).state.as_deref(),
        Some("open"),
        "DHCP answers always pass"
    );
    // Turned off again: the table goes.
    round_linux(
        &d,
        &sys,
        &policy(&[("mdm.agent_config@1", json!({"port_hardening": "off"}))]),
        &here(),
        false,
        Utc::now(),
    );
    assert!(sys
        .commands
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .contains("delete table inet mydm_ports"));
}

#[test]
fn without_nftables_the_device_says_so_and_claims_nothing() {
    let d = dir("nonft");
    let sys = FakeSys::new(Platform::Linux);
    sys.answer("nft -f", 1, "nft: not found");
    let p = round_linux(&d, &sys, &enforce(json!([])), &here(), false, Utc::now());
    assert_eq!(p.len(), 1);
    let s = load(&d).section.unwrap();
    assert!(s.problem.is_some() && s.ports.iter().all(|p| p.state.is_none()));
}

#[test]
fn a_named_exception_stays_shut_for_another_program() {
    let rule = |v: Value| vec![serde_json::from_value::<Rule>(v).unwrap()];
    let ssh =
        rule(json!({"name": "ssh", "protocol": "tcp", "ports": ["22"], "service": "ssh.service"}));
    assert_eq!(resolve(&ssh, &here(), false)[0].ports, [(22, 22)]);
    assert_eq!(
        resolve(&ssh, &[], false)[0].ports,
        [(22, 22)],
        "about to start again"
    );
    let other = [listener("tcp", "0.0.0.0", 22, "nc", None)];
    assert!(resolve(&ssh, &other, false)[0].ports.is_empty());
    let range =
        rule(json!({"name": "r", "protocol": "tcp", "ports": ["20-6000"], "program": "postgres"}));
    assert_eq!(resolve(&range, &here(), false)[0].ports, [(5432, 5432)]);
    let whole = rule(json!({"name": "a", "protocol": "udp", "program": "avahi"}));
    assert_eq!(resolve(&whole, &here(), false)[0].ports, [(41000, 41000)]);
    // On Windows the firewall checks the program itself: by its path.
    let w = resolve(&whole, &here(), true);
    assert_eq!(
        (w[0].program.as_deref(), w[0].ports.len()),
        (Some("/usr/sbin/avahi"), 0)
    );
}

#[test]
fn firewall_allow_rules_are_exceptions() {
    let m = policy(&[(
        "desktop.firewall@1",
        json!({"default_inbound": "block", "rules": [
        {"name": "web", "direction": "in", "action": "allow", "protocol": "tcp", "ports": ["443"]},
        {"name": "admins", "direction": "in", "action": "allow", "protocol": "any", "remote": ["10.0.0.0/8"]},
        {"name": "no", "direction": "in", "action": "block", "protocol": "tcp", "ports": ["23"]}]}),
    )]);
    let (r, p) = exceptions(&m, Utc::now());
    assert!(p.is_empty());
    let names: Vec<_> = r
        .iter()
        .map(|r| (r.name.as_str(), r.protocol.as_str()))
        .collect();
    assert_eq!(
        names,
        [
            ("web", "tcp"),
            ("admins", "tcp"),
            ("admins", "udp"),
            ("admins", "ping")
        ]
    );
}

#[test]
fn counted_connections_add_up_by_day_and_never_twice() {
    let mut b = Book::default();
    let now = Utc::now();
    let seen = |port, n, blocked| Seen {
        protocol: "tcp".into(),
        port,
        from: "192.0.2.77".parse().unwrap(),
        count: n,
        blocked,
    };
    b.add(&[seen(22, 3, false)], &here(), now);
    b.add(
        &[seen(22, 2, false), seen(22, 1, true), seen(8080, 1, false)],
        &here(),
        now,
    );
    let ssh = b.totals.values().find(|o| o.port == 22).unwrap();
    assert_eq!((ssh.connections, ssh.blocked), (5, 1));
    assert_eq!(ssh.networks, ["192.0.2.0/24"], "never a single address");
    let c = b.totals.values().find(|o| o.port == 8080).unwrap();
    assert_eq!(c.program.as_deref(), Some("container"));
}

#[test]
fn a_port_taken_again_by_the_same_program_is_a_fixed_one() {
    let mut b = Book::default();
    let mut l = listener("tcp", "0.0.0.0", 47000, "agentd", None);
    b.note_range(std::slice::from_ref(&l));
    assert!(b.is_dynamic(&l));
    b.note_range(&[]);
    l.pid += 1;
    b.note_range(std::slice::from_ref(&l));
    assert!(!b.is_dynamic(&l));
}

#[test]
fn a_long_break_starts_the_training_again() {
    let mut b = Book {
        rules: Some("x".into()),
        ..Default::default()
    };
    let t = Utc::now();
    finish(&mut b, Mode::Train, None, t);
    finish(&mut b, Mode::Train, None, t + Duration::hours(30));
    assert_eq!(b.training_since, Some(t));
    finish(&mut b, Mode::Train, None, t + Duration::days(9));
    assert_eq!(b.training_since, Some(t + Duration::days(9)));
}

#[test]
fn reads_proc_and_finds_the_program_behind_a_socket() {
    let text = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 11 1 0 100
   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12 1 0 100
   2: 070002C0:0016 090002C0:D431 01 00000000:00000000 00:00000000 00000000     0        0 13 1 0 100\n";
    let got = linux::sockets(text, true);
    assert_eq!(got.len(), 2, "a connection isn't a listener");
    if cfg!(target_endian = "little") {
        assert_eq!(got[0], ("127.0.0.1".parse().unwrap(), 8080, 11));
    }
    assert_eq!(
        linux::unit("0::/system.slice/ssh.service\n").as_deref(),
        Some("ssh.service")
    );
    assert_eq!(
        linux::unit("0::/system.slice/system-getty.slice/getty@tty1.service").as_deref(),
        Some("getty@tty1.service")
    );
    assert_eq!(
        linux::unit("0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.service"),
        None
    );
    let a = linux::activated("0.0.0.0:22 ssh.socket ssh.service\n/run/dbus dbus.socket dbus.service\n[::]:22 ssh.socket ssh.service\n");
    assert_eq!(a.get(&22).map(String::as_str), Some("ssh.service"));
}

#[test]
fn windows_reads_listeners_and_the_firewall_log() {
    let v = json!({"start": 49152, "listeners": [
        {"protocol": "tcp", "address": "::", "port": 135, "pid": 900, "program": "svchost.exe", "path": "C:\\Windows\\System32\\svchost.exe", "services": ["RpcEptMapper", "RpcSs"]},
        {"protocol": "tcp", "address": "0.0.0.0", "port": 445, "pid": 4, "program": "System", "path": "", "services": []},
        {"protocol": "udp", "address": "fe80::1%7", "port": 1900, "pid": 7, "program": "svchost.exe", "path": "", "services": ["SSDPSRV"]},
        {"protocol": "tcp", "address": "0.0.0.0", "port": 49664, "pid": 8, "program": "lsass.exe", "path": "", "services": ["A", "B"]}]});
    let l = windows::listeners(&v);
    assert_eq!(l.len(), 4);
    assert_eq!(l[0].service.as_deref(), Some("RpcSs"));
    assert_eq!(l[1].program.as_deref(), Some("system"));
    assert!(l[3].dynamic && l[3].service.is_none());
    let log = "#Version: 1.5\n#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path pid
2026-12-27 10:00:00 ALLOW TCP 192.0.2.8 192.0.2.7 50000 445 0 - 0 0 0 - - - RECEIVE 4
2026-12-27 10:00:01 ALLOW TCP 192.0.2.8 192.0.2.7 50001 445 0 - 0 0 0 - - - RECEIVE 4
2026-12-27 10:00:02 DROP TCP 192.0.2.9 192.0.2.7 50001 135 0 - 0 0 0 - - - RECEIVE 900
2026-12-27 10:00:02 DROP TCP 192.0.2.9 192.0.2.7 50001 9999 0 - 0 0 0 - - - RECEIVE 900
2026-12-27 10:00:03 ALLOW TCP 192.0.2.7 192.0.2.8 50001 445 0 - 0 0 0 - - - SEND 4\n";
    let s = windows::parse_log(log, &l, false);
    assert_eq!((s.len(), s[0].port, s[0].count), (1, 445, 2));
    assert_eq!(
        windows::parse_log(log, &l, true).len(),
        2,
        "drops count once MyDM closes ports"
    );
}

#[test]
fn windows_log_is_read_on_from_where_it_stopped_also_when_it_was_renamed() {
    let d = dir("log");
    let f = d.join("pfirewall.log");
    let mut at = BTreeMap::new();
    std::fs::write(&f, "old\n").unwrap();
    assert_eq!(
        windows::new_lines(&f, &mut at),
        "",
        "older than the training"
    );
    std::fs::write(&f, "old\none\n").unwrap();
    assert_eq!(windows::new_lines(&f, &mut at), "one\n");
    std::fs::write(d.join("pfirewall.log.old"), "old\none\ntwo\n").unwrap();
    std::fs::write(&f, "3\n").unwrap();
    assert_eq!(windows::new_lines(&f, &mut at), "two\n3\n");
}

#[test]
fn windows_scripts_close_last_and_put_back_what_was_there() {
    let open = resolve(
        &[serde_json::from_value(json!({"name": "rdp", "protocol": "tcp", "ports": ["3389"], "service": "TermService", "remote": ["192.0.2.0/24"]})).unwrap()],
        &[],
        true,
    );
    let many: Vec<Resolved> = (0..200).map(|_| open[0].clone()).collect();
    let scripts = windows::ps_enforce(&many, "7");
    assert!(
        scripts.len() > 2 && scripts.iter().all(|s| s.len() < 32_000),
        "Windows' limit"
    );
    let s = windows::ps_enforce(&open, "7").join("\n");
    assert!(
        s.find("-DefaultInboundAction Block").unwrap() < s.find("Remove-NetFirewallRule").unwrap()
    );
    assert!(
        s.contains(
            "-Protocol TCP -LocalPort 3389 -Service 'TermService' -RemoteAddress 192.0.2.0/24"
        ),
        "{s}"
    );
    assert!(s.find("3389").unwrap() < s.find("-DefaultInboundAction Block").unwrap());
    let back = windows::ps_open(Some(
        &json!([{"name": "Public", "enabled": "True", "inbound": "NotConfigured", "local": "x'; evil"}]),
    ));
    assert!(back.contains("-Profile Public -Enabled True -AllowInboundRules NotConfigured -DefaultInboundAction NotConfigured -AllowLocalFirewallRules NotConfigured"), "{back}");
    assert!(back.contains("-Profile Domain -Enabled NotConfigured"));
}

#[test]
fn windows_services_without_an_identity_get_a_rule_for_their_program() {
    let v = json!({"plain": {
        "sshd": "C:\\Windows\\System32\\OpenSSH\\sshd.exe",
        "Tail": "\"C:\\Program Files\\Tail\\taild.exe\" -svc",
        "TwinA": "C:\\t\\twin.exe a",
        "TwinB": "\"C:\\T\\twin.exe\" b",
        "Bare": "D:\\srv\\bare run",
        "CDPUserSvc_1a2b": "C:\\Windows\\system32\\svchost.exe -k UnistackSvcGroup"}});
    let rule = |service: &str, ports: Value| -> Rule {
        serde_json::from_value(
            json!({"name": "x", "protocol": "tcp", "ports": ports, "service": service}),
        )
        .unwrap()
    };
    let rules = |service: &str, ports: Value| {
        let (kept, refused) = windows::usable(&[rule(service, ports)], &v);
        let open = windows::by_program(resolve(&kept, &[], true), &v);
        (open, refused)
    };
    let of = |service: &str| {
        let (mut open, refused) = rules(service, json!(["22"]));
        assert!(refused.is_empty());
        let r = open.remove(0);
        assert_eq!(
            (r.protocol.as_str(), &r.ports[..]),
            ("tcp", &[(22, 22)][..])
        );
        (r.program, r.service)
    };
    let program = |p: &str| (Some(p.to_string()), None);
    assert_eq!(of("SSHD"), program(r"C:\Windows\System32\OpenSSH\sshd.exe"));
    assert_eq!(of("Tail"), program(r"C:\Program Files\Tail\taild.exe"));
    assert_eq!(of("Bare"), program(r"D:\srv\bare.exe"));
    // Windows' own have an identity, with or without ports.
    assert_eq!(of("TermService"), (None, Some("TermService".into())));
    assert!(rules("TermService", json!([])).1.is_empty());
    // Alone in its program: all its ports may open.
    assert_eq!(rules("Tail", json!([])).0.len(), 1);

    // In a program with other services: only the ports named, and never the whole program.
    assert_eq!(
        of("CDPUserSvc_1a2b"),
        program(r"C:\Windows\system32\svchost.exe")
    );
    for (service, host) in [("CDPUserSvc_1a2b", "svchost.exe"), ("TwinA", "twin.exe")] {
        let (open, refused) = rules(service, json!([]));
        assert!(open.is_empty(), "{open:?}");
        assert!(
            refused.len() == 1 && refused[0].contains(service) && refused[0].contains(host),
            "{refused:?}"
        );
    }
    let s = windows::ps_enforce(&rules("CDPUserSvc_1a2b", json!(["22"])).0, "7").join("\n");
    assert!(
        s.contains(r"-Protocol TCP -LocalPort 22 -Program 'C:\Windows\system32\svchost.exe' |"),
        "{s}"
    );
}

#[test]
fn windows_ports_count_as_closed_only_when_windows_says_so() {
    let p =
        |inbound: &str, local: &str| json!({"enabled": "True", "inbound": inbound, "local": local});
    let v = |a: Value| json!({ "active": a });
    assert!(windows::in_effect(&v(json!([
        p("Block", "False"),
        p("Block", "False")
    ]))));
    // Written into the policy, but not read by Windows yet.
    assert!(!windows::in_effect(&v(json!([
        p("Block", "False"),
        p("Block", "True")
    ]))));
    assert!(!windows::in_effect(&v(json!([p("Allow", "False")]))));
    assert!(!windows::in_effect(&v(json!([]))));
}

/// The scripts as JSON, for `server/deploy/lab-win-ports-test.py`.
#[test]
#[ignore = "prints scripts"]
fn print_the_windows_scripts() {
    let rules = [
        json!({"name": "web", "protocol": "tcp", "ports": ["9100"], "program": "powershell.exe"}),
        json!({"name": "ssh", "protocol": "tcp", "ports": ["22"], "service": "sshd"}),
    ];
    let rules: Vec<Rule> = rules
        .into_iter()
        .map(|r| serde_json::from_value(r).unwrap())
        .collect();
    let mut web = listener("tcp", "0.0.0.0", 9100, "powershell.exe", None);
    web.path = Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into());
    let open = resolve(&rules, &[web], true);
    let logs = json!([{"name": "Domain", "allowed": "False", "blocked": "False", "kb": 4096},
        {"name": "Private", "allowed": "False", "blocked": "False", "kb": 4096},
        {"name": "Public", "allowed": "False", "blocked": "False", "kb": 4096}]);
    let all = json!({"read": windows::ps_read(), "close": windows::ps_enforce(&open, "1"),
        "again": windows::ps_enforce(&open, "2"), "open": windows::ps_open(None),
        "log_on": windows::ps_log(&logs, true), "log_off": windows::ps_log(&logs, false)});
    println!("SCRIPTS {all}");
}
