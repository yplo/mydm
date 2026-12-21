// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Tests of `systemd_units.rs` against a little fake systemd.

use super::super::services::{set_context, Context, SERIAL};
use super::*;
use crate::sys::FakeSys;
use serde_json::json;
use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
struct U {
    startup: &'static str,
    /// Before it was masked.
    was: &'static str,
    active: &'static str,
    kind: &'static str,
    triggered_by: &'static str,
    wanted_by: &'static str,
    fragment: &'static str,
    ran: bool,
    result: &'static str,
    extra: &'static str,
}

type Units = Arc<Mutex<BTreeMap<&'static str, U>>>;

/// `systemctl` commands change and describe the units in the map. `sshd.service` is an alias of
/// `ssh.service` that exists only while that is enabled, as on Ubuntu.
fn fake(list: &[(&'static str, U)]) -> (FakeSys, Units) {
    let sys = FakeSys::new(Platform::Linux);
    sys.put("/run/systemd/system/.keep", "");
    let map: Units = Arc::new(Mutex::new(list.iter().cloned().collect()));
    let m = map.clone();
    sys.on("systemctl", move |sys| {
        let line = sys.ran().last().unwrap().clone();
        let Some((head, names)) = line.split_once(" -- ") else {
            return;
        };
        let verb = head.split(' ').nth(1).unwrap();
        let mut m = m.lock().unwrap();
        let mut out = String::new();
        for name in names.split(' ') {
            let alias = name == "sshd.service"
                && m.get("ssh.service").is_some_and(|u| u.startup == "enabled");
            let name = if alias { "ssh.service" } else { name };
            if verb == "show" {
                out += &match m.get(name) {
                    None => format!("Id={name}\nNames={name}\nLoadState=not-found\n\n"),
                    Some(u) => format!(
                        "Id={name}\nNames={name}\nDescription=The {name}\nLoadState={}\n\
                         UnitFileState={}\nActiveState={}\nType={}\nTriggeredBy={}\nWantedBy={}\n\
                         FragmentPath={}\nResult={}\nExecMainStartTimestampMonotonic={}\n{}\n\n",
                        if u.startup == "masked" {
                            "masked"
                        } else {
                            "loaded"
                        },
                        u.startup,
                        u.active,
                        u.kind,
                        u.triggered_by,
                        u.wanted_by,
                        u.fragment,
                        u.result,
                        if u.ran { 5 } else { 0 },
                        u.extra
                    )
                    .replace("\n\n\n", "\n\n"),
                };
                continue;
            }
            let u = m.get_mut(name).expect("a unit that exists");
            match verb {
                "enable" => u.startup = "enabled",
                "disable" => u.startup = "disabled",
                "mask" => {
                    u.was = u.startup;
                    u.startup = "masked";
                }
                "unmask" => u.startup = u.was,
                "start" => {
                    u.ran = true;
                    u.active = if u.kind == "oneshot" {
                        "inactive"
                    } else {
                        "active"
                    };
                }
                "stop" => u.active = "inactive",
                v => panic!("{v}"),
            }
        }
        sys.answers.lock().unwrap().push((line, 0, out));
    });
    (sys, map)
}

fn unit(startup: &'static str, active: &'static str) -> U {
    U {
        startup,
        active,
        kind: "simple",
        fragment: "/usr/lib/systemd/system/x",
        result: "success",
        ..Default::default()
    }
}

fn cups() -> Vec<(&'static str, U)> {
    vec![
        (
            "cups.service",
            U {
                triggered_by: "cups.path cups.socket",
                ..unit("enabled", "active")
            },
        ),
        ("cups.socket", unit("enabled", "active")),
        ("cups.path", unit("enabled", "active")),
    ]
}

fn online(now: i64) {
    set_context(Context {
        online: true,
        last_ok: Some(now),
        now,
        safe_apply_minutes: 30,
    });
}

fn at(m: &Units, name: &str) -> (&'static str, &'static str) {
    let m = m.lock().unwrap();
    (m[name].startup, m[name].active)
}

/// The commands that changed something.
fn changes(sys: &FakeSys) -> Vec<String> {
    sys.ran()
        .into_iter()
        .filter(|l| !l.starts_with("systemctl show"))
        .collect()
}

fn says(a: &Applied, start: &str) -> bool {
    a.detail.as_deref().unwrap_or("").starts_with(start)
}

#[test]
fn blocks_a_service_with_what_starts_it_and_puts_all_back() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    online(1_000);
    let (sys, m) = fake(&cups());
    let v = json!({"name": "cups.service", "startup": "masked", "state": "stopped"});
    let a = SystemdUnits.apply(&sys, "cups.service", &v, None);
    assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
    assert_eq!(a.detail.as_deref(), Some("with it: cups.path, cups.socket"));
    for n in ["cups.service", "cups.socket", "cups.path"] {
        assert_eq!(at(&m, n), ("masked", "inactive"), "{n}");
    }
    // What starts it is stopped first, or it would be started again.
    let stops: Vec<String> = changes(&sys)
        .into_iter()
        .filter(|l| l.contains(" stop "))
        .collect();
    assert_eq!(stops.last().unwrap(), "systemctl stop -- cups.service");

    // A blocked socket no longer says what it starts: the next round still knows.
    m.lock()
        .unwrap()
        .get_mut("cups.service")
        .unwrap()
        .triggered_by = "";
    online(2_000);
    let a = SystemdUnits.apply(&sys, "cups.service", &v, a.record.as_ref());
    assert_eq!(a.state, SettingState::Compliant, "{:?}", a.detail);
    assert!(a.detail.as_deref().unwrap().contains("cups.socket"));

    // Unblocked and started by hand: put back (drift).
    for n in ["cups.service", "cups.socket"] {
        let mut g = m.lock().unwrap();
        let u = g.get_mut(n).unwrap();
        (u.startup, u.active) = ("enabled", "active");
    }
    let a = SystemdUnits.apply(&sys, "cups.service", &v, a.record.as_ref());
    assert_eq!(a.state, SettingState::Applied);
    assert_eq!(at(&m, "cups.socket"), ("masked", "inactive"));

    SystemdUnits.remove(&sys, &a.record.unwrap()).unwrap();
    for n in ["cups.service", "cups.socket", "cups.path"] {
        assert_eq!(at(&m, n), ("enabled", "active"), "{n}");
    }
    assert_eq!(
        changes(&sys).last().unwrap(),
        "systemctl start -- cups.service"
    );
}

#[test]
fn triggers_can_be_left_alone_and_are_freed_by_a_new_value() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    online(1_000);
    let (sys, m) = fake(&cups());
    let off = json!({"name": "cups.service", "startup": "disabled", "state": "stopped"});
    let a = SystemdUnits.apply(&sys, "cups.service", &off, None);
    assert_eq!(at(&m, "cups.path"), ("disabled", "inactive"));
    let alone = json!({"name": "cups.service", "startup": "disabled", "state": "stopped",
        "triggers": false});
    let a = SystemdUnits.apply(&sys, "cups.service", &alone, a.record.as_ref());
    assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
    assert_eq!(at(&m, "cups.path"), ("enabled", "active"));
    assert_eq!(at(&m, "cups.service"), ("disabled", "inactive"));
    // Blocked by an earlier value, then only off at boot.
    let masked = json!({"name": "cups.service", "startup": "masked", "triggers": false});
    let a = SystemdUnits.apply(&sys, "cups.service", &masked, a.record.as_ref());
    assert_eq!(at(&m, "cups.service").0, "masked");
    let a = SystemdUnits.apply(&sys, "cups.service", &alone, a.record.as_ref());
    assert_eq!(at(&m, "cups.service").0, "disabled", "{:?}", a.detail);
    SystemdUnits.remove(&sys, &a.record.unwrap()).unwrap();
    assert_eq!(at(&m, "cups.service"), ("enabled", "active"));
}

#[test]
fn absent_critical_ours_and_aliases() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    online(1_000);
    let (sys, m) = fake(&[
        ("ssh.service", unit("enabled", "active")),
        ("dbus.socket", unit("static", "active")),
        (
            "evil.service",
            U {
                triggered_by: "dbus.socket",
                ..unit("enabled", "active")
            },
        ),
    ]);
    let go = |v: Value, prev: Option<&Value>| {
        SystemdUnits.apply(&sys, v["name"].as_str().unwrap(), &v, prev)
    };
    let a = go(json!({"name": "telnet.socket", "startup": "masked"}), None);
    assert_eq!(a.state, SettingState::Compliant);
    assert!(says(&a, "absent:"));
    let a = go(
        json!({"name": "auditd.service", "startup": "enabled", "absent": "report"}),
        None,
    );
    assert_eq!(a.state, SettingState::Failed);
    for v in [
        json!({"name": "dbus.socket", "state": "stopped"}),
        json!({"name": "evil.service", "state": "stopped"}),
    ] {
        assert!(says(&go(v, None), "refused_critical:"));
    }
    assert!(changes(&sys).is_empty());

    // The alias disappears with the enablement; the record still finds the unit.
    let v = json!({"name": "sshd.service", "startup": "disabled", "state": "stopped"});
    let a = go(v.clone(), None);
    assert_eq!(at(&m, "ssh.service"), ("disabled", "inactive"));
    let a = go(v, a.record.as_ref());
    assert_eq!(a.state, SettingState::Compliant);
    assert_eq!(a.detail, None);
    SystemdUnits.remove(&sys, &a.record.unwrap()).unwrap();
    assert_eq!(at(&m, "ssh.service"), ("enabled", "active"));
}

#[test]
fn units_without_an_install_section_and_admin_files() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    online(1_000);
    let (sys, m) = fake(&[
        ("quiet.service", unit("static", "inactive")),
        (
            "pulled.service",
            U {
                wanted_by: "multi-user.target",
                ..unit("static", "active")
            },
        ),
        (
            "own.service",
            U {
                fragment: "/etc/systemd/system/own.service",
                ..unit("enabled", "active")
            },
        ),
        (
            "theirs.service",
            U {
                was: "disabled",
                ..unit("masked", "inactive")
            },
        ),
    ]);
    let go = |v: Value| SystemdUnits.apply(&sys, v["name"].as_str().unwrap(), &v, None);
    assert_eq!(
        go(json!({"name": "quiet.service", "startup": "disabled"})).state,
        SettingState::Compliant
    );
    let a = go(json!({"name": "quiet.service", "startup": "enabled"}));
    assert!(says(&a, "no_install_section:"), "{:?}", a.detail);
    let a = go(json!({"name": "pulled.service", "startup": "disabled"}));
    assert!(says(&a, "no_install_section:"), "{:?}", a.detail);
    let a = go(json!({"name": "own.service", "startup": "masked"}));
    assert!(says(&a, "cannot_mask:"));
    assert_eq!(at(&m, "own.service").0, "enabled");
    // Blocked by someone else: off enough, but not for a unit that should start.
    assert_eq!(
        go(json!({"name": "theirs.service", "startup": "disabled"})).state,
        SettingState::Compliant
    );
    let a = go(json!({"name": "theirs.service", "startup": "enabled"}));
    assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
    assert_eq!(at(&m, "theirs.service").0, "enabled");
    SystemdUnits.remove(&sys, &a.record.unwrap()).unwrap();
    assert_eq!(at(&m, "theirs.service").0, "masked");
}

#[test]
fn one_shot_units_start_once() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    online(1_000);
    let once = U {
        kind: "oneshot",
        ..unit("enabled", "inactive")
    };
    let (sys, m) = fake(&[("job.service", once)]);
    let v = json!({"name": "job.service", "state": "running"});
    let a = SystemdUnits.apply(&sys, "job.service", &v, None);
    assert_eq!(a.state, SettingState::Applied);
    // Even when systemd skipped the start because of a condition.
    m.lock().unwrap().get_mut("job.service").unwrap().ran = false;
    let a = SystemdUnits.apply(&sys, "job.service", &v, a.record.as_ref());
    assert_eq!(a.state, SettingState::Compliant);
    {
        let mut g = m.lock().unwrap();
        let u = g.get_mut("job.service").unwrap();
        (u.ran, u.active, u.result) = (true, "failed", "exit-code");
    }
    let a = SystemdUnits.apply(&sys, "job.service", &v, a.record.as_ref());
    assert!(says(&a, "last_run_failed:"));
    assert_eq!(changes(&sys).len(), 1);
}

#[test]
fn safe_apply_rolls_back_after_losing_contact() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (sys, m) = fake(&[("net.service", unit("enabled", "active"))]);
    let v = json!({"name": "net.service", "startup": "disabled", "state": "stopped"});
    let ctx = |online, now| {
        set_context(Context {
            online,
            last_ok: Some(990),
            now,
            safe_apply_minutes: 30,
        })
    };
    ctx(true, 1_000);
    let a = SystemdUnits.apply(&sys, "net.service", &v, None);
    ctx(false, 1_600);
    let a = SystemdUnits.apply(&sys, "net.service", &v, a.record.as_ref());
    assert_eq!(a.state, SettingState::Compliant);
    ctx(false, 2_900);
    let a = SystemdUnits.apply(&sys, "net.service", &v, a.record.as_ref());
    assert!(says(&a, "rolled_back:"));
    assert_eq!(at(&m, "net.service"), ("enabled", "active"));
    // Held until another value arrives.
    online(3_000);
    let a = SystemdUnits.apply(&sys, "net.service", &v, a.record.as_ref());
    assert_eq!(a.state, SettingState::Failed);
    assert_eq!(at(&m, "net.service"), ("enabled", "active"));
    let v = json!({"name": "net.service", "state": "stopped"});
    let a = SystemdUnits.apply(&sys, "net.service", &v, a.record.as_ref());
    assert_eq!(a.state, SettingState::Applied);
    assert_eq!(at(&m, "net.service"), ("enabled", "inactive"));
}

#[test]
fn an_unclear_answer_is_an_error_and_no_systemd_is_unsupported() {
    let sys = FakeSys::new(Platform::Linux);
    assert!(SystemdUnits.unavailable(&sys).is_some());
    assert!(inventory(&sys).is_none());
    sys.put("/run/systemd/system/.keep", "");
    assert!(SystemdUnits.unavailable(&sys).is_none());
    let v = json!({"name": "x.service", "startup": "masked"});
    let a = SystemdUnits.apply(&sys, "x.service", &v, None);
    assert_eq!(a.state, SettingState::Failed);
    assert!(says(&a, "error:"));
}

#[test]
fn inventory_with_states_and_findings() {
    let (sys, _m) = fake(&[
        (
            "cups.service",
            U {
                kind: "notify",
                triggered_by: "cups.socket",
                fragment: "/usr/lib/systemd/system/cups.service",
                extra: "ExecStart={ path=/usr/sbin/cupsd ; argv[]=/usr/sbin/cupsd -l ; ignore_errors=no }",
                ..unit("enabled", "active")
            },
        ),
        ("cups.socket", unit("enabled", "active")),
        (
            "ssh.service",
            U {
                triggered_by: "ssh.socket",
                ..unit("disabled", "active")
            },
        ),
        (
            "job.service",
            U {
                kind: "oneshot",
                ..unit("static", "activating")
            },
        ),
        (
            "vendor.service",
            U {
                fragment: "/opt/vendor/vendor.service",
                extra: "User=svc\nExecStart={ path=/opt/vendor/run ; argv[]=/opt/vendor/run }",
                ..unit("enabled", "failed")
            },
        ),
        ("getty@tty1.service", unit("enabled", "active")),
        ("user@1000.service", unit("static", "active")),
        (
            "run-u5.service",
            U {
                extra: "Transient=yes",
                ..unit("transient", "active")
            },
        ),
    ]);
    sys.answer(
        "systemctl list-unit-files",
        0,
        "cups.service enabled enabled\ncups.socket enabled enabled\nssh.service disabled enabled\n\
         job.service static -\nvendor.service enabled enabled\ngetty@.service enabled enabled\n\
         run-u5.service transient -\ngone.service enabled -\n",
    );
    sys.answer(
        "systemctl list-units",
        0,
        "getty@tty1.service loaded active running Getty\n\
         user@1000.service loaded active running User\n\
         cups.service loaded active running CUPS\n",
    );
    // Another group may write the program; a unit file linked to /dev/null is no finding; the vendor's folder belongs to an account.
    sys.answer(
        "stat",
        1,
        "0 7 81fd /usr/sbin/cupsd\n0 0 41ed /usr/sbin\n\
         0 0 81a4 /usr/lib/systemd/system/cups.service\n0 0 41ed /usr/lib/systemd/system\n\
         0 0 21b6 /usr/lib/systemd/system/ssh.service\n\
         1000 1000 41ed /opt/vendor\n0 0 81a4 /opt/vendor/vendor.service\n",
    );
    let s = inventory(&sys).unwrap();
    let names: Vec<&str> = s.items.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "cups.service",
            "cups.socket",
            "getty@tty1.service",
            "job.service",
            "ssh.service",
            "vendor.service"
        ]
    );
    let of = |n: &str| s.items.iter().find(|i| i.name == n).unwrap();
    assert_eq!(of("cups.service").state, "running");
    assert_eq!(of("cups.service").findings, ["writable_program"]);
    assert_eq!(of("cups.service").user.as_deref(), Some("root"));
    assert_eq!(of("cups.socket").kind, "socket");
    assert_eq!(of("cups.socket").user, None);
    assert_eq!(of("ssh.service").state, "on_demand");
    assert!(of("ssh.service").findings.is_empty());
    assert_eq!(of("job.service").state, "oneshot");
    // Runs as its own account, so only the unit file counts.
    assert_eq!(of("vendor.service").findings, ["failed", "writable_unit"]);
    assert_eq!(of("vendor.service").user.as_deref(), Some("svc"));
}
