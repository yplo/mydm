// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Tests of the engine, the setting and the commands, with a made-up OS.

use super::*;
use crate::sys::FakeSys;
use mdm_core::ransomware::Allowed;
use std::cell::RefCell;
use std::collections::BTreeMap;

#[derive(Default)]
struct FakeHost {
    procs: RefCell<BTreeMap<u32, Proc>>,
    ids: RefCell<HashMap<String, ProgramIdentity>>,
    log: RefCell<Vec<String>>,
}

impl FakeHost {
    fn run(&self, pid: u32, parent: u32, exe: &str) {
        let p = Proc {
            pid,
            parent,
            exe: exe.into(),
        };
        self.procs.borrow_mut().insert(pid, p);
    }
    fn says(&self, what: &str, pids: &BTreeSet<u32>) {
        self.log.borrow_mut().push(format!("{what} {pids:?}"));
    }
}

impl Host for FakeHost {
    fn process(&self, pid: u32) -> Option<Proc> {
        self.procs.borrow().get(&pid).cloned()
    }
    fn image(&self, pid: u32) -> Option<String> {
        self.process(pid).map(|p| p.exe)
    }
    fn cpu_ms(&self, _: u32) -> Option<u64> {
        None
    }
    fn descendants(&self, pids: &BTreeSet<u32>) -> BTreeSet<u32> {
        let all = self
            .procs
            .borrow()
            .values()
            .map(|p| (p.pid, p.parent))
            .collect();
        below(&all, pids)
    }
    fn exists(&self, _: &str) -> bool {
        true
    }
    fn user_writable(&self, exe: &str) -> bool {
        exe.starts_with("/home")
    }
    fn identify(&self, exe: &str) -> ProgramIdentity {
        let known = self.ids.borrow().get(exe).cloned();
        known.unwrap_or(ProgramIdentity {
            path: Some(exe.into()),
            sha256: Some("ab".repeat(32)),
            user_writable: self.user_writable(exe),
            ..Default::default()
        })
    }
    fn suspend(&self, p: &BTreeSet<u32>) {
        self.says("suspend", p);
    }
    fn resume(&self, p: &BTreeSet<u32>) {
        self.says("resume", p);
    }
    fn end(&self, p: &BTreeSet<u32>) -> Result<(), String> {
        self.says("end", p);
        self.procs.borrow_mut().retain(|k, _| !p.contains(k));
        Ok(())
    }
    fn user(&self, _: u32) -> Option<String> {
        Some("ann".into())
    }
    fn script(&self, pid: u32) -> Option<String> {
        Some(format!("/home/ann/{pid}.py"))
    }
}

fn config(enforce: bool) -> Config {
    Config {
        enforce,
        roots: vec!["/home/ann".into()],
        ..Config::default()
    }
}

fn destroyed(pid: u32, i: u32) -> Raw {
    Raw {
        pid,
        path: format!("/home/ann/d{}/f{i}.docx", i % 5),
        was: None,
        kind: Kind::Rewritten,
        content: Content::Destroyed,
    }
}

/// Destroys files one by one until something is done about it: how many it got, and what was done.
fn attack(
    e: &mut Engine,
    h: &FakeHost,
    c: &Config,
    pid: impl Fn(u32) -> u32,
) -> Option<(u32, Outcome)> {
    attack_from(0, e, h, c, pid)
}

/// The same from this moment on: the engine's clock never goes back.
fn attack_from(
    from: u64,
    e: &mut Engine,
    h: &FakeHost,
    c: &Config,
    pid: impl Fn(u32) -> u32,
) -> Option<(u32, Outcome)> {
    (0..200).find_map(|i| {
        let at = from + u64::from(i) * 60;
        e.change(destroyed(pid(i), i), at, c, h, Utc::now())
            .map(|o| (i + 1, o))
    })
}

#[test]
fn a_program_is_ended_and_blocked() {
    let h = FakeHost::default();
    h.run(10, 1, "/usr/bin/bash");
    h.run(20, 10, "/home/ann/evil");
    h.run(21, 20, "/home/ann/helper");
    let (n, o) = attack(&mut Engine::default(), &h, &config(true), |_| 20).unwrap();
    assert!(n <= 25, "{n}");
    assert_eq!(o.incident.action, Action::Stopped);
    assert!(o.incident.blocked);
    assert_eq!(o.block, [("/home/ann/evil".to_string(), "ab".repeat(32))]);
    assert_eq!(o.incident.parent.as_deref(), Some("/usr/bin/bash"));
    // Its helper goes too, the shell it was started from doesn't.
    assert_eq!(*h.log.borrow(), ["suspend {20, 21}", "end {20, 21}"]);
}

#[test]
fn audit_reports_once_and_touches_nothing() {
    let h = FakeHost::default();
    h.run(20, 1, "/home/ann/evil");
    let (mut e, c) = (Engine::default(), config(false));
    let (_, o) = attack(&mut e, &h, &c, |_| 20).unwrap();
    assert_eq!((o.incident.action, o.block.len()), (Action::Reported, 0));
    assert!(attack_from(20_000, &mut e, &h, &c, |_| 20).is_none());
    assert!(h.log.borrow().is_empty());
    // Enforcing from now on, what was reported before doesn't protect it.
    let (_, o) = attack_from(40_000, &mut e, &h, &config(true), |_| 20).unwrap();
    assert_eq!(o.incident.action, Action::Stopped);
}

#[test]
fn a_script_that_starts_a_worker_per_file_goes_with_them() {
    let h = FakeHost::default();
    h.run(5, 1, "/usr/bin/bash");
    h.run(10, 5, "/usr/bin/python3");
    for p in 100..400 {
        h.run(p, 10, "/usr/bin/openssl");
    }
    let tool = |path: &str| ProgramIdentity {
        path: Some(path.into()),
        sha256: Some("cd".repeat(32)),
        distribution: true,
        package_verified: true,
        ..Default::default()
    };
    h.ids
        .borrow_mut()
        .insert("/usr/bin/openssl".into(), tool("/usr/bin/openssl"));
    let (_, o) = attack(&mut Engine::default(), &h, &config(true), |i| 100 + i).unwrap();
    assert_eq!(o.incident.action, Action::Stopped);
    assert!(h.process(10).is_none() && h.process(5).is_some());
    // The tools belong to the system: ended, not blocked; the script is named.
    assert!(o.block.is_empty() && !o.incident.blocked);
    assert_eq!(o.incident.script.as_deref(), Some("/home/ann/10.py"));
}

#[test]
fn allowed_and_released_programs_go_on() {
    let h = FakeHost::default();
    h.run(20, 1, "/home/ann/backup");
    let mut c = config(true);
    c.released.insert("ab".repeat(32));
    assert!(attack(&mut Engine::default(), &h, &c, |_| 20).is_none());
    assert_eq!(h.log.borrow().first().unwrap(), "suspend {20}");
    assert_eq!(h.log.borrow().last().unwrap(), "resume {20}");
    assert!(h.process(20).is_some());

    let mut c = config(true);
    c.setting.allowed_programs = vec![Allowed {
        sha256: Some("AB".repeat(32)),
        ..Default::default()
    }];
    assert!(attack(&mut Engine::default(), &h, &c, |_| 20).is_none());
}

#[test]
fn decoys_are_known_by_the_list() {
    let mut c = config(true);
    for (path, folder) in [
        ("/home/ann/Documents/.0 tax 2021.pdf", false),
        ("/home/ann/.01-plans/00 letter.txt", true),
    ] {
        c.know(&decoy::Decoy {
            path: path.into(),
            sha256: "ab".repeat(32),
            folder,
        });
    }
    for p in [
        "/home/ann/Documents/.0 tax 2021.pdf",
        "/home/ann/Documents/.0 tax 2021.pdf.x9q",
        "/home/ann/.01-plans/00 letter.txt",
        "/home/ann/.01-plans/anything",
    ] {
        assert!(c.is_decoy(p) && c.wants(p), "{p}");
    }
    for p in [
        "/home/ann/Documents/.0 tax 2022.pdf",
        "/home/ann/.01-plan/a.txt",
    ] {
        assert!(!c.is_decoy(p), "{p}");
    }
}

#[test]
fn a_compiler_goes_on_until_it_destroys_files() {
    let h = FakeHost::default();
    h.run(20, 1, "/usr/bin/gcc");
    let id = ProgramIdentity {
        path: Some("/usr/bin/gcc".into()),
        sha256: Some("cd".repeat(32)),
        distribution: true,
        package_verified: true,
        ..Default::default()
    };
    h.ids.borrow_mut().insert("/usr/bin/gcc".into(), id);
    let (mut e, mut c) = (Engine::default(), config(true));
    c.setting.sensitivity = mdm_core::ransomware::Sensitivity::High;
    // Documents that get an unknown ending, with notes: enough for anybody else.
    let renames = |e: &mut Engine, pid: u32, from: u64| {
        (0..60u32).find_map(|i| {
            let dir = format!("/home/ann/d{}", i % 4);
            let (path, was, kind) = if i < 4 {
                (format!("{dir}/READ_ME.txt"), None, Kind::Created)
            } else {
                let was = format!("{dir}/f{i}.jpg");
                (format!("{was}.x9"), Some(was), Kind::Renamed)
            };
            let raw = Raw {
                pid,
                path,
                was,
                kind,
                content: Content::Unread,
            };
            e.change(raw, from + u64::from(i) * 60, &c, &h, Utc::now())
        })
    };
    assert!(renames(&mut e, 20, 0).is_none());
    assert!(h.process(20).is_some());
    h.run(30, 1, "/home/ann/gcc");
    let o = renames(&mut e, 30, 10_000).unwrap();
    assert_eq!(o.incident.action, Action::Stopped);
    // Scrambled documents: the name doesn't help any more.
    let (_, o) = attack(&mut Engine::default(), &h, &c, |_| 20).unwrap();
    assert_eq!(o.incident.action, Action::Stopped);
}

#[test]
fn what_the_system_needs_is_never_ended() {
    let h = FakeHost::default();
    h.run(20, 1, "/usr/lib/systemd/systemd");
    let (_, o) = attack(&mut Engine::default(), &h, &config(true), |_| 20).unwrap();
    assert_eq!(o.incident.action, Action::NotStopped);
    assert!(h.log.borrow().is_empty());
    // The name alone doesn't protect a program in a person's folder.
    h.run(30, 1, "/home/ann/systemd");
    let (_, o) = attack(&mut Engine::default(), &h, &config(true), |_| 30).unwrap();
    assert_eq!(o.incident.action, Action::Stopped);
}

#[test]
fn a_process_number_used_again_is_left_alone() {
    let h = FakeHost::default();
    h.run(10, 1, "/usr/bin/bash");
    let mut e = Engine::default();
    for p in 100..400 {
        h.run(p, 10, "/home/ann/evil");
        e.started(h.process(p).unwrap());
    }
    // The first one ended and somebody else has its number now.
    h.run(100, 1, "/usr/bin/editor");
    let (_, o) = attack(&mut e, &h, &config(true), |i| 100 + i).unwrap();
    assert_eq!(o.incident.action, Action::Stopped);
    assert!(h.process(100).is_some() && h.process(101).is_none());
}

fn dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("mydm-ransom-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn policy(value: Option<Value>) -> MergedPolicy {
    let settings = value.map(|value| mdm_core::policy::MergedSetting {
        setting: mdm_core::policy::Setting {
            setting_type: core::SETTING.into(),
            id: "default".into(),
            platforms: vec![],
            scope: Default::default(),
            value,
        },
        policy_id: Uuid::nil(),
        policy_version: 1,
        priority: 0,
    });
    MergedPolicy {
        settings: settings.into_iter().collect(),
        overridden: vec![],
    }
}

const SERVER: &str = "https://198.51.100.7";

#[test]
fn learning_then_enforcing_then_gone() {
    let (d, sys) = (dir(), FakeSys::new(Platform::Linux));
    let m = policy(Some(json!({
        "mode": "enforce", "learning_days": 7, "extra_folders": ["/srv/share"],
    })));
    let p = configure(&d, &sys, &m, SERVER);
    assert!(p.is_empty(), "{p:?}");
    let rt = runtime_for(&d);
    assert!(!rt.config().enforce && rt.wants("/srv/share/a/b.docx"));
    rt.book(|b| b.since = Some(Utc::now() - Duration::days(8)));
    configure(&d, &sys, &m, SERVER);
    assert!(rt.config().enforce);

    // Cut off by command, put back by dropping the setting.
    let cut = json!({"action": "isolate", "minutes": 30});
    assert_eq!(command(&d, &sys, &cut).0, CommandStatus::Done);
    assert!(load(&d).isolated_until.is_some());
    configure(&d, &sys, &policy(None), SERVER);
    assert!(!rt.config().active() && load(&d).isolated_until.is_none());
    assert_eq!(command(&d, &sys, &cut).0, CommandStatus::Failed);
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn incidents_wait_and_a_release_lasts() {
    let (d, sys) = (dir(), FakeSys::new(Platform::Linux));
    let m = policy(Some(json!({"mode": "enforce", "isolate": true})));
    configure(&d, &sys, &m, SERVER);
    let rt = runtime_for(&d);
    let h = FakeHost::default();
    h.run(20, 1, "/home/ann/evil");
    let (_, o) = attack(&mut Engine::default(), &h, &config(true), |_| 20).unwrap();
    rt.record(o, &rt.config(), &sys, Utc::now());
    let b = load(&d);
    assert!(b.unsent[0].isolated && b.isolated_until.is_some());
    assert_eq!(b.blocked.len(), 1);
    assert!(rt.is_blocked(0, || Some("ab".repeat(32))));
    let release = json!({"action": "release", "sha256": "ab".repeat(32)});
    assert_eq!(command(&d, &sys, &release).0, CommandStatus::Done);
    assert!(!rt.is_blocked(0, || Some("ab".repeat(32))));
    assert_eq!(load(&d).released, ["ab".repeat(32)]);
    // The time runs out.
    rt.book(|b| b.isolated_until = Some(Utc::now() - Duration::minutes(1)));
    rt.tick(&sys);
    assert!(load(&d).isolated_until.is_none());
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn defender_is_put_back() {
    let sys = FakeSys::new(Platform::Windows);
    let p = RansomwareProtection;
    sys.answer("powershell.exe", 0, "0 0");
    let v = json!({"mode": "audit", "controlled_folder_access": "on"});
    let a = p.apply(&sys, "default", &v, None);
    assert_eq!(a.state, SettingState::Failed);
    assert!(a.detail.unwrap().contains("isn't active"));
    let record = json!({"mode": "audit", "folder_access": 2});
    p.remove(&sys, &record).unwrap();
    let last = sys.ran().last().unwrap().clone();
    assert!(last.ends_with("-EnableControlledFolderAccess 2"), "{last}");
}

#[test]
fn the_script_is_named_and_nothing_else() {
    let d = dir();
    std::fs::write(d.join("job.py"), b"").unwrap();
    let args: Vec<String> = ["python3", "-u", "--key=secret", "job.py", "hunter2"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert!(script_of(&args, Some(&d)).unwrap().ends_with("job.py"));
    assert!(script_of(&args[..3], Some(&d)).is_none());
    std::fs::remove_dir_all(d).unwrap();
}
